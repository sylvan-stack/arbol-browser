#!/usr/bin/env node
/** One-time repair for a Browser profile whose run died without any exit
 * receipt, so its claim still says claimed, ready or closing (BRW-0.19,
 * BRW-D48).
 *
 * The run's capability lived only in a capsule descriptor. This command
 * rebuilds it from the claim and the files the run created, and accepts it only
 * when its digest equals the one the run's own family wrote into all three
 * ledger headers (and shared-family.json when present). The primary and
 * custody identities come from the served profiles' shared-owner.json when the
 * family served others. Then it observes the ledger frontier and the profile's
 * marker. With --apply, under the registry, startup, owner (own and every
 * served profile's) and claim locks, it writes abandoned.json with O_EXCL and
 * closes the claim with it in the native claim form. It never signals a
 * process. If it stopped after writing abandoned.json, a rerun checks that receipt
 * against the run and only closes the claim. The signed verifier checks the result in full: the capability
 * against the ledgers, every original gone by its kernel identity, no child or
 * group member of the main original alive, the frontier and the marker. This
 * command grants no trust of its own.
 *
 * Usage: node scripts/close-abandoned-run.mjs --profile <name> [--apply]
 * Without --apply it only prints what it would write. */
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { closeSync, constants, fsyncSync, lstatSync, openSync, readFileSync, readdirSync, realpathSync, renameSync,
  unlinkSync, writeSync } from 'node:fs';
import { userInfo } from 'node:os';
import { join } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { loadPlatform } from '../dist/lib/runtime/platform.js';

const fail = message => { throw new Error(message); };
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const fixed = ['format', 'request', 'nonce', 'profile', 'profileInstance', 'profilePathHash', 'build', 'buildRoot',
  'buildGuard', 'sourceDigest', 'productDigest', 'candidateDigest', 'expires', 'starter'];
const headerSize = 152, ledgers = ['main', 'primary', 'custody'];

/** The native record form (attempt.hpp bytes(), exit.hpp encodeExitReceiptValue):
 * NSJSONSerialization with sorted keys, escaped slashes and one trailing newline.
 * A value is refused when that encoder would sort its keys or write a number
 * differently. */
function nativeBytes(value) {
  const nativeOrder = (a, b) => a.localeCompare(b, 'en', { sensitivity: 'base', numeric: true });
  const sort = item => {
    if (Array.isArray(item)) return item.map(sort);
    if (!item || typeof item !== 'object') return item;
    const keys = Object.keys(item).sort();
    if (keys.join('\0') !== [...keys].sort(nativeOrder).join('\0')) fail('Keys would sort differently natively');
    return Object.fromEntries(keys.map(key => [key, sort(item[key])]));
  };
  const text = JSON.stringify(sort(value), (_key, item) => {
    if (typeof item === 'number') {
      const plain = String(item), significant = Number.isInteger(item) ? plain
        : item.toPrecision(17).replace(/(\.\d*?)0+$/, '$1').replace(/\.$/, '');
      if (!Number.isFinite(item) || /e/i.test(plain) || significant !== plain) fail('Number would be written differently natively');
    }
    return item;
  });
  const bytes = Buffer.from(text.replaceAll('/', '\\/') + '\n', 'utf8');
  if (!isDeepStrictEqual(JSON.parse(bytes.toString('utf8')), value)) fail('Native form does not round-trip');
  return bytes;
}

function privateDirectory(path, exact = false) {
  const stat = lstatSync(path);
  if (!stat.isDirectory() || stat.uid !== userInfo().uid || (stat.mode & 0o077) || realpathSync(path) !== path ||
      (exact && (stat.mode & 0o7777) !== 0o700))
    fail(`Unsafe directory ${path}`);
  return stat;
}
function privateFile(path, limit = 64 * 1024 * 1024) {
  const stat = lstatSync(path);
  if (!stat.isFile() || stat.uid !== userInfo().uid || (stat.mode & 0o077) || stat.nlink !== 1 || stat.size > limit)
    fail(`Unsafe file ${path}`);
  return { path, bytes: readFileSync(path) };
}
const json = file => ({ ...file, value: JSON.parse(file.bytes.toString('utf8')) });
function absent(path) {
  try { lstatSync(path); return false; } catch (error) { if (error.code === 'ENOENT') return true; throw error; }
}
const identity = path => {
  const stat = lstatSync(path, { bigint: true });
  return { device: String(stat.dev), inode: String(stat.ino), mode: Number(stat.mode & 0o7777n), uid: Number(stat.uid) };
};

/** A ledger as its writers left it: header, record count, tail and stamps. */
function ledgerFrontier(path, role, digest) {
  const file = privateFile(path), stat = lstatSync(path, { bigint: true }), header = file.bytes.subarray(0, headerSize);
  if (file.bytes.length < headerSize || header.subarray(0, 8).toString('latin1') !== 'ABR29F1\0' ||
      header.readUInt32LE(8) !== 1 || header.readUInt32LE(12) !== role ||
      header.subarray(16, 81).toString('latin1') !== `${digest}\0` || header[145] !== 0)
    fail(`Ledger ${path} does not carry this run's capability`);
  const nonce = header.subarray(81, 145).toString('latin1');
  let count = 0, tailOffset = 0, tailLength = 0, chain = sha256(header);
  for (let start = headerSize; start < file.bytes.length;) {
    const end = file.bytes.indexOf(0x0a, start);
    if (end < 0) fail(`Ledger ${path} ends inside a record`);
    const record = JSON.parse(file.bytes.subarray(start, end).toString('utf8'));
    if (record.writerRole !== role || record.sequence !== count + 1) fail(`Ledger ${path} is out of sequence`);
    count = record.sequence; chain = record.digest; tailOffset = start; tailLength = end + 1 - start; start = end + 1;
  }
  const seconds = ns => [Number(ns / 1000000000n), Number(ns % 1000000000n)];
  const [modified, modifiedNs] = seconds(stat.mtimeNs), [changed, changedNs] = seconds(stat.ctimeNs);
  return { nonce, bytes: file.bytes, stream: { role, path, device: Number(stat.dev), inode: Number(stat.ino), uid: Number(stat.uid),
    mode: Number(stat.mode & 0o7777n), size: Number(stat.size), modified, modifiedNs, changed, changedNs, count, tailOffset, tailLength,
    chain, nonce } };
}

/** Every path and record the close depends on, read without changing anything. */
function observe(name) {
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(name)) fail('Invalid profile name');
  const home = userInfo().homedir;
  if (realpathSync(home) !== home) fail('Account home must be canonical');
  const state = join(home, '.arbol', 'browser'), profile = join(state, 'profiles', name);
  privateDirectory(state); privateDirectory(join(state, 'profiles')); privateDirectory(profile);
  const hash = sha256(Buffer.from(profile, 'utf8'));
  // The runtime folder of BRW-D49; a run before it recorded its /tmp claim path.
  const parent = join(home, '.arbol', 'runtime', 'browser'), leaf = join(parent, hash.slice(0, 32));
  const legacyClaimPath = `/private/tmp/ab-${userInfo().uid}/${hash.slice(0, 32)}/claim.json`;
  privateDirectory(parent, true); privateDirectory(leaf, true);
  const history = join(state, 'exit-evidence', hash);
  privateDirectory(history);
  const pointer = json(privateFile(join(history, 'current-attempt.json'), 16384));
  const head = json(privateFile(join(history, 'previous-claim.json'), 16384));
  const claim = json(privateFile(join(leaf, 'claim.json'), 16384)), found = claim.value;
  if (pointer.value.phase !== 'pending' || head.value.phase !== 'closed' || pointer.value.profile !== profile ||
      pointer.value.profilePathHash !== hash || found.request !== pointer.value.request || found.request === head.value.request)
    fail('Pending pointer, head and claim do not describe one newer run of this profile');
  if (!['claimed', 'ready', 'closing'].includes(found.phase) || found.terminal !== null || !found.engine || !found.runtime)
    fail('The claim is not an engine run left open');
  for (const key of fixed) if (!isDeepStrictEqual(found[key], pointer.value[key])) fail(`Claim ${key} differs from the pending pointer`);
  if (Buffer.compare(nativeBytes(found), claim.bytes)) fail('Claim is not in the native form');
  const receipts = join(history, found.request);
  privateDirectory(receipts);
  for (const leafName of ['activation.json', 'terminal.json', 'unused.json', 'proof.json'])
    if (!absent(join(receipts, leafName))) fail(`The run already has ${leafName}`);
  // A receipt this command wrote before stopping is finished, never rewritten.
  const written = absent(join(receipts, 'abandoned.json')) ? null : privateFile(join(receipts, 'abandoned.json'), 4 * 1024 * 1024);

  // Rebuild the capability exactly as the watchdog built it (exit.hpp prepare()).
  const headers = ledgers.map(role => privateFile(join(receipts, `family-${role}.log`)).bytes.subarray(0, headerSize));
  const recorded = headers[0].subarray(16, 80).toString('latin1');
  if (!/^[0-9a-f]{64}$/.test(recorded) || headers.some(header => header.subarray(16, 80).toString('latin1') !== recorded))
    fail('The ledgers do not record one capability digest');
  const previous = head.value.terminal, prior = { kind: previous.path.endsWith('/activation.json') ? 'activated'
    : previous.path.endsWith('/shared-baseline.json') ? 'shared' : 'terminal', path: previous.path, digest: previous.digest };
  const { group, pid, pidVersion, session, startId, uid } = found.engine;
  const runtime = { ...found.runtime, phase: 'starting' }, owner = join(profile, 'owner.lock');
  const guard = lstatSync(found.buildGuard, { throwIfNoEntry: false }) ? found.buildGuard
    : join(home, '.arbol', 'apps', 'arbol-browser', 'uses', found.build);
  const base = { format: 1, kind: 'host-finalization', bundle: `${found.buildRoot}/app/ArbolBrowser.app`,
    main: { group, pid, pidVersion, session, startId, uid },
    locks: { owner: { ...identity(owner), heldMode: 2, path: owner }, build: { ...identity(guard), heldMode: 1, path: found.buildGuard } },
    attempt: { ...found, phase: 'claimed', stage: 'untransferred', terminal: null, runtime },
    attemptPath: join(leaf, 'claim.json'), profileDirectory: identity(profile), profileRecord: identity(join(profile, 'profile.json')),
    profileRecordDigest: sha256(privateFile(join(profile, 'profile.json'), 65536).bytes),
    directories: { data: identity(join(profile, 'data')), userData: identity(join(profile, 'userData')) },
    receiptDirectory: { path: receipts, identity: identity(receipts) },
    family: ledgers.map((role, index) => ({ identity: identity(join(receipts, `family-${role}.log`)),
      nonce: headers[index].subarray(81, 145).toString('latin1'), path: join(receipts, `family-${role}.log`), role: index })),
    runtime, markerPath: join(profile, 'engine.json'), prior };
  const boot = execFileSync('/usr/sbin/sysctl', ['-n', 'kern.bootsessionuuid'], { encoding: 'utf8' }).trim().toLowerCase();
  const capability = [join(leaf, 'claim.json'), legacyClaimPath].flatMap(attemptPath => [{ ...base, attemptPath, bootSession: boot },
    { ...base, attemptPath }]).find(value => sha256(nativeBytes(value)) === recorded);
  if (!capability) fail('The rebuilt capability does not match the digest the ledgers record');
  if (!absent(join(receipts, 'shared-family.json'))) {
    const family = json(privateFile(join(receipts, 'shared-family.json'), 16384)).value;
    if (family.capabilityDigest !== recorded || family.request !== found.request) fail('shared-family.json names another capability');
  }

  // The primary and custody, and the profiles this family served.
  const served = [];
  let roles = null;
  for (const other of readdirSync(join(state, 'exit-evidence'))) {
    const path = join(state, 'exit-evidence', other, found.request, 'shared-owner.json');
    if (other === hash || absent(path)) continue;
    const record = json(privateFile(path, 262144)).value;
    if (record.kind !== 'shared-profile-owner' || record.group?.capabilityDigest !== recorded ||
        record.group?.claim?.request !== found.request || !isDeepStrictEqual(record.group.main, base.main))
      fail(`${path} names another family`);
    const pair = { primary: record.group.primary, custody: record.group.custody };
    if (roles && !isDeepStrictEqual(roles, pair)) fail('The served profiles name different primary or custody processes');
    roles = pair; served.push(record.storage.profile);
  }

  // Nothing of the run may be alive; the signed verifier proves it in full.
  // Darwin gives out a process number only when no process group holds it. A
  // process with another start on the old main's number is therefore a later
  // one, and a group with that number is its own, not the run's (owner
  // decision, 4 December 2026, BRW-D48). The condition is the verifier's
  // sweep's: the old main led its own group, and its number is read first.
  // A holder that is unread or has the run's start refuses; with the number
  // free the number and the group count in full.
  let holder;
  try { holder = loadPlatform().processIdentity(pid); }
  catch { fail('The process on the run\'s main number cannot be read'); }
  if (holder && String(holder.startId) === String(startId)) fail('The main process of the run is still alive');
  const laterGroup = holder !== null && group === pid;
  const live = laterGroup ? [] : execFileSync('/bin/ps', ['-axo', 'pid=,pgid='], { encoding: 'utf8' }).trim().split('\n')
    .map(line => line.trim().split(/\s+/).map(Number));
  if (live.some(([processId, processGroup]) => processGroup === group || processId === pid)) fail('A process of the run may still be alive');

  const marker = privateFile(join(profile, 'engine.json'), 65536), markerValue = JSON.parse(marker.bytes.toString('utf8'));
  if (markerValue.cleanExit !== false || markerValue.profileInstance !== found.profileInstance) fail('The marker is not this profile\'s dirty marker');
  const frontier = { format: 1, capabilityDigest: recorded, streams: ledgers.map((role, index) =>
    ledgerFrontier(join(receipts, `family-${role}.log`), index, recorded).stream) };
  const receipt = { format: 1, kind: 'abandoned-exit', disposition: 'dirty', request: found.request,
    profileInstance: found.profileInstance, profilePathHash: found.profilePathHash, profileDirectory: capability.profileDirectory,
    profileRecordDigest: capability.profileRecordDigest, build: found.build, sourceDigest: found.sourceDigest,
    productDigest: found.productDigest, candidateDigest: found.candidateDigest, capability, capabilityDigest: recorded,
    attempt: found, runtime: capability.runtime, main: capability.main, primary: roles?.primary ?? null, custody: roles?.custody ?? null,
    marker: { identity: identity(join(profile, 'engine.json')), digest: sha256(marker.bytes), value: markerValue },
    family: frontier, observedUs: Number(process.hrtime.bigint() / 1000n) };
  const receiptPath = join(receipts, 'abandoned.json');
  let receiptBytes = nativeBytes(receipt);
  if (written) {
    const value = JSON.parse(written.bytes.toString('utf8'));
    if (Buffer.compare(nativeBytes(value), written.bytes) || !Number.isSafeInteger(value.observedUs) || value.observedUs <= 0 ||
        !isDeepStrictEqual({ ...value, observedUs: 0 }, { ...receipt, observedUs: 0 }))
      fail('The existing abandoned.json is not this run\'s receipt');
    receiptBytes = written.bytes;
  }
  const closed = { ...found, phase: 'closed', terminal: { path: receiptPath, digest: sha256(receiptBytes) } };
  return { name, state, profile, leaf, history, receipts, pointer, head, claim, served: served.sort(), receiptBytes, receiptPath, written,
    closedBytes: nativeBytes(closed), recorded, ledgerBytes: frontier.streams.map(stream => readFileSync(stream.path)) };
}

const same = (a, b) => Buffer.compare(a.bytes, b.bytes) === 0;
function exclusiveWrite(path, bytes) {
  const fd = openSync(path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
  try { writeSync(fd, bytes); fsyncSync(fd); }
  catch (error) { closeSync(fd); try { unlinkSync(path); } catch {} throw error; }
  closeSync(fd);
}
function syncDirectory(path) { const fd = openSync(path, constants.O_RDONLY); try { fsyncSync(fd); } finally { closeSync(fd); } }

function apply(before) {
  const platform = loadPlatform(), held = [];
  const lock = path => { const h = platform.tryLock(path); if (!h) fail(`Locked: ${path}`); held.push(h); h.assertIdentity(); };
  try {
    // The starter's order: startup arbitration before the owner locks (start.ts).
    lock(join(before.state, 'registry.lock'));
    lock(join(before.leaf, 'startup.lock'));
    lock(join(before.profile, 'owner.lock'));
    for (const other of before.served) lock(join(other, 'owner.lock'));
    lock(join(before.leaf, 'claim.lock'));
    const now = observe(before.name);
    if (!same(now.pointer, before.pointer) || !same(now.head, before.head) || !same(now.claim, before.claim) ||
        now.served.join('\0') !== before.served.join('\0') || now.recorded !== before.recorded ||
        now.ledgerBytes.some((bytes, index) => Buffer.compare(bytes, before.ledgerBytes[index])))
      fail('History changed while the locks were taken; nothing written');
    // The observation time differs; everything else must be the same receipt.
    const strip = bytes => { const value = JSON.parse(bytes.toString('utf8')); delete value.observedUs; return value; };
    if (!isDeepStrictEqual(strip(now.receiptBytes), strip(before.receiptBytes))) fail('The receipt changed while the locks were taken; nothing written');
    if (before.written ? !now.written || !same(now.written, before.written) : now.written)
      fail('abandoned.json changed while the locks were taken; nothing written');
    if (!now.written) { exclusiveWrite(now.receiptPath, now.receiptBytes); syncDirectory(now.receipts); }
    const target = join(now.leaf, 'claim.json'), temporary = join(now.leaf, `.claim-close-${process.pid}-${Date.now()}`);
    exclusiveWrite(temporary, now.closedBytes);
    try {
      if (!same(privateFile(target, 16384), now.claim)) fail('claim.json changed; the receipt is written, the claim is not');
      renameSync(temporary, target);
    } catch (error) { try { unlinkSync(temporary); } catch {} throw error; }
    syncDirectory(now.leaf);
    const written = privateFile(target, 16384);
    if (Buffer.compare(written.bytes, now.closedBytes) || (lstatSync(target).mode & 0o7777) !== 0o600) fail('Written claim differs');
    for (const h of held) h.assertIdentity();
    return now;
  } finally { for (const h of held.reverse()) h.release(); }
}

const args = process.argv.slice(2), at = args.indexOf('--profile');
if (at < 0 || !args[at + 1] || args.some((arg, i) => !['--profile', '--apply'].includes(arg) && i !== at + 1))
  fail('Usage: close-abandoned-run.mjs --profile <name> [--apply]');
let observed = observe(args[at + 1]);
if (args.includes('--apply')) observed = apply(observed);
console.log(JSON.stringify({ profile: observed.name, request: JSON.parse(observed.claim.bytes.toString('utf8')).request,
  capabilityDigest: observed.recorded, served: observed.served, receipt: observed.receiptPath,
  receiptSha256: sha256(observed.receiptBytes), claimSha256: sha256(observed.closedBytes), applied: args.includes('--apply') }, null, 2));
