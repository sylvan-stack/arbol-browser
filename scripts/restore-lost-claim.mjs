#!/usr/bin/env node
/** One-time repair for a Browser profile whose closed claim the macOS /tmp
 * cleaner deleted (BRW-0.18, BRW-D47).
 *
 * A finished run's closed claim follows exactly from that run's own exit
 * receipt: the clean-exit journal's ordinary.attempt (proof.json), or the dirty
 * terminal.json attempt, with phase "closed" and terminal {path, digest}. This
 * command rebuilds it and checks it against the receipt, the capability and
 * the pending pointer. With --apply it publishes it as claim.json, in the
 * native claim form, under the Browser's registry, startup, owner and claim
 * locks, only while claim.json is absent and the history is unchanged. Besides
 * claim.json it creates only a missing startup.lock or claim.lock, as the
 * Browser itself does. The unchanged verifier checks the result in full, so
 * a wrong rebuild is refused there; this command grants no trust of its own.
 *
 * Usage: node scripts/restore-lost-claim.mjs --profile <name> [--apply]
 * Without --apply it only prints what it would write. */
import { createHash } from 'node:crypto';
import { closeSync, constants, fsyncSync, lstatSync, openSync, readFileSync, realpathSync, renameSync, unlinkSync,
  writeSync } from 'node:fs';
import { userInfo } from 'node:os';
import { basename, join } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { loadPlatform } from '../dist/lib/runtime/platform.js';

const fail = message => { throw new Error(message); };
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
// The fixed fields of a claim (attempt.hpp immutable()).
const fixed = ['format', 'request', 'nonce', 'profile', 'profileInstance', 'profilePathHash', 'build', 'buildRoot',
  'buildGuard', 'sourceDigest', 'productDigest', 'candidateDigest', 'expires', 'starter'];
const claimKeys = [...fixed, 'phase', 'stage', 'bootstrap', 'engine', 'runtime', 'terminal'];
const runtimeBinding = ['wire', 'profile', 'profileInstance', 'profilePathHash', 'instance', 'nonce', 'pid',
  'processStartId', 'build', 'contract', 'agentSocket', 'managementSocket'];

/** The native claim form (attempt.hpp bytes()): NSJSONSerialization with
 * sorted keys, escaped slashes and one trailing newline. That encoder sorts
 * keys case-insensitively and numerically and writes fractions with 17
 * significant digits, so a claim is refused when either would differ from
 * what this encoder writes. */
function nativeBytes(value) {
  const nativeOrder = (a, b) => a.localeCompare(b, 'en', { sensitivity: 'base', numeric: true });
  const sort = item => {
    if (Array.isArray(item)) return item.map(sort);
    if (!item || typeof item !== 'object') return item;
    const keys = Object.keys(item).sort();
    if (keys.join('\0') !== [...keys].sort(nativeOrder).join('\0')) fail('Claim keys would sort differently natively');
    return Object.fromEntries(keys.map(key => [key, sort(item[key])]));
  };
  const text = JSON.stringify(sort(value), (_key, item) => {
    if (typeof item === 'number') {
      const plain = String(item), significant = Number.isInteger(item) ? plain
        : item.toPrecision(17).replace(/(\.\d*?)0+$/, '$1').replace(/\.$/, '');
      if (!Number.isFinite(item) || /e/i.test(plain) || significant !== plain) fail('Claim number would be written differently natively');
    }
    return item;
  });
  const bytes = Buffer.from(text.replaceAll('/', '\\/') + '\n', 'utf8');
  if (!isDeepStrictEqual(JSON.parse(bytes.toString('utf8')), value)) fail('Native claim form does not round-trip');
  return bytes;
}

function privateDirectory(path, exact = false) {
  const stat = lstatSync(path);
  if (!stat.isDirectory() || stat.uid !== userInfo().uid || (stat.mode & 0o077) || realpathSync(path) !== path ||
      (exact && (stat.mode & 0o7777) !== 0o700))
    fail(`Unsafe directory ${path}`);
  return stat;
}
function privateFile(path, limit = 8 * 1024 * 1024) {
  const stat = lstatSync(path);
  if (!stat.isFile() || stat.uid !== userInfo().uid || (stat.mode & 0o077) || stat.nlink !== 1 || stat.size > limit)
    fail(`Unsafe file ${path}`);
  const bytes = readFileSync(path);
  return { path, bytes, value: JSON.parse(bytes.toString('utf8')) };
}
function absent(path) {
  try { lstatSync(path); return false; } catch (error) { if (error.code === 'ENOENT') return true; throw error; }
}

/** Every path and record the rebuild depends on, read without changing anything. */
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
  const pointer = privateFile(join(history, 'current-attempt.json')), head = privateFile(join(history, 'previous-claim.json'));
  if (pointer.value.phase !== 'pending' || head.value.phase !== 'closed' || pointer.value.request === head.value.request ||
      pointer.value.profile !== profile || pointer.value.profilePathHash !== hash || head.value.profilePathHash !== hash)
    fail('Pending pointer and head do not describe one newer run of this profile');
  const receipts = join(history, pointer.value.request);
  privateDirectory(receipts);
  const clean = !absent(join(receipts, 'activation.json')), dirty = !absent(join(receipts, 'terminal.json'));
  if (clean === dirty || !absent(join(receipts, 'unused.json'))) fail('The run must have exactly one clean or dirty exit receipt');
  const receipt = privateFile(join(receipts, clean ? 'activation.json' : 'terminal.json'));
  const r = receipt.value;
  let attempt, capability, journal = null;
  if (clean) {
    journal = privateFile(join(receipts, 'proof.json'));
    if (r.kind !== 'activated-exit' || r.journal?.path !== journal.path || r.journal?.digest !== sha256(journal.bytes) ||
        journal.value.kind !== 'post-exit-journal' || journal.value.capabilityDigest !== r.capabilityDigest)
      fail('Clean exit receipt and its journal disagree');
    capability = journal.value.capability; attempt = journal.value.ordinary?.attempt;
    if (attempt?.phase !== 'closing' || attempt?.stage !== 'admitted') fail('Clean journal attempt is not a closing, admitted run');
  } else {
    if (r.kind !== 'terminal-exit' || r.disposition !== 'dirty') fail('Dirty exit receipt has another kind');
    capability = r.capability; attempt = r.attempt;
  }
  if (r.capabilityDigest !== sha256(nativeBytes(capability))) fail('Capability does not match its recorded digest');
  if (capability.receiptDirectory?.path !== receipts ||
      (capability.attemptPath !== join(leaf, 'claim.json') && capability.attemptPath !== legacyClaimPath))
    fail('Capability names another receipt folder or claim path');
  for (const key of ['request', 'profileInstance', 'profilePathHash', 'build', 'sourceDigest', 'productDigest', 'candidateDigest'])
    if (r[key] !== pointer.value[key]) fail(`Receipt ${key} differs from the pending pointer`);
  // The capability's attempt is the same run with the same processes.
  for (const key of fixed) if (!isDeepStrictEqual(capability.attempt?.[key], attempt[key])) fail(`Capability attempt ${key} differs`);
  for (const key of ['engine', 'bootstrap']) if (!isDeepStrictEqual(capability.attempt?.[key], attempt[key])) fail(`Capability ${key} differs`);
  const order = ['starting', 'ready', 'closing'];
  if (!attempt.runtime || runtimeBinding.some(key => !isDeepStrictEqual(capability.runtime?.[key], attempt.runtime[key])) ||
      order.indexOf(attempt.runtime.phase) < order.indexOf(capability.runtime?.phase))
    fail('Runtime binding differs from the capability');
  const claim = { ...attempt, phase: 'closed', terminal: { path: receipt.path, digest: sha256(receipt.bytes) } };
  if (Object.keys(claim).sort().join() !== [...claimKeys].sort().join()) fail('Rebuilt claim has other fields');
  for (const key of fixed) if (!isDeepStrictEqual(claim[key], pointer.value[key])) fail(`Rebuilt claim ${key} differs from the pending pointer`);
  return { name, state, profile, leaf, history, pointer, head, receipt, journal, claim, bytes: nativeBytes(claim) };
}

const same = (a, b) => a === b || (a && b && Buffer.compare(a.bytes, b.bytes) === 0);

function apply(before) {
  const platform = loadPlatform(), held = [];
  const lock = path => { const h = platform.tryLock(path); if (!h) fail(`Locked: ${path}`); held.push(h); h.assertIdentity(); };
  try {
    // The starter's order: startup arbitration before the owner lock (start.ts).
    lock(join(before.state, 'registry.lock'));
    lock(join(before.leaf, 'startup.lock'));
    lock(join(before.profile, 'owner.lock'));
    lock(join(before.leaf, 'claim.lock'));
    const target = join(before.leaf, 'claim.json');
    if (!absent(target)) fail('claim.json appeared; nothing written');
    const now = observe(before.name);
    if (!same(now.pointer, before.pointer) || !same(now.head, before.head) || !same(now.receipt, before.receipt) ||
        !(before.journal === null ? now.journal === null : same(now.journal, before.journal)) ||
        Buffer.compare(now.bytes, before.bytes)) fail('History changed while the locks were taken; nothing written');
    const temporary = join(before.leaf, `.claim-restore-${process.pid}-${Date.now()}`);
    const fd = openSync(temporary, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
    try { writeSync(fd, before.bytes); fsyncSync(fd); }
    catch (error) { closeSync(fd); try { unlinkSync(temporary); } catch {} throw error; }
    closeSync(fd);
    try {
      if (!absent(target)) fail('claim.json appeared; nothing written');
      renameSync(temporary, target);
    } catch (error) { try { unlinkSync(temporary); } catch {} throw error; }
    const directory = openSync(before.leaf, constants.O_RDONLY); try { fsyncSync(directory); } finally { closeSync(directory); }
    const written = privateFile(target);
    if (Buffer.compare(written.bytes, before.bytes) || (lstatSync(target).mode & 0o7777) !== 0o600) fail('Written claim differs');
    for (const h of held) h.assertIdentity();
  } finally { for (const h of held.reverse()) h.release(); }
}

const args = process.argv.slice(2), at = args.indexOf('--profile');
if (at < 0 || !args[at + 1] || args.some((arg, i) => !['--profile', '--apply'].includes(arg) && i !== at + 1))
  fail('Usage: restore-lost-claim.mjs --profile <name> [--apply]');
const observed = observe(args[at + 1]);
if (!absent(join(observed.leaf, 'claim.json'))) fail('claim.json exists; nothing to restore');
const summary = { profile: observed.name, request: observed.claim.request, build: observed.claim.build,
  exit: basename(observed.receipt.path), terminalDigest: observed.claim.terminal.digest,
  claimPath: join(observed.leaf, 'claim.json'), claimSha256: sha256(observed.bytes), applied: false };
if (args.includes('--apply')) { apply(observed); summary.applied = true; }
console.log(JSON.stringify(summary, null, 2));
