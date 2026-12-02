#!/usr/bin/env node
/** One-time carry-over of each profile's closed claim from its /tmp runtime
 * folder into ~/.arbol/runtime/browser/<hash>/ (BRW-0.20, BRW-D49).
 *
 * Builds before BRW-D49 kept claim.json in /private/tmp/ab-<uid>/<hash>/, where
 * the macOS /tmp cleaner deletes it. The release that moves the folder reads only
 * the new place, so each profile's current claim must be carried over once. For
 * every profile whose /tmp folder holds a claim, this command checks that the
 * claim is this profile's, closed and in the native claim form. With --apply,
 * under the registry lock, the old and new startup locks, the profile's owner
 * lock and the old and new claim locks (the starter's order), it rechecks
 * everything and copies claim.json, and the claim's own launch record when
 * present, byte for byte into the new folder: a private temporary file with
 * O_EXCL, fsync, then a hard link that fails if the name exists. It never
 * removes the /tmp copies, never replaces a different claim already in the new
 * place and never signals a process. The unchanged verifier checks the result in
 * full; this command grants no trust of its own.
 *
 * Usage: node scripts/move-runtime-claims.mjs [--apply]
 * Without --apply it only prints what it would carry. */
import { createHash } from 'node:crypto';
import { closeSync, constants, fsyncSync, linkSync, lstatSync, mkdirSync, openSync, readFileSync, readdirSync, realpathSync,
  unlinkSync, writeSync } from 'node:fs';
import { userInfo } from 'node:os';
import { join } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { loadPlatform } from '../dist/lib/runtime/platform.js';

const fail = message => { throw new Error(message); };
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');

/** The native claim form (attempt.hpp bytes()), as restore-lost-claim.mjs checks it. */
function nativeBytes(value) {
  const nativeOrder = (a, b) => a.localeCompare(b, 'en', { sensitivity: 'base', numeric: true });
  const sort = item => {
    if (Array.isArray(item)) return item.map(sort);
    if (!item || typeof item !== 'object') return item;
    const keys = Object.keys(item).sort();
    if (keys.join('\0') !== [...keys].sort(nativeOrder).join('\0')) fail('Claim keys would sort differently natively');
    return Object.fromEntries(keys.map(key => [key, sort(item[key])]));
  };
  const bytes = Buffer.from(JSON.stringify(sort(value)).replaceAll('/', '\\/') + '\n', 'utf8');
  if (!isDeepStrictEqual(JSON.parse(bytes.toString('utf8')), value)) fail('Native claim form does not round-trip');
  return bytes;
}
function absent(path) {
  try { lstatSync(path); return false; } catch (error) { if (error.code === 'ENOENT') return true; throw error; }
}
function privateDirectory(path, exact = true) {
  const stat = lstatSync(path);
  if (!stat.isDirectory() || stat.uid !== userInfo().uid || realpathSync(path) !== path ||
      (exact ? (stat.mode & 0o7777) !== 0o700 : (stat.mode & 0o077)))
    fail(`Unsafe directory ${path}`);
}
function privateFile(path, limit = 16384) {
  const stat = lstatSync(path);
  if (!stat.isFile() || stat.uid !== userInfo().uid || (stat.mode & 0o7777) !== 0o600 || stat.nlink !== 1 || stat.size > limit)
    fail(`Unsafe file ${path}`);
  return { path, bytes: readFileSync(path) };
}
const same = (a, b) => Buffer.compare(a.bytes, b.bytes) === 0;

function places() {
  const home = userInfo().homedir;
  if (realpathSync(home) !== home) fail('Account home must be canonical');
  if (realpathSync('/tmp') !== '/private/tmp') fail('/tmp is not the system alias');
  const arbol = join(home, '.arbol'), runtime = join(arbol, 'runtime'), parent = join(runtime, 'browser');
  return { arbol, runtime, parent, state: join(arbol, 'browser'), legacy: `/private/tmp/ab-${userInfo().uid}` };
}

/** One profile's claim in its /tmp folder and the state of its new folder, read without changing anything. */
function observe(name) {
  const p = places(), profile = join(p.state, 'profiles', name);
  privateDirectory(p.state, false); privateDirectory(join(p.state, 'profiles'), false); privateDirectory(profile, false);
  const hash = sha256(Buffer.from(profile, 'utf8')), leafName = hash.slice(0, 32);
  const oldLeaf = join(p.legacy, leafName), newLeaf = join(p.parent, leafName);
  if (absent(join(oldLeaf, 'claim.json'))) return { name, profile, hash, oldLeaf, newLeaf, carry: [] };
  privateDirectory(p.legacy); privateDirectory(oldLeaf);
  const claim = privateFile(join(oldLeaf, 'claim.json')), value = JSON.parse(claim.bytes.toString('utf8'));
  if (value.profile !== profile || value.profilePathHash !== hash || value.phase !== 'closed' || !value.terminal ||
      !/^req_[A-Za-z0-9_-]{22}$/.test(value.request ?? '') || Buffer.compare(nativeBytes(value), claim.bytes))
    fail(`${name}: the /tmp claim is not this profile's closed claim in the native form`);
  const carry = [{ file: 'claim.json', source: claim }];
  const launch = `launch-${value.request}.json`;
  if (!absent(join(oldLeaf, launch))) carry.push({ file: launch, source: privateFile(join(oldLeaf, launch)) });
  for (const folder of [p.runtime, p.parent, newLeaf]) if (!absent(folder)) privateDirectory(folder, folder !== p.runtime);
  for (const item of carry) {
    const target = join(newLeaf, item.file);
    item.present = !absent(target);
    if (item.present && !same(privateFile(target), item.source)) fail(`${name}: a different ${item.file} is already in the new folder`);
  }
  return { name, profile, hash, oldLeaf, newLeaf, carry, request: value.request };
}

function ensureFolder(path, exact) {
  try { mkdirSync(path, { mode: 0o700 }); } catch (error) { if (error.code !== 'EEXIST') throw error; }
  privateDirectory(path, exact);
}
function syncDirectory(path) { const fd = openSync(path, constants.O_RDONLY); try { fsyncSync(fd); } finally { closeSync(fd); } }
function publish(directory, file, bytes) {
  const temporary = join(directory, `.carry-${process.pid}-${Date.now()}-${file}`);
  const fd = openSync(temporary, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
  try { writeSync(fd, bytes); fsyncSync(fd); } finally { closeSync(fd); }
  try { linkSync(temporary, join(directory, file)); } finally { unlinkSync(temporary); }
  syncDirectory(directory);
}

function apply(before) {
  const p = places(), platform = loadPlatform(), held = [];
  const lock = path => { const h = platform.tryLock(path); if (!h) fail(`Locked: ${path}`); held.push(h); h.assertIdentity(); };
  try {
    ensureFolder(p.runtime, false); ensureFolder(p.parent, true); ensureFolder(before.newLeaf, true);
    // The starter's order: registry, startup arbitration, owner, then the claim.
    lock(join(p.state, 'registry.lock'));
    lock(join(before.oldLeaf, 'startup.lock'));
    lock(join(before.newLeaf, 'startup.lock'));
    lock(join(before.profile, 'owner.lock'));
    lock(join(before.oldLeaf, 'claim.lock'));
    lock(join(before.newLeaf, 'claim.lock'));
    const now = observe(before.name);
    if (now.carry.length !== before.carry.length || now.carry.some((item, i) => item.file !== before.carry[i].file ||
        !same(item.source, before.carry[i].source))) fail(`${before.name}: the /tmp claim changed while the locks were taken; nothing written`);
    for (const item of now.carry) {
      if (!item.present) publish(now.newLeaf, item.file, item.source.bytes);
      const written = privateFile(join(now.newLeaf, item.file));
      if (!same(written, item.source)) fail(`${before.name}: carried ${item.file} differs`);
    }
    for (const h of held) h.assertIdentity();
    return now;
  } finally { for (const h of held.reverse()) h.release(); }
}

const args = process.argv.slice(2);
if (args.some(arg => arg !== '--apply')) fail('Usage: move-runtime-claims.mjs [--apply]');
const p = places(), profiles = readdirSync(join(p.state, 'profiles')).filter(name => /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(name) &&
  !absent(join(p.state, 'profiles', name, 'profile.json'))).sort();
const results = [];
for (const name of profiles) {
  let observed = observe(name);
  if (observed.carry.length && args.includes('--apply')) observed = apply(observed);
  results.push({ profile: name, from: observed.oldLeaf, to: observed.newLeaf,
    files: observed.carry.map(item => ({ file: item.file, sha256: sha256(item.source.bytes), alreadyPresent: !!item.present })) });
}
// Claims in /tmp that no current profile owns are left where they are.
const known = new Set(results.map(result => result.from.split('/').pop()));
const unmatched = absent(p.legacy) ? [] : readdirSync(p.legacy).filter(leaf => !known.has(leaf) && !absent(join(p.legacy, leaf, 'claim.json')));
console.log(JSON.stringify({ applied: args.includes('--apply'), profiles: results, unmatched }, null, 2));
