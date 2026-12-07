import { createHash, randomBytes } from 'node:crypto';
import { lstatSync, realpathSync } from 'node:fs';
import { lstat, mkdir, realpath, rename, unlink } from 'node:fs/promises';
import { userInfo } from 'node:os';
import { join } from 'node:path';
import { performance } from 'node:perf_hooks';
import { setTimeout } from 'node:timers/promises';
import type { Contract } from '../contracts/generated.js';
import { validator } from '../contracts/schema.js';
import { unavailable } from '../contracts/errors.js';
import { ownerUid, privateFile, identity, sameIdentity, statOrAbsent, profileUnavailable, type Identity } from '../profiles/paths.js';
import { assertProfile, assertProfileSync, readJson, writeNewFile, type ProfileSnapshot } from '../profiles/records.js';
import { ownerLock, type OwnerLease } from '../profiles/locking.js';
import type { HeldLock, PlatformPort, ProcessIdentity } from './platform.js';

/** A stored record can describe signed predecessor evidence, never a compatible live endpoint. */
export type RuntimeRecord = Readonly<Contract<'wire.StoredRuntimeRecord'>>;
export const now = (): number => performance.now();
export const token = (prefix: string): string => `${prefix}_${randomBytes(16).toString('base64url')}`;
export const startupDeadline = (): number => now() + 60000;
export function assertTime(deadline: number): void { if (now() >= deadline) throw unavailable('browser'); }
export function sameProcess(a: ProcessIdentity, b: ProcessIdentity): boolean {
  return a.pid === b.pid && a.uid === b.uid && a.startId === b.startId;
}
export function recordProcess(record: RuntimeRecord): ProcessIdentity {
  return { pid: record.pid, uid: ownerUid(), startId: record.processStartId };
}
/** The process that now holds a recorded number. The platform reports another
 * user's process from a narrower read than the owner's own. With a different
 * start it is a replacement; with the recorded start nothing is settled. */
export function recordedHolder(pid: number, startId: string, platform: PlatformPort): ProcessIdentity | null {
  const observed = platform.processIdentity(pid);
  if (observed && observed.uid !== ownerUid() && observed.startId === startId) throw profileUnavailable();
  return observed;
}
export function originalAlive(record: RuntimeRecord, platform: PlatformPort): boolean {
  const observed = recordedHolder(record.pid, record.processStartId, platform);
  const alive = observed !== null && sameProcess(observed, recordProcess(record));
  if (alive && record.contract !== 2) throw profileUnavailable(); // An older live instance must exit through its own Build.
  return alive;
}
export interface RuntimeLocation {
  readonly profile: ProfileSnapshot; readonly parent: string; readonly leaf: string; readonly hash: string;
  readonly agent: string; readonly management: string; readonly record: string;
  assert(): Promise<void>;
  assertSync(): void;
}
async function privateDirectory(path: string): Promise<Identity> {
  const st = await lstat(path);
  if (!st.isDirectory() || st.uid !== ownerUid() || (st.mode & 0o7777) !== 0o700) throw profileUnavailable();
  return identity(st);
}
function privateDirectorySync(path: string): Identity {
  const st = lstatSync(path);
  if (!st.isDirectory() || st.uid !== ownerUid() || (st.mode & 0o7777) !== 0o700) throw profileUnavailable();
  return identity(st);
}
/** The account's canonical home and its owner-only `~/.arbol` and `~/.arbol/runtime`
 * folders (ARC-5). The Browser's runtime folders live in `~/.arbol/runtime/browser/`,
 * out of reach of the macOS /tmp cleaner (BRW-D49). */
export function runtimeParents(): { arbol: string; runtime: string; parent: string } {
  const account = userInfo();
  if (account.uid !== ownerUid() || !account.homedir.startsWith('/') || realpathSync(account.homedir) !== account.homedir)
    throw profileUnavailable();
  const arbol = join(account.homedir, '.arbol'), runtime = join(arbol, 'runtime');
  return { arbol, runtime, parent: join(runtime, 'browser') };
}
/** The run's recorded /tmp claim path of a Build before BRW-D49, for the same profile hash. */
export function legacyRuntimeLeaf(hash: string): string { return `/private/tmp/ab-${ownerUid()}/${hash.slice(0, 32)}`; }
async function ownerOnlyFolder(path: string, create: boolean): Promise<boolean> {
  let st = await statOrAbsent(path);
  if (!st) {
    if (!create) return false;
    try { await mkdir(path, { mode: 0o700 }); }
    catch (error) { if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error; }
    st = await lstat(path);
  }
  if (!st.isDirectory() || st.uid !== ownerUid() || (st.mode & 0o077) || await realpath(path) !== path) throw profileUnavailable();
  return true;
}
/** All browser-owned descendants are checked with lstat and retained identities. */
export async function runtimeLocation(profile: ProfileSnapshot, create = false): Promise<RuntimeLocation | undefined> {
  await assertProfile(profile);
  const { arbol, runtime, parent } = runtimeParents();
  for (const folder of [arbol, runtime]) if (!await ownerOnlyFolder(folder, create && folder === runtime)) return undefined;
  const hash = createHash('sha256').update(profile.paths.root, 'utf8').digest('hex');
  const leaf = join(parent, hash.slice(0, 32));
  for (const path of [parent, leaf]) {
    if (!await statOrAbsent(path)) {
      if (!create) return undefined;
      try { await mkdir(path, { mode: 0o700 }); }
      catch (error) { if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error; }
    }
    await privateDirectory(path);
    if (await realpath(path) !== path) throw profileUnavailable();
  }
  const parentIdentity = await privateDirectory(parent), leafIdentity = await privateDirectory(leaf);
  const agent = join(leaf, 'agent.sock'), management = join(leaf, 'manage.sock');
  if ([agent, management].some(path => Buffer.byteLength(path, 'utf8') + 1 > 104)) throw profileUnavailable();
  const location: RuntimeLocation = Object.freeze({ profile, parent, leaf, hash, agent, management,
    record: join(leaf, 'runtime.json'), async assert() {
      if (!sameIdentity(parentIdentity, await privateDirectory(parent)) ||
          !sameIdentity(leafIdentity, await privateDirectory(leaf)) || await realpath(leaf) !== leaf)
        throw profileUnavailable();
      await assertProfile(profile);
    },
    assertSync() {
      if (!sameIdentity(parentIdentity, privateDirectorySync(parent)) ||
          !sameIdentity(leafIdentity, privateDirectorySync(leaf)) || realpathSync(leaf) !== leaf)
        throw profileUnavailable();
      assertProfileSync(profile);
    },
  });
  await location.assert(); return location;
}
export async function readRuntime(location: RuntimeLocation): Promise<RuntimeRecord | undefined> {
  await location.assert();
  if (!await statOrAbsent(location.record)) return undefined;
  const { value } = await readJson(location.record, 16384);
  if (!validator('wire.StoredRuntimeRecord')(value) || value.profile !== location.profile.record.id ||
      value.profileInstance !== location.profile.record.instance || value.profilePathHash !== location.hash ||
      value.agentSocket !== location.agent || value.managementSocket !== location.management) throw profileUnavailable();
  await location.assert(); return Object.freeze({ ...value });
}
export async function assertSocket(location: RuntimeLocation, path: string): Promise<void> {
  await location.assert();
  if (path !== location.agent && path !== location.management) throw profileUnavailable();
  const st = await lstat(path);
  if (!st.isSocket() || st.uid !== ownerUid() || (st.mode & 0o7777) !== 0o600 || st.nlink !== 1) throw profileUnavailable();
  await location.assert();
}
async function unchanged(location: RuntimeLocation, previous: RuntimeRecord | undefined): Promise<void> {
  if (JSON.stringify(await readRuntime(location)) !== JSON.stringify(previous)) throw profileUnavailable();
}
export interface PreviousExit {
  /** Must account for original main AND all helpers (including after main death).
   * Group emptiness alone is insufficient without trusted containment evidence. */
  assertExited(profile: ProfileSnapshot, previous: RuntimeRecord | undefined, owner?: OwnerLease): Promise<void>;
}
export interface InstanceAcquisition {
  /** Production uses the actual native short claim transaction. No engine or
   * marker access is permitted by this callback or by acquisition itself. */
  assertAdmission(): Promise<void>;
  /** Optional read-only assertion before acquiring or inspecting ownership. */
  assertContinuity?(): Promise<void>;
  /** Additional profile storage is prepared under the same Owner before any
   * new runtime record is visible to other processes. */
  prepare?(owner: OwnerLease): Promise<void>;
  /** Once production ownership is acquired, failed preparation retains the
   * actual guard and enters native unwind instead of the Foundation release. */
  failed(owner: OwnerLease): Promise<never>;
}
/** Only the host takes exclusive data ownership. A starter never retains this
 * lock while waiting for a LaunchServices host to acquire it. */
export async function acquireInstance(profile: ProfileSnapshot, platform: PlatformPort, build: string,
  previousExit: PreviousExit, deadline: number, acquisition?: InstanceAcquisition): Promise<InstanceOwner | null> {
  assertTime(deadline);
  if (!validator('browser.Build')(build)) throw profileUnavailable();
  const inspect = () => acquisition?.assertContinuity ? acquisition.assertContinuity() : acquisition?.assertAdmission();
  await inspect(); assertTime(deadline);
  const owner = await ownerLock(profile, platform, false, Math.min(deadline, now() + 10000));
  if (!owner) return null;
  try {
    await inspect(); await owner.assert();
    const location = await runtimeLocation(profile, true);
    if (!location) throw profileUnavailable();
    const previous = await readRuntime(location);
    if (previous && originalAlive(previous, platform)) throw profileUnavailable();
    await previousExit.assertExited(profile, previous, owner);
    await owner.assert(); await unchanged(location, previous); assertTime(deadline);
    // Unknown/stale socket identity never licenses removal while its owner lives.
    for (const path of [location.agent, location.management]) {
      if (await statOrAbsent(path)) {
        if (!previous) throw profileUnavailable();
        await assertSocket(location, path); await owner.assert();
        if (originalAlive(previous, platform)) throw profileUnavailable();
        await acquisition?.assertAdmission(); await unlink(path);
      }
    }
    if (acquisition?.prepare) {
      await acquisition.prepare(owner);
      await owner.assert(); await unchanged(location, previous); assertTime(deadline);
    }
    const own = platform.processIdentity(process.pid);
    if (!own || own.uid !== ownerUid()) throw profileUnavailable();
    const record: RuntimeRecord = Object.freeze({ wire: 1, profile: profile.record.id,
      profileInstance: profile.record.instance, profilePathHash: location.hash, instance: token('ins'),
      nonce: randomBytes(32).toString('base64url'), pid: own.pid, processStartId: own.startId,
      build, contract: 2, phase: 'starting', agentSocket: location.agent, managementSocket: location.management });
    let current = previous;
    const publish = async (next: RuntimeRecord) => {
      await owner.assert(); await unchanged(location, current);
      if (!validator('wire.RuntimeRecord')(next)) throw profileUnavailable();
      const temporary = join(location.leaf, `.runtime-${randomBytes(16).toString('hex')}`);
      await writeNewFile(temporary, JSON.stringify(next) + '\n');
      await owner.assert(); await unchanged(location, current);
      await rename(temporary, location.record);
      current = next; await location.assert();
    };
    await acquisition?.assertAdmission(); await publish(record);
    let phase: RuntimeRecord['phase'] = 'starting';
    return Object.freeze({ owner, location, previous, get record() { return current!; },
      async phase(next: 'ready' | 'closing') {
        if (phase === 'closing' || (next === 'ready' && phase !== 'starting')) throw profileUnavailable();
        if (next === 'ready') {
          await assertSocket(location, location.agent); await assertSocket(location, location.management);
        }
        phase = next; await publish(Object.freeze({ ...current!, phase: next }));
      },
    });
  } catch (error) { if (acquisition) return acquisition.failed(owner); owner.release(); throw error; }
}
export interface InstanceOwner {
  readonly owner: OwnerLease; readonly location: RuntimeLocation; readonly record: RuntimeRecord;
  readonly previous?: RuntimeRecord | undefined;
  phase(next: 'ready' | 'closing'): Promise<void>;
}
/** The stable startup lock can only be acquired within the contention bound.
 * Signed callers that already encountered a holder may observe its runtime
 * through the original command deadline, without gaining launch authority. */
export function startupArbitration(location: RuntimeLocation, platform: PlatformPort, deadline: number): Promise<HeldLock>;
export function startupArbitration(location: RuntimeLocation, platform: PlatformPort, deadline: number,
  observeThrough: number): Promise<HeldLock | RuntimeRecord>;
export async function startupArbitration(location: RuntimeLocation, platform: PlatformPort,
  deadline: number, observeThrough?: number): Promise<HeldLock | RuntimeRecord> {
  const limit = Math.min(deadline, now() + 10000);
  let contended = false;
  do {
    if (observeThrough !== undefined) assertTime(observeThrough);
    await location.assert();
    if (now() < limit || !contended || observeThrough === undefined) {
      assertTime(limit);
      const held = platform.tryLock(join(location.leaf, 'startup.lock'));
      if (held) {
        try { held.assertIdentity(); await location.assert(); return held; }
        catch (error) { held.release(); throw error; }
      }
      contended = true;
    }
    if (observeThrough !== undefined) {
      const record = await readRuntime(location);
      assertTime(observeThrough);
      if (record && originalAlive(record, platform)) return record;
    }
    await setTimeout(Math.min(25, Math.max(1, (observeThrough ?? limit) - now())));
  } while (now() < (observeThrough ?? limit));
  throw profileUnavailable();
}
/** Never infer previous engine closure from an available owner flock. */
export const neverOpenedExit: PreviousExit = Object.freeze({ async assertExited(profile: ProfileSnapshot, previous: RuntimeRecord | undefined) {
  if (previous || await statOrAbsent(profile.paths.engine)) throw profileUnavailable();
} });
