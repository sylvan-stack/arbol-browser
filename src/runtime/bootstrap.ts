import { assertSharedProfileRuntime, isHostCustody, noteHostStartup, prepareArmedHostSnapshot, prepareSharedProfileConstruction,
  prepareStartupConstructionSnapshot, type HostCustody, type SharedProfileRuntime } from './custody.js';
import { assertAdoptedBuildClosing, assertAdoptedBuildContinuity } from './build-lease.js';
import { unavailable } from '../contracts/errors.js';
import type { CommandPorts } from './ports.js';

/** ABR-1 has no production native adapter, watchdog, qualified manifest or host.
 * There are intentionally no Electron imports or page/shell constructors here.
 * Later startup must replace this refusal with qualified preflight before any
 * view can be created; a JavaScript shield or support.node is never readiness. */
export async function preflightPageAdmission(): Promise<never> {
  throw unavailable('browser');
}

export const foundationPorts: CommandPorts = Object.freeze({
  process: Object.freeze({
    open: async () => preflightPageAdmission(),
    close: async () => { throw unavailable('browser'); },
    attachAgent: async () => preflightPageAdmission(),
  }),
  profiles: Object.freeze({
    list: async () => { throw unavailable('profile'); },
    create: async () => { throw unavailable('profile'); },
    remove: async () => { throw unavailable('profile'); },
  }),
});

// Explicit production primitives only. Ordinary entry above still refuses pages.
import type { CandidateTrust } from '../native/manifest.js';
import type { HeldLock, PlatformPort } from './platform.js';
import type { NativeWatchdog } from '../native/watchdog.js';
export interface NativeBoundaryPreparation {
  readonly trust: CandidateTrust;
  readonly platform: PlatformPort;
  arm(owner: HeldLock, build: HeldLock, deadline: number): Promise<NativeWatchdog>;
}
interface NativeServices {
  readonly manifest: typeof import('../native/manifest.js');
  readonly platform: typeof import('./platform.js');
  readonly watchdog: typeof import('../native/watchdog.js');
}
const preparations = new WeakSet<object>();
const preparationServices = new WeakMap<NativeBoundaryPreparation, NativeServices>();
const handovers = new WeakMap<NativeWatchdog, { prepared: NativeBoundaryPreparation; owner: HeldLock; build: HeldLock }>();
let boundaryAttempted = false;
/** Initial independent publisher verification precedes process-addon loading.
 * ABR-29 must await preparation, then acquire real owner/Build handles using
 * this exact platform instance. Both bundled host and physical bootstrap resolve
 * to the same physical lib/native and lib/runtime graph; no second cache/brand. */
export async function prepareNativeBoundary(bundle: string, deadline = performance.now() + 10000,
  installedImage?: string, hostRequest?: string): Promise<NativeBoundaryPreparation> {
  if (boundaryAttempted || process.type !== 'browser') throw unavailable('browser');
  boundaryAttempted = true;
  const manifestUrl = new URL('../native/manifest.js', import.meta.url).href;
  const manifest = await import(manifestUrl) as typeof import('../native/manifest.js');
  const trust = installedImage === undefined ? manifest.verifyNativeCandidate(bundle, deadline)
    : await manifest.verifyInstalledNativeCandidate(bundle, installedImage, deadline, hostRequest);
  if (installedImage !== undefined) manifest.assertInstalledImage(trust, installedImage, deadline);
  const actualRuntime = { electron: process.versions.electron, chromium: process.versions.chrome, node: process.versions.node,
    napi: process.versions.napi, modules: process.versions.modules, platform: process.platform, arch: process.arch,
    macOS: process.getSystemVersion?.() };
  if (manifest.stable(actualRuntime) !== manifest.stable(manifest.pinnedRuntime) ||
      Number(process.versions.napi) < 8 || performance.now() >= deadline) throw unavailable('browser');
  const platformUrl = new URL('../runtime/platform.js', import.meta.url).href;
  const platformModule = await import(platformUrl) as typeof import('./platform.js');
  manifest.assertStartupCandidateTrust(trust, deadline);
  const platform = platformModule.loadPlatform();
  if (installedImage !== undefined) manifest.bindInstalledStartupTopology(trust, installedImage, platform, deadline);
  const watchdogUrl = new URL('../native/watchdog.js', import.meta.url).href;
  const watchdogModule = await import(watchdogUrl) as typeof import('../native/watchdog.js');
  const services: NativeServices = Object.freeze({ manifest, platform: platformModule, watchdog: watchdogModule });
  let armAttempted = false;
  const prepared: NativeBoundaryPreparation = Object.freeze({ trust, platform,
    async arm(owner: HeldLock, build: HeldLock, startupDeadline: number): Promise<NativeWatchdog> {
      if (armAttempted) throw unavailable('browser'); armAttempted = true;
      const cutoff = Math.min(deadline, startupDeadline);
      services.manifest.assertStartupCandidateTrust(trust, cutoff);
      const custody = platform.prepareWatchdogCustody(owner, build, trust.bundle, trust.snapshotDigest);
      const watchdog = await services.watchdog.startNativeWatchdog(trust, custody, cutoff);
      handovers.set(watchdog, { prepared, owner, build }); return watchdog;
    } });
  preparationServices.set(prepared, services); preparations.add(prepared); return prepared;
}
export function assertNativeBoundaryPreparation(value: NativeBoundaryPreparation): void {
  if (!preparations.has(value)) throw unavailable('browser');
}

import type { ProfileFatal, FatalEffects } from '../native/fatal.js';
import type { NativeCompatibility } from '../native/preflight.js';
import type { Binding, BindingKey } from '../native/api.js';
import type { View, WebContentsView } from 'electron';
import type { HostPreparation } from './host-entry.js';
import type { HostLifetimeStartup, HostNativeLifetime } from './lifecycle.js';
import type { BuildSelection } from './selection.js';
import { lstat, realpath } from 'node:fs/promises';
import { performance } from 'node:perf_hooks';
export interface NativeFailureBoundary {
  readonly native: NativeCompatibility;
  readonly fatal: ProfileFatal;
  readonly watchdog: NativeWatchdog;
  readonly pageAdmission: false;
  retire(key: BindingKey, parent: View, view: WebContentsView): Promise<Binding>;
}
const installedBoundaries = new WeakSet<object>();
export function assertNativeFailureBoundary(value: NativeFailureBoundary): void {
  if (!installedBoundaries.has(value)) throw unavailable('browser');
  value.fatal.assertHealthy(); value.native.assertIntegrity();
}
/** The same concrete armed child covers feature setup and the one addon install.
 * Variable module URLs keep Electron-only imports out of the Node CLI bundle. */
export async function installNativeBoundary(prepared: NativeBoundaryPreparation, watchdog: NativeWatchdog,
  effects: FatalEffects, custody?: HostCustody, deadline = performance.now() + 5000): Promise<NativeFailureBoundary> {
  assertNativeBoundaryPreparation(prepared);
  const services = preparationServices.get(prepared);
  if (!services) throw unavailable('browser');
  services.watchdog.assertNativeWatchdog(watchdog);
  let fatal: ProfileFatal | undefined;
  try {
    assertNativeBoundaryPreparation(prepared);
    if (handovers.get(watchdog)?.prepared !== prepared) return watchdog.terminate();
    watchdog.assertArmed(prepared.trust);
    const fatalUrl = new URL('../native/fatal.js', import.meta.url).href;
    const fatalModule = await import(fatalUrl) as typeof import('../native/fatal.js');
    fatal = fatalModule.createProfileFatal(watchdog, effects);
    const featuresUrl = new URL('../native/features.js', import.meta.url).href;
    const features = await import(featuresUrl) as typeof import('../native/features.js');
    fatal.assertHealthy();
    const preflightUrl = new URL('../native/preflight.js', import.meta.url).href;
    const preflight = await import(preflightUrl) as typeof import('../native/preflight.js');
    fatal.assertHealthy(); watchdog.assertArmed(prepared.trust);
    const retirementUrl = new URL('../native/retirement.js', import.meta.url).href;
    const retirement = await import(retirementUrl) as typeof import('../native/retirement.js');
    const guard = fatal;
    guard.assertHealthy(); watchdog.assertArmed(prepared.trust);
    let native: NativeCompatibility;
    if (custody) {
      if (custody.host.signed.bundle !== prepared.trust.bundle || custody.host.signed.snapshotDigest !== prepared.trust.snapshotDigest)
        return custody.terminate();
      noteHostStartup(custody, 'native-install-snapshot');
      const proof = await prepareArmedHostSnapshot(custody, prepared.trust, 'native-install', prepared, deadline);
      noteHostStartup(custody, 'native-feature-addon-preflight');
      features.authorizeHostFeatureArguments(custody);
      native = preflight.preflightArmedNative(prepared.trust, proof, prepared, reason => guard.fail(reason), watchdog);
    } else {
      // Existing explicit standalone Native keeps full legacy verification.
      features.configureNativeFeatures();
      native = preflight.preflightNative(prepared.trust.bundle, reason => guard.fail(reason), watchdog);
    }
    guard.attach(native);
    const boundary: NativeFailureBoundary = Object.freeze({ native, fatal: guard, watchdog, pageAdmission: false as const,
      retire: (key: BindingKey, parent: View, view: WebContentsView) => {
        guard.assertHealthy(); return retirement.retireNativeTarget(native, key, parent, view, reason => guard.fail(reason));
      } });
    installedBoundaries.add(boundary); return boundary;
  } catch { if (fatal) return fatal.fail('native_integrity_unavailable'); return watchdog.terminate(); }
}
async function assertHeldPath(path: string, held: HeldLock): Promise<void> {
  const expected = held.assertIdentity(), actual = await lstat(path, { bigint: true });
  if (await realpath(path) !== path || !actual.isFile() || actual.nlink !== 1n || (actual.mode & 0o7777n) !== 0o600n ||
      String(actual.dev) !== expected.device || String(actual.ino) !== expected.inode || actual.uid !== BigInt(expected.uid)) throw unavailable('browser');
  held.assertIdentity();
}
const lifetimeReadiness = new WeakMap<HostNativeLifetime, {
  host: HostPreparation; obtain(): Promise<(() => Promise<void>) | undefined>;
}>();
/** Only a canonical factory result bound to this exact preparation can obtain
 * the private ready operation. Injected/standalone inputs never import host. */
export async function nativeLifetimeReadiness(native: HostNativeLifetime,
  host: HostPreparation): Promise<(() => Promise<void>) | undefined> {
  const actual = lifetimeReadiness.get(native);
  if (!actual || actual.host !== host || !isHostCustody(host.custody)) return undefined;
  return actual.obtain();
}
/** Native lifetime contribution, not EngineAuthority or complete host admission.
 * ABR-29 supplies its actual preparation/selection and real app-exit request. */
export function createNativeLifetime(boundary: NativeFailureBoundary, host: HostPreparation, selection: BuildSelection,
  requestApplicationExit: () => void): HostNativeLifetime {
  if (!installedBoundaries.has(boundary) || typeof requestApplicationExit !== 'function') throw unavailable('browser');
  const ownership = handovers.get(boundary.watchdog);
  if (!ownership) return boundary.fatal.fail('native_integrity_unavailable');
  let attached = false, exiting = false;
  const assertCustody = async (startup?: HostLifetimeStartup, closeGrace?: number) => {
    boundary.fatal.assertHealthy(); boundary.watchdog.assertArmed(boundary.native.trust);
    if (!selection.guard || host.instance.record.build !== selection.build) throw unavailable('browser');
    await host.instance.owner.assert();
    const { custody } = host;
    const startupBuild = startup && isHostCustody(custody) && custody.instance === host.instance &&
      custody.build === host.buildGuard && host.instance.record.phase === 'starting' && startup.stillStarting() ? startup : undefined;
    if (startupBuild) {
      custody.assertRetained();
      await assertAdoptedBuildContinuity(host.buildGuard, custody.host, startupBuild.deadline);
      custody.assertRetained();
    } else if (closeGrace !== undefined) {
      if (!isHostCustody(custody) || custody.instance !== host.instance || custody.build !== host.buildGuard ||
          host.instance.record.phase !== 'closing') return boundary.fatal.fail('native_integrity_unavailable');
      custody.assertRetained(); await assertAdoptedBuildClosing(host.buildGuard, custody.host, closeGrace); custody.assertRetained();
    } else await host.buildGuard.assert();
    await assertHeldPath(host.instance.owner.profile.paths.owner, ownership.owner);
    await assertHeldPath(selection.guard, ownership.build);
    boundary.fatal.assertHealthy(); boundary.watchdog.assertArmed(boundary.native.trust);
    return startupBuild;
  };
  const lifetime: HostNativeLifetime = Object.freeze({
    async armRetainedLifetime(current: HostPreparation, startup?: HostLifetimeStartup): Promise<void> {
      try {
        if (attached || current !== host) return boundary.fatal.fail('native_integrity_unavailable');
        const startupBuild = await assertCustody(startup);
        if (startupBuild && (!startupBuild.stillStarting() || host.instance.record.phase !== 'starting')) await assertCustody();
        attached = true;
      } catch { return boundary.fatal.fail('native_integrity_unavailable'); }
    },
    async assertReady(): Promise<void> {
      try { if (!attached || exiting) return boundary.fatal.fail('native_integrity_unavailable'); await assertCustody(); boundary.native.assertIntegrity(); }
      catch { return boundary.fatal.fail('native_integrity_unavailable'); }
    },
    quarantine(): never { return boundary.fatal.fail('native_boundary_unavailable'); },
    async exit(deadline: number, closeGrace?: number): Promise<never> {
      try {
        if (!attached || exiting || !Number.isFinite(deadline) || performance.now() >= deadline) return boundary.fatal.fail('native_boundary_unavailable');
        const closing = host.instance.record;
        exiting = true; await assertCustody(undefined, closeGrace);
        if (closeGrace !== undefined && (host.instance.record !== closing || performance.now() >= closeGrace))
          return boundary.fatal.fail('native_boundary_unavailable');
        boundary.native.seal();
        // Healthy H/A continues through ordinary shutdown. The timer escalates
        // failure; no finally stops either monitor or releases original guards.
        const timer = setTimeout(() => boundary.fatal.fail('native_boundary_unavailable'), Math.max(1, deadline - performance.now()));
        timer.unref();
        const returned: unknown = requestApplicationExit();
        if (returned !== undefined) return boundary.fatal.fail('native_boundary_unavailable');
        return await new Promise<never>(() => {}); // only actual process exit ends this wait
      } catch { return boundary.fatal.fail('native_boundary_unavailable'); }
    },
  });
  if (!isHostCustody(host.custody)) return lifetime;
  const { instance, buildGuard, custody, watchdog } = host;
  const exactPreparation = () => isHostCustody(custody) && host.instance === instance && host.buildGuard === buildGuard &&
    host.custody === custody && custody.instance === instance && custody.build === buildGuard &&
    host.watchdog === watchdog && watchdog === boundary.watchdog && ownership.prepared.trust === boundary.native.trust &&
    custody.host.signed.bundle === boundary.native.trust.bundle &&
    custody.host.signed.snapshotDigest === boundary.native.trust.snapshotDigest &&
    instance.record.build === selection.build && selection.build === custody.host.identity.layout.build &&
    selection.directory === custody.host.identity.layout.buildRoot &&
    selection.guard !== '' && selection.guard === buildGuard.selection.guard &&
    selection.build === buildGuard.selection.build && selection.directory === buildGuard.selection.directory;
  lifetimeReadiness.set(lifetime, { host, async obtain() {
    if (!exactPreparation()) return undefined;
    const hostURL = new URL('./host-entry.js', import.meta.url).href;
    const hosts = await import(hostURL) as typeof import('./host-entry.js');
    if (!hosts.isOwnedHost(host) || !exactPreparation()) return undefined;
    return async () => {
      try {
        const current = () => {
          if (!attached || exiting || !hosts.isOwnedHost(host) || !exactPreparation())
            return boundary.fatal.fail('native_integrity_unavailable');
          boundary.fatal.assertHealthy(); boundary.watchdog.assertArmed(boundary.native.trust); custody.assertRetained();
        };
        current(); await instance.owner.assert(); current();
        await assertHeldPath(instance.owner.profile.paths.owner, ownership.owner); current();
        await assertHeldPath(selection.guard, ownership.build); current();
        boundary.native.assertIntegrity();
      } catch { return boundary.fatal.fail('native_integrity_unavailable'); }
    };
  } });
  return lifetime;
}

import type { ProfileSessions } from '../profiles/session.js';
import type { TabLifecycle, TabRegistry } from '../host/tabs.js';
import type { WindowHost } from '../host/windows.js';
import type { ShellAuthority, ShellProfileSource, ShellRegistration } from '../host/shell-ipc.js';
import type { Contract } from '../contracts/generated.js';
/** Opaque trusted main-process contribution, explicitly not production page authority. */
export interface NativeShellPort { readonly pageAdmission: false }
interface ShellModules {
  windows: typeof import('../host/windows.js');
  tabs: typeof import('../host/tabs.js');
  ipc: typeof import('../host/shell-ipc.js');
  projections: typeof import('../host/projections.js');
}
const nativeShellPorts = new WeakMap<NativeShellPort, { boundary: NativeFailureBoundary; modules: ShellModules }>();
/** Canonical physical module URLs avoid duplicate native brands and bundled-entry asset paths. */
export async function prepareNativeShellPort(boundary: NativeFailureBoundary): Promise<NativeShellPort> {
  if (!installedBoundaries.has(boundary)) throw unavailable('browser');
  boundary.fatal.assertHealthy(); boundary.native.assertIntegrity();
  const windowsURL = new URL('../host/windows.js', import.meta.url).href;
  const tabsURL = new URL('../host/tabs.js', import.meta.url).href;
  const ipcURL = new URL('../host/shell-ipc.js', import.meta.url).href;
  const projectionsURL = new URL('../host/projections.js', import.meta.url).href;
  const windows = await import(windowsURL) as ShellModules['windows'];
  const tabs = await import(tabsURL) as ShellModules['tabs'];
  const ipc = await import(ipcURL) as ShellModules['ipc'];
  const projections = await import(projectionsURL) as ShellModules['projections'];
  boundary.fatal.assertHealthy(); boundary.native.assertIntegrity();
  const port: NativeShellPort = Object.freeze({ pageAdmission: false as const });
  nativeShellPorts.set(port, { boundary, modules: { windows, tabs, ipc, projections } }); return port;
}
export interface TrustedShellIntegration {
  readonly pageAdmission: false;
  readonly host: WindowHost;
  readonly tabs: TabRegistry;
  readonly registration: ShellRegistration;
  /** Invoke synchronously at ABR-10's actual authorized transport commit boundary. */
  agentTabs(recipient: string): Contract<'browser.TabsResult'>;
}
/** Both resource preparations verify continuity of the original adopted Build
 * before consuming their exact one-use construction receipts. */
function assertPreparationBuild(prepared: HostPreparation, deadline: number): Promise<void> {
  const { custody, buildGuard } = prepared;
  return isHostCustody(custody) && custody.build === buildGuard ?
    assertAdoptedBuildContinuity(buildGuard, custody.host, deadline) : buildGuard.assert();
}
/** ABR-29 must supply its actual owned/prepared host and ABR-10/11 services.
 * No default services, EngineAuthority or readiness are invented here. The ordinary
 * entry above continues to refuse; this function is never invoked by this Beat. */
export async function integrateTrustedShell(port: NativeShellPort, prepared: HostPreparation,
  selection: BuildSelection, sessions: ProfileSessions, lifecycle: TabLifecycle, authority: ShellAuthority,
  deadline = performance.now() + 5000, shared?: ShellProfileSource['shared']): Promise<TrustedShellIntegration> {
  const value = nativeShellPorts.get(port);
  if (!value) throw unavailable('browser');
  const { boundary, modules } = value;
  const ownership = handovers.get(boundary.watchdog);
  if (!ownership || !installedBoundaries.has(boundary)) throw unavailable('browser');
  await prepared.instance.owner.assert(); await assertPreparationBuild(prepared, deadline); await prepared.engine.assertReady();
  await assertHeldPath(prepared.instance.owner.profile.paths.owner, ownership.owner);
  if (!selection.guard || prepared.instance.record.build !== selection.build) throw unavailable('browser');
  await assertHeldPath(selection.guard, ownership.build);
  boundary.fatal.assertHealthy(); boundary.native.assertIntegrity(); authority.assertReady();
  const source: ShellProfileSource = { custody: prepared.custody, platform: ownership.prepared.platform,
    ...(shared ? { shared } : {}) };
  return constructTrustedShell(modules, boundary, sessions, lifecycle, authority, source,
    onClose => prepareStartupConstructionSnapshot(prepared.custody, boundary.native.trust, 'window', onClose, deadline));
}

export async function integrateSharedProfileShell(port: NativeShellPort, runtime: SharedProfileRuntime, existingHost: WindowHost,
  lifecycle: TabLifecycle, authority: ShellAuthority, shared: NonNullable<ShellProfileSource['shared']>,
  deadline: number): Promise<TrustedShellIntegration> {
  const value = nativeShellPorts.get(port);
  if (!value) throw unavailable('browser');
  const { boundary, modules } = value;
  const custody = assertSharedProfileRuntime(runtime, boundary.watchdog);
  const ownership = handovers.get(boundary.watchdog);
  if (!ownership || runtime.instance.record.phase !== 'starting') throw unavailable('profile');
  assertNativeFailureBoundary(boundary);
  await assertHeldPath(custody.build.selection.guard, ownership.build);
  assertSharedProfileRuntime(runtime, boundary.watchdog); modules.windows.assertWindowHost(existingHost);
  return constructTrustedShell(modules, boundary, runtime.sessions, lifecycle, authority,
    { custody, platform: ownership.prepared.platform, shared: { ...shared, runtime } },
    onClose => prepareSharedProfileConstruction(runtime, boundary.native.trust, 'window', onClose, deadline), existingHost);
}

async function constructTrustedShell(modules: ShellModules, boundary: NativeFailureBoundary, sessions: ProfileSessions,
  lifecycle: TabLifecycle, authority: ShellAuthority, source: ShellProfileSource,
  prepareWindow: (onClose: () => void) => ReturnType<typeof prepareStartupConstructionSnapshot>,
  existingHost?: WindowHost): Promise<TrustedShellIntegration> {
  const guardedLifecycle: TabLifecycle = {
    assertAdmission() { boundary.fatal.assertHealthy(); boundary.native.assertIntegrity(); authority.assertReady(); lifecycle.assertAdmission(); },
    connected: client => lifecycle.connected(client),
    register: (target, initial) => lifecycle.register(target, initial),
    state: target => modules.projections.projectShellTab(lifecycle.state(target)),
    invalidate: target => lifecycle.invalidate(target), removed: target => lifecycle.removed(target),
    prepare: (target, url) => boundary.native.guard(() => lifecycle.prepare(target, url)),
    changed: () => lifecycle.changed(), exhausted: () => lifecycle.exhausted(),
  };
  const tabs = modules.tabs.createTabRegistry(guardedLifecycle);
  const guardedAuthority: ShellAuthority = {
    assertReady() { boundary.fatal.assertHealthy(); boundary.native.assertIntegrity(); authority.assertReady(); },
    assertOperational() { guardedLifecycle.assertAdmission(); authority.assertOperational(); },
    activity: target => authority.activity(target),
    keep: target => authority.keep(target),
    inTransition: target => authority.inTransition(target),
    execute: (request, target) => boundary.native.guard(() => authority.execute(request, target)),
    subscribe: changed => authority.subscribe(changed), exhausted: () => authority.exhausted(),
  };
  let host: WindowHost | undefined;
  try {
    const onClose = () => {
      if (host) void tabs.closeWindow(host).catch(() => boundary.fatal.fail('native_retirement_unavailable'));
    };
    const proof = await prepareWindow(onClose);
    host = modules.windows.createWindowHost(sessions, boundary, onClose, proof, existingHost);
    const registration = modules.ipc.registerShellIPC(host, tabs, guardedAuthority, source);
    // Return the actual registered hidden resources before any asynchronous
    // loading. Bind the tab host and window closure first, then await
    // registration.load and genuine lifecycle.ready before showing the shell.
    return Object.freeze({ pageAdmission: false as const, host, tabs, registration,
      agentTabs(recipient: string) {
        if (!lifecycle.connected(recipient)) throw unavailable('browser');
        const result = modules.projections.projectAgentTabs(tabs);
        if (!lifecycle.connected(recipient)) throw unavailable('browser');
        return result;
      } });
  } catch (error) {
    if (!existingHost) return boundary.fatal.fail('native_boundary_unavailable');
    if (host) await host.close();
    throw error;
  }
}

/** ABR-11's real control-only producers, loaded in the same physical graph as
 * installed Native and lifecycle brands. ABR-29 still owns complete qualified
 * assembly and initial admission; ordinary entry remains closed above. */
export async function prepareRendererControl(boundary: NativeFailureBoundary, prepared: HostPreparation,
  selection: BuildSelection, sessions: ProfileSessions,
  deadline = performance.now() + 5000): Promise<import('../host/recovery.js').RendererControl> {
  const custody = handovers.get(boundary.watchdog);
  if (!installedBoundaries.has(boundary) || !custody) throw unavailable('browser');
  await prepared.instance.owner.assert(); await assertPreparationBuild(prepared, deadline); await prepared.engine.assertReady();
  await assertHeldPath(prepared.instance.owner.profile.paths.owner, custody.owner);
  if (!selection.guard || prepared.instance.record.build !== selection.build) throw unavailable('browser');
  await assertHeldPath(selection.guard, custody.build);
  assertNativeFailureBoundary(boundary);
  const moduleURL = new URL('../host/recovery.js', import.meta.url).href;
  const control = await import(moduleURL) as typeof import('../host/recovery.js');
  assertNativeFailureBoundary(boundary);
  const identity = Object.freeze({ contract: 2 as const,
    profile: prepared.instance.record.profile, instance: prepared.instance.record.instance, build: prepared.instance.record.build });
  const proof = await prepareStartupConstructionSnapshot(prepared.custody, boundary.native.trust, 'ownership', identity, deadline);
  return control.createRendererControl(boundary, identity, { sessions, custody: prepared.custody }, proof);
}

export async function prepareSharedRendererControl(boundary: NativeFailureBoundary, runtime: SharedProfileRuntime,
  deadline: number): Promise<import('../host/recovery.js').RendererControl> {
  assertNativeFailureBoundary(boundary);
  assertSharedProfileRuntime(runtime, boundary.watchdog);
  const record = runtime.instance.record;
  if (record.phase !== 'starting') throw unavailable('profile');
  const moduleURL = new URL('../host/recovery.js', import.meta.url).href;
  const control = await import(moduleURL) as typeof import('../host/recovery.js');
  assertNativeFailureBoundary(boundary);
  if (runtime.instance.record !== record) throw unavailable('profile');
  const identity = Object.freeze({ contract: 2 as const, profile: record.profile, instance: record.instance, build: record.build });
  const proof = await prepareSharedProfileConstruction(runtime, boundary.native.trust, 'ownership', identity, deadline);
  return control.createRendererControl(boundary, identity, { sessions: runtime.sessions, custody: runtime }, proof);
}
