import type { ArmedHostSnapshot } from '../runtime/custody.js';
import { performance } from 'node:perf_hooks';
import { createHash } from 'node:crypto';
import { setTimeout as pause } from 'node:timers/promises';
import type { Contract } from '../contracts/generated.js';
import { TabAuthority, type DocumentReceipt, type PageLife, type RecoveryTransition } from './authority.js';
import type { DocumentFault } from './documents.js';
import { refused, userURL, assertTabRegistry, type AgentOpenScope, type TabLifecycle, type TabRegistry, type TabState, type TabTarget } from './tabs.js';
import { assertPageRetirement, assertPageSurface, assertWindowHost, type PageRetirement, type PageSurface, type WindowHost } from './windows.js';
import { ActionQueue, type ActionExecution } from './actions.js';
import { DeliveryAuthority, responseBytes, type DeliveryProof } from './delivery.js';
import { TabActivity } from './tab-activity.js';
import { clientLabel, projectAgentTabs } from './projections.js';
import { assertShellRegistration, type ShellAuthority, type ShellRegistration } from './shell-ipc.js';
import { assertNativeFailureBoundary, type NativeFailureBoundary } from '../runtime/bootstrap.js';
import { assertHostLifecycle, type HostControlPort, type HostLifecycle } from '../runtime/lifecycle.js';
import type { ConnectionContext, ProtectedDispatchPort, Request, ControlFrameKind } from '../runtime/transport.js';
import { BrowserFailure, unavailable, windowInUse } from '../contracts/errors.js';
import { validator } from '../contracts/schema.js';
import { isSubscriptionHome } from './profile-navigation.js';

function isSubscriptionDashboard(address: string, destination: string): boolean {
  return address === destination ||
    (destination === 'https://chatgpt.com/settings/usage' && address === destination + '?tab=overview') ||
    (destination === 'https://claude.ai/settings/usage' && address === 'https://claude.ai/new#settings/usage');
}

function isSubscriptionLanding(address: string, destination: string): boolean {
  if (isSubscriptionDashboard(address, destination)) return true;
  const current = URL.parse(address), expected = URL.parse(destination);
  // A first-party sign-in can be shown to the person in their own profile.
  return !!current && current.origin === expected?.origin && !current.username && !current.password &&
    (/^\/(?:auth\/)?(?:login|log-in|signin|sign-in)\/?$/.test(current.pathname) ||
      (current.origin === 'https://claude.ai' && current.pathname === '/new'));
}

/** The agents' work in one tab, as the action queue knows it. A resolved CDP call is never proof
 * that an input sequence is balanced. */
export interface PageWork {
  /** Resolves once all work that was stopped in the tab has settled. */
  settled(target: TabTarget): Promise<void>;
  /** Whether work that was stopped in the tab has not settled or left an input sequence unfinished. */
  stranded(target: TabTarget): boolean;
  retired(target: TabTarget): void;
}
/** A local wait expiring says nothing about the original operation's safety. */
export async function bounded<T>(deadline: number, work: () => Promise<T>): Promise<T> {
  if (performance.now() >= deadline) throw refused('request_refused');
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const result = await Promise.race([work(), new Promise<never>((_resolve, reject) => {
      timer = setTimeout(() => reject(refused('request_refused')), Math.max(1, deadline - performance.now()));
    })]);
    if (performance.now() >= deadline) throw refused('request_refused'); return result;
  } finally { if (timer) clearTimeout(timer); }
}
/** What the host does with a page that has failed and with a page in which an agent's stopped
 * action is in doubt. The input block goes on for a failed page and for no page an agent merely
 * works in. No default operation, native or readiness provider. */
export class PageFailures {
  private readonly pending = new Map<TabTarget, { page: PageSurface; promise: Promise<void> }>();
  private readonly notified = new WeakMap<PageSurface, PageRetirement>();
  private readonly retirementWaits = new WeakMap<PageSurface, { deadline: number; receipt?: PageRetirement; complete: boolean }>();
  constructor(readonly authority: TabAuthority, readonly work: PageWork) {}
  private synchronous(operation: () => void): void {
    try { const result: unknown = operation(); if (result !== undefined) return this.authority.exhausted(); }
    catch { return this.authority.exhausted(); }
  }
  /** Exact full native acknowledgement; all failures retain the real fatal path. */
  mark(target: TabTarget, blocked: boolean): void {
    const page = target.page;
    page.window.guardRetirementTransition(() => {
      const before = page.binding(), after = page.setNativeBlocked(blocked);
      // The real native wrapper already checked its mark acknowledgement before
      // shield/presentation callbacks. A genuine same-target Close may now have
      // advanced that binding again; its exact destruction proof governs next.
      if (this.authority.wasClosed(target)) return;
      if (this.authority.faultAvailability(target)) {
        if (target.page !== page) return this.authority.exhausted();
        if (page.retirement()) { assertPageRetirement(page, page.retirement()!); return; }
        let actual = page.binding();
        if (!actual.blocked) actual = page.setNativeBlocked(true);
        if (actual.retired || actual.id !== before.id || actual.nonce !== before.nonce ||
            actual.webContentsId !== before.webContentsId || actual.revision < before.revision + 1 || !actual.blocked)
          return this.authority.exhausted();
        return; // genuine fault supersedes the requested unlock with checked exclusion
      }
      if (before.retired || after.retired || after.id !== before.id || after.nonce !== before.nonce ||
          after.webContentsId !== before.webContentsId || after.webContentsId !== target.page.view.webContents.id ||
          after.revision !== before.revision + 1 || after.blocked !== blocked) return this.authority.exhausted();
    });
  }
  private async waitRetirement(target: TabTarget, page: PageSurface): Promise<PageRetirement> {
    let wait = this.retirementWaits.get(page);
    if (!wait) { wait = { deadline: performance.now() + 1000, complete: false }; this.retirementWaits.set(page, wait); }
    try {
      if (page !== target.page) return this.authority.exhausted();
      if (wait.complete && wait.receipt) { assertPageRetirement(page, wait.receipt); return wait.receipt; }
      // Logical close is synchronous; registry/native start may follow an
      // awaited instance phase or all-window preparation. Absence is no proof.
      let receipt = page.retirement();
      while (!receipt) {
        if (!this.authority.wasClosed(target) || performance.now() >= wait.deadline) return this.authority.exhausted();
        await pause(Math.max(1, Math.min(10, wait.deadline - performance.now())));
        if (page !== target.page) return this.authority.exhausted(); receipt = page.retirement();
      }
      assertPageRetirement(page, receipt);
      if (wait.receipt && wait.receipt !== receipt) return this.authority.exhausted(); wait.receipt = receipt;
      await bounded(wait.deadline, () => receipt.completion);
      assertPageRetirement(page, receipt);
      if (page !== target.page || receipt.phase !== 'retired') return this.authority.exhausted();
      wait.complete = true; return receipt;
    } catch { return this.authority.exhausted(); }
  }
  /** Registry removal and a failed page share this once-only genuine settlement. */
  retired(target: TabTarget): void {
    const receipt = target.page.retirement();
    try {
      if (!receipt) return this.authority.exhausted();
      assertPageRetirement(target.page, receipt);
      if (receipt.phase !== 'retired') return this.authority.exhausted();
      const previous = this.notified.get(target.page);
      if (previous) { if (previous !== receipt) return this.authority.exhausted(); return; }
      this.notified.set(target.page, receipt); // before callback reentry
      this.synchronous(() => this.work.retired(target));
    } catch { return this.authority.exhausted(); }
  }
  /** Whether the stop of the agents' work in the tab's page has not settled yet. Recovery waits for it. */
  settling(target: TabTarget): boolean { return this.pending.has(target); }
  /** The stopped work gets one second. When it has not settled by then, or left an input sequence
   * unfinished, the page fails: the block goes on and the page's process goes. Nothing is replayed
   * and no release, drop or commit is made up. The tab stays until the person recovers it. */
  private settle(target: TabTarget): Promise<void> {
    const page = target.page, existing = this.pending.get(target);
    if (existing?.page === page) return existing.promise;
    const promise: Promise<void> = this.finish(target, page).finally(() => {
      if (this.pending.get(target)?.promise === promise) this.pending.delete(target);
    });
    this.pending.set(target, { page, promise }); void promise.catch(() => {});
    return promise;
  }
  private async finish(target: TabTarget, page: PageSurface): Promise<void> {
    try { await bounded(performance.now() + 1000, () => this.work.settled(target)); } catch { this.authority.assertHealthy(); }
    // A close or a recovery that came meanwhile retires this page itself.
    const superseded = () => this.authority.wasClosed(target) || target.page !== page || Boolean(page.retirement());
    if (superseded() || !this.work.stranded(target)) return;
    this.authority.pageStopped(target);
    if (superseded()) return;
    this.mark(target, true); this.authority.changed();
    try {
      // Start the one exact retirement before awaiting its existing receipt.
      if (!this.retirementWaits.has(page)) this.retirementWaits.set(page, { deadline: performance.now() + 1000, complete: false });
      const kickoff = page.retire(); void kickoff.catch(() => {}); // canonical receipt below owns proof/failure
      await this.waitRetirement(target, page); this.retired(target);
    } catch { return this.authority.exhausted(); }
    if (this.authority.wasClosed(target) || target.page !== page) return;
    this.authority.pageRetired(target); this.authority.changed();
  }
  /** The page failed: its renderer crashed, stopped answering or lost its document. Every agent's
   * call for the tab is refused from now on, and the block is on while the admitted work drains. */
  failure(target: TabTarget, fault: DocumentFault): Promise<void> {
    if (this.authority.wasClosed(target)) return Promise.resolve();
    const page = fault.page;
    this.authority.pageFailed(target, fault);
    if (target.page !== page) throw refused('state_changed');
    if (page.retirement()) return this.waitRetirement(target, page).then(() => { this.retired(target); });
    this.mark(target, true); this.authority.changed();
    return this.settle(target);
  }
  /** An agent's action that had reached the page was stopped: its request was cancelled, its agent
   * disconnected, or it failed or reached its deadline. This fails no page and turns no block on
   * unless the action then does not settle. */
  stopped(target: TabTarget): Promise<void> {
    if (this.authority.wasClosed(target) || target.page.retirement()) return Promise.resolve();
    return this.settle(target);
  }
}

type AgentRequest = Contract<'wire.ToolRequest'>;
type UserRequest = Extract<Contract<'browser.ShellRequest'>, { method: 'user_navigate' | 'back' | 'forward' | 'reload' }>;
export interface HostJob {
  readonly signal: AbortSignal;
  readonly deadline: number;
  assertCurrent(): void;
}
/** These are real main-process producers, not successful placeholders. ABR-11
 * supplies physical readiness/recovery; Tools supplies classified inspection
 * and operation-specific trusted input/settlement. Every asynchronous provider
 * must call the supplied guard before each engine issue or host mutation. */
export interface TabHostOperations {
  info(): Readonly<Omit<Contract<'browser.BrowserInfo'>, 'client'>>;
  agent(request: AgentRequest, execution: ActionExecution, inspectionIdentity?: string): Promise<unknown>;
  preparePage?(target: TabTarget, guard: () => void): Promise<() => void>;
  user(request: UserRequest, target: TabTarget, job: HostJob): Promise<void>;
  recover(target: TabTarget, expected: PageLife, job: { readonly deadline: number; assertCurrent(): void }): Promise<void>;
  invalidate(target: TabTarget, recipient?: string): void;
  shutdown(): void;
  /** Switches the page's drag interception off, which an agent's changing action switched on. */
  endInterception(target: TabTarget, page: PageSurface, deadline: number, job: { assertCurrent(): void }): Promise<void>;
}
export interface TabHost {
  readonly authority: TabAuthority;
  readonly lifecycle: TabLifecycle;
  readonly shell: ShellAuthority;
  readonly control: HostControlPort;
  readonly dispatch: ProtectedDispatchPort;
  bind(tabs: TabRegistry, host: WindowHost, registration: ShellRegistration): void;
  bindRuntime(runtime: HostLifecycle): void;
  runEnd(attachment: string): void;
  healthFailure(target: TabTarget, fault: DocumentFault): Promise<void>;
  /** Only the exact successful recovery producer can publish the tab's fresh page. */
  recovered(transition: RecoveryTransition, receipt: DocumentReceipt, assertCurrent: () => void): void;
  documentReady(target: TabTarget, receipt: DocumentReceipt): void;
}
interface ScopedTarget { page: PageSurface; parent?: TabTarget }
/** One `browser_tab_open` call that has not been answered yet, with the tab it opened and the tabs
 * that tab's page opened meanwhile. A call that fails or is stopped leaves none of them. */
interface PendingOpen {
  action: string; recipient: string; request: string; targets: Map<TabTarget, ScopedTarget>;
  cancelled: boolean; committed: boolean; root?: TabTarget;
  failedRoots: Set<TabTarget>;
}
interface StagedProof { proof: DeliveryProof; invalidated: boolean; listDigest?: string }
/** The host of one profile's tabs. Every tab is open to the person and to every connected agent
 * of the profile; nothing holds them apart. This is the closed canonical contribution: it does not
 * launch, install, choose a profile, construct an EngineAuthority or qualify/open ordinary entry. */
export function createTabHost(boundary: NativeFailureBoundary, documents: import('./authority.js').DocumentAuthority,
  operations: TabHostOperations, proof?: ArmedHostSnapshot, operation: object = documents): TabHost {
  assertNativeFailureBoundary(boundary);
  for (const method of ['current', 'assertCurrent', 'assertFault', 'prepare', 'assertSuccessor'] as const)
    if (typeof documents[method] !== 'function') throw unavailable('browser');
  for (const method of ['info', 'agent', 'user', 'recover', 'invalidate', 'shutdown', 'endInterception'] as const)
    if (typeof operations[method] !== 'function') throw unavailable('browser');
  const authority = new TabAuthority(boundary, documents, proof, operation);
  let phase: 'prepared' | 'live' | 'closed' = 'prepared';
  let registry: TabRegistry | undefined, runtime: HostLifecycle | undefined, everBound = false;
  let presented = false;
  const preparedPresentations = new WeakMap<ConnectionContext, {
    host: WindowHost; deadline: number; empty: boolean; shellRaised?: boolean;
  }>();
  const openedDestinations = new WeakMap<TabTarget, { page: PageSurface; destination: string; committedURL: string }>();
  const windows = new Map<WindowHost, ShellRegistration>();
  const contexts = new Map<string, ConnectionContext>(), attempted = new WeakSet<ConnectionContext>();
  const disconnected = new WeakSet<ConnectionContext>(), cleanups = new Map<string, Promise<void>>();
  const initial = new Map<TabTarget, { page: PageSurface; closed: boolean }>();
  const opens = new Map<ConnectionContext, Map<string, PendingOpen>>();
  const requests = new Map<ConnectionContext, Map<string, Request>>();
  const staged = new Map<ConnectionContext, Map<string, StagedProof>>();
  const tentativeWork = new Map<string, Set<Promise<void>>>(), retiring = new WeakMap<PageSurface, Promise<void>>();
  const hash = (value: Uint8Array) => createHash('sha256').update(value).digest('hex');
  const tabs = () => { if (!registry) throw unavailable('browser'); assertTabRegistry(registry); return registry; };
  const prepared = () => { assertNativeFailureBoundary(boundary); if (phase === 'closed') throw unavailable('browser'); };
  const live = () => { prepared(); if (phase !== 'live' || !runtime || runtime.phase !== 'ready') throw unavailable('browser'); };
  const activity = new TabActivity(() => authority.changed(), target => { live(); return tabs().close(target.id); });
  const endActivity = new WeakMap<Request, () => void>();
  const mark = (request: Request, target: TabTarget, recipient: string) => {
    // Transport authorizes and execute rechecks the same authenticated request before queuing it.
    if (!endActivity.has(request)) endActivity.set(request, activity.begin(target, recipient, clientLabel(authority.attachment(recipient).label)));
  };
  const synchronous = (work: () => void) => {
    try { const returned: unknown = work(); if (returned !== undefined) return authority.exhausted(); }
    catch { return authority.exhausted(); }
  };
  const queue = new ActionQueue(authority, async target => {
    // The queue requires a callback that never rejects. Only a failed host boundary throws here,
    // and that failure is already latched as fatal.
    try {
      if (phase !== 'live' || !authority.knowsTarget(target) || authority.wasClosed(target) || target.page.retirement()) return;
      const deadline = performance.now() + 1000, page = target.page, life = authority.life(target);
      const assertCurrent = () => {
        authority.expected(target, life);
        if (target.page !== page || page.retirement()) throw refused('state_changed');
      };
      // Disable on that physical page even if the action navigated to a different document.
      // The provider latches a page failure if it cannot confirm cleanup before the deadline.
      await operations.endInterception(target, page, deadline, { assertCurrent });
    } catch { /* fatal boundary already recorded */ }
  });
  const failures = new PageFailures(authority, queue);
  const delivery = new DeliveryAuthority(authority, tabs);
  authority.onInvalidate(event => {
    for (const [context, records] of staged) for (const record of records.values()) {
      const proof = record.proof;
      if ((event.recipient === undefined || context.attachment?.id === event.recipient) &&
          (proof.kind === 'tabs' || ('stamp' in proof && proof.stamp.target === event.target) ||
          (proof.kind === 'close' && proof.receipt.target === event.target))) record.invalidated = true;
    }
  });
  authority.onInvalidate(event => operations.invalidate(event.target, event.recipient));
  const windowForOpen = () => {
    const host = [...windows.keys()].find(value => !value.window.isDestroyed());
    if (!host) throw unavailable('browser'); assertWindowHost(host); return host;
  };
  const client = (context: ConnectionContext): string => {
    delivery.assertContext(context);
    if (context.endpoint !== 'agent' || !context.attachment) throw unavailable('browser'); return context.attachment.id;
  };
  const authorize = (context: ConnectionContext, request: Request) => {
    live(); delivery.assertContext(context);
    if (context.endpoint === 'management') {
      if (!validator('wire.ManagementRequest')(request) || context.attachment) throw unavailable('browser'); return;
    }
    if (!validator('wire.ToolRequest')(request) || request.method !== 'tool') throw unavailable('browser');
    const recipient = client(context), params = request.params;
    if (['browser_info', 'browser_tabs_list', 'browser_tab_open'].includes(params.name)) return;
    const args = params.arguments;
    if (!('tab' in args)) throw refused('tab_not_found');
    // Every connected agent of the profile reads, acts in and closes every open tab of it.
    const target = authority.target(args.tab); authority.visible(target, recipient); mark(request, target, recipient);
    if (params.name === 'browser_tab_close') return;
    const stamp = authority.capture(target, recipient);
    if (!['browser_snapshot', 'browser_screenshot'].includes(params.name)) {
      if (!('snapshot' in args)) throw refused('request_refused'); authority.requireSnapshot(args.snapshot, stamp);
    } else {
      if (params.name === 'browser_screenshot' && 'snapshot' in args) authority.requireSnapshot(args.snapshot, stamp);
      if ('root' in args && args.root) authority.requireSnapshot(args.root.snapshot, stamp);
    }
  };
  /** The block goes off only here and at the end of a recovery: the page's current document and
   * input are ready and the native adapter acknowledged the change. */
  const markPrepared = (target: TabTarget, life: PageLife, receipt: DocumentReceipt) => {
    const beforeState = authority.expected(target, life); authority.assertDocument(target, receipt);
    if (!receipt.ready || receipt.availability !== 'ready' || authority.faultAvailability(target) || authority.recovering(target))
      throw refused('request_refused');
    if (beforeState.inputReady && beforeState.pageAvailability === 'ready' && authority.document(target) === receipt) return;
    const page = target.page;
    const block = () => {
      if (authority.wasClosed(target) || target.page !== page || page.retirement()) return;
      page.window.guardRetirementTransition(() => {
        const before = page.binding(); if (before.blocked) return;
        const after = page.setNativeBlocked(true);
        if (authority.wasClosed(target) || page.retirement()) return;
        if (after.id !== before.id || after.nonce !== before.nonce || after.webContentsId !== before.webContentsId ||
            after.revision !== before.revision + 1 || after.retired || !after.blocked) return authority.exhausted();
      });
    };
    try {
      page.window.guardRetirementTransition(() => {
        const before = page.binding(), after = page.setNativeBlocked(false);
        if (authority.wasClosed(target) || page.retirement()) return;
        if (!receipt.ready || receipt.availability !== 'ready' || authority.faultAvailability(target)) {
          const actual = page.binding();
          if (actual.id !== before.id || actual.nonce !== before.nonce || actual.webContentsId !== before.webContentsId ||
              actual.revision < before.revision + 1 || actual.retired) return authority.exhausted();
          return; // soft currentness refusal/reblock occurs outside the fatal wrapper
        }
        if (after.id !== before.id || after.nonce !== before.nonce || after.webContentsId !== before.webContentsId ||
            after.revision !== before.revision + 1 || after.retired || after.blocked) return authority.exhausted();
      });
      authority.expected(target, life); authority.assertDocument(target, receipt);
      authority.prepared(target, receipt);
    } catch (error) { authority.assertHealthy(); block(); throw error; }
  };
  const lifecycle = Object.freeze<TabLifecycle>({
    assertAdmission: live, connected: id => authority.connected(id),
    register(target, state) {
      assertPageSurface(target.page);
      if (initial.has(target) || authority.knowsTarget(target)) return authority.exhausted();
      initial.set(target, { page: target.page, closed: false });
      live();
      authority.register(target, state); initial.delete(target);
    },
    state: target => authority.state(target),
    invalidate(target): void {
      if (authority.knowsTarget(target)) {
        authority.closeTab(target);
        // The registry has already retained the once-only retirement, including on a manual close.
        activity.retiring(target, () => tabs().close(target.id)); return;
      }
      const pending = initial.get(target);
      if (!pending || pending.page !== target.page) return authority.exhausted();
      const binding = target.page.binding();
      if (!binding.blocked || binding.retired || binding.webContentsId !== target.page.view.webContents.id) return authority.exhausted();
      pending.closed = true; synchronous(() => operations.invalidate(target));
    },
    removed(target) {
      failures.retired(target);
      if (authority.knowsTarget(target)) { authority.removed(target); return; }
      const pending = initial.get(target);
      if (!pending?.closed || pending.page !== target.page) return authority.exhausted(); initial.delete(target);
    },
    async prepare(target, url) {
      live(); const life = authority.life(target);
      await queue.prepare(target, life, async (signal, assertCurrent) => {
        if (operations.preparePage) {
          const consume = await operations.preparePage(target, assertCurrent);
          assertCurrent(); consume();
        }
        await documents.prepare(target, url, { signal, assertCurrent }); assertCurrent();
        const receipt = authority.refreshDocument(target); markPrepared(target, life, receipt);
      });
    },
    changed: () => authority.changed(), exhausted: () => authority.exhausted(),
  });
  const trackCleanup = (recipient: string, work: Promise<void>): Promise<void> => {
    let pending = tentativeWork.get(recipient);
    if (!pending) { pending = new Set(); tentativeWork.set(recipient, pending); }
    pending.add(work);
    void work.then(() => {}, () => boundary.fatal.fail('native_retirement_unavailable')).finally(() => {
      pending!.delete(work); if (!pending!.size && tentativeWork.get(recipient) === pending) tentativeWork.delete(recipient);
    }).catch(() => {});
    return work;
  };
  /** Closes a tab of an open call that failed or was stopped. Its agent was never told of the tab. */
  const closeScoped = (record: PendingOpen, target: TabTarget): Promise<void> => {
    const original = record.targets.get(target);
    if (!original) return Promise.reject(unavailable('browser'));
    if (target.page !== original.page) {
      // The person has recovered the tab meanwhile and so taken it up. It stays.
      const receipt = original.page.retirement();
      if (!receipt) return authority.exhausted(); assertPageRetirement(original.page, receipt);
      if (receipt.phase !== 'retired') return authority.exhausted();
      return Promise.resolve();
    }
    const previous = retiring.get(original.page); if (previous) return previous;
    let resolve!: () => void, reject!: (error: unknown) => void;
    const completion = new Promise<void>((yes, no) => { resolve = yes; reject = no; });
    retiring.set(original.page, completion); // before native/selection callbacks
    let work: Promise<void>;
    try { work = tabs().close(target.id); }
    // A tab that is gone already, or whose window is closing, is retired by that close.
    catch (error) { work = error instanceof BrowserFailure && error.detail.code === 'tab_not_found' ? Promise.resolve() : Promise.reject(error); }
    void work.then(resolve, reject);
    return trackCleanup(record.recipient, completion);
  };
  const failOpen = (record: PendingOpen, failed?: TabTarget): Promise<void> => {
    const whole = failed === undefined || failed === record.root;
    if (whole) record.cancelled = true; // fence the real budget before callbacks
    else if (failed) record.failedRoots.add(failed);
    const affected = [...record.targets.keys()].filter(target => {
      if (whole || target === failed) return true;
      let parent = record.targets.get(target)?.parent;
      while (parent) { if (parent === failed) return true; parent = record.targets.get(parent)?.parent; }
      return false;
    });
    return Promise.all(affected.map(target => closeScoped(record, target))).then(() => {});
  };
  const scopeFor = (context: ConnectionContext, record: PendingOpen): AgentOpenScope => Object.freeze<AgentOpenScope>({
    assertCurrent(source) {
      live(); delivery.assertContext(context);
      if (record.cancelled || context.signal.aborted || context.attachment?.id !== record.recipient ||
          (!record.committed && opens.get(context)?.get(record.request) !== record)) throw refused('state_changed');
      let current = source;
      while (current) {
        if (record.failedRoots.has(current)) throw refused('state_changed');
        const captured = record.targets.get(current); if (!captured) return authority.exhausted(); current = captured.parent;
      }
    },
    registered(target, opener) {
      if (!authority.knowsTarget(target) || record.targets.has(target) || (opener && !record.targets.has(opener)) ||
          (!opener && record.root !== undefined)) return authority.exhausted();
      record.targets.set(target, { page: target.page, ...(opener ? { parent: opener } : {}) });
      if (!opener) {
        record.root = target;
        const request = requests.get(context)?.get(record.request); if (!request) return authority.exhausted();
        mark(request, target, record.recipient);
      }
    },
    failed: target => failOpen(record, target),
  });
  /** A disconnect fails no page, turns no block on and closes no tab. The agent's waiting actions
   * and its snapshots go, and an action of it that had reached a page gets the bound of a stop. */
  const disconnect = (id: string): void => {
    const context = contexts.get(id);
    if (!context && !authority.connected(id)) return;
    if (context && disconnected.has(context)) return;
    const pendingOpens = context ? [...(opens.get(context)?.values() ?? [])].filter(record => !record.committed) : [];
    if (context) {
      disconnected.add(context); delivery.disconnect(context);
      for (const record of pendingOpens) record.cancelled = true;
      opens.delete(context); contexts.delete(id);
      requests.delete(context);
      staged.delete(context);
    }
    const reached = queue.reached(id);
    // Identity is gone before native/abort callbacks; the agent's work is synchronously
    // dropped before asynchronous settlement is joined.
    authority.detach(id); activity.disconnect(id);
    const pending: Promise<unknown>[] = pendingOpens.map(record => failOpen(record));
    for (const target of authority.targets()) authority.invalidate(target, id);
    for (const target of reached) pending.push(failures.stopped(target));
    const cleanup = Promise.all(pending).then(() => {}); void cleanup.catch(() => {}); cleanups.set(id, cleanup); authority.changed();
  };
  const control = Object.freeze<HostControlPort>({
    assertPrepared() {
      prepared(); if (!registry || windows.size === 0) throw unavailable('browser');
      for (const [host, registration] of windows) { assertWindowHost(host); registration.assertLoaded(); }
    },
    openAdmission() {
      prepared(); if (phase !== 'prepared' || !runtime || runtime.phase !== 'ready' || !registry || windows.size === 0) throw unavailable('browser');
      phase = 'live';
    },
    closeAdmission() {
      if (phase === 'closed') return;
      phase = 'closed'; activity.stop(); authority.closeAdmission(); synchronous(() => operations.shutdown());
    }, disconnect,
    async settleDisconnect(id, deadline) {
      const cleanup = cleanups.get(id), pending = [...(tentativeWork.get(id) ?? [])];
      await bounded(deadline, () => Promise.all([...(cleanup ? [cleanup] : []), ...pending]).then(() => {}));
      if (cleanups.get(id) === cleanup) cleanups.delete(id);
    },
    async retireProfileTabs(deadline) {
      const actual = tabs();
      await bounded(deadline, () => Promise.all([...windows.keys()].map(host => actual.retireWindowTabs(host))
        .concat([...cleanups.values()], [...tentativeWork.values()].flatMap(values => [...values]))).then(() => {}));
      if (actual.all().length || contexts.size) throw unavailable('profile');
    },
    async retireAll(deadline) {
      if (!registry) {
        if (windows.size !== 0 || initial.size !== 0 || tentativeWork.size !== 0) return authority.exhausted(); return;
      }
      const actualRegistry = tabs();
      await bounded(deadline, () => Promise.all([...windows.keys()].map(host => actualRegistry.closeWindow(host))
        .concat([...tentativeWork.values()].flatMap(values => [...values]))).then(() => {}));
    },
    windowCount: () => [...windows.keys()].filter(host => !host.window.isDestroyed()).length,
  });
  /** The person's navigation from the toolbar. It is theirs in every tab. */
  const userJob = async (request: UserRequest, target: TabTarget) => {
    const life = authority.life(target), deadline = performance.now() + (request.method === 'user_navigate' ? 15000 : 5000);
    if (request.method === 'user_navigate') userURL(request.params.url);
    let active = true;
    try {
      await bounded(deadline, () => queue.prepare(target, life, async (signal, guard) => {
        const assertCurrent = () => {
          guard(); authority.expected(target, life);
          if (!active || performance.now() >= deadline) throw refused('state_changed');
        };
        await operations.user(request, target, { signal, deadline, assertCurrent }); assertCurrent();
        const receipt = authority.refreshDocument(target); if (receipt.ready) markPrepared(target, life, receipt);
      }));
      authority.changed(); return { state: authority.state(target) };
    } finally { active = false; }
  };
  /** Whether the tab is still open and in front in its window, as the shell's request took it to be. */
  const inFront = (target: TabTarget): boolean => {
    try { return !authority.wasClosed(target) && tabs().get(target.id) === target && tabs().selected(target.page.window) === target; }
    catch (error) {
      if (error instanceof BrowserFailure && error.detail.code === 'tab_not_found') return false; throw error;
    }
  };
  const shell = Object.freeze<ShellAuthority>({
    assertReady: prepared, assertOperational: live,
    subscribe: changed => authority.subscribe(changed), exhausted: () => authority.exhausted(),
    activity: target => activity.view(target),
    keep(target) { live(); activity.keep(target); },
    inTransition: target => authority.recovering(target) || failures.settling(target),
    execute(request, target): Promise<{ state: TabState }> {
      live();
      if (!('tab' in request.params) || request.params.tab !== target.id) throw refused('request_refused');
      if (!inFront(target)) throw refused('state_changed');
      switch (request.method) {
        case 'user_navigate': case 'back': case 'forward': case 'reload':
          return userJob(request, target);
        case 'recover': {
          // Recovery is not offered until the stop of the agents' work in the page has settled.
          if (failures.settling(target)) throw refused('request_refused');
          const life = authority.life(target), original = target.page, deadline = performance.now() + 8000; let active = true;
          const assertCurrent = () => {
            live(); if (!active || performance.now() >= deadline || authority.wasClosed(target)) throw refused('state_changed');
          };
          return bounded(deadline, () => operations.recover(target, life, { deadline, assertCurrent })).then(() => {
            assertCurrent(); const after = authority.state(target), document = authority.document(target);
            if (authority.life(target) === life || authority.recovering(target) || !after.inputReady || document.page === original ||
                target.page.binding().blocked) throw refused('request_refused');
            authority.changed(); return { state: after };
          }).finally(() => { active = false; });
        }
        default: throw refused('request_refused');
      }
    },
  });
  const noteFailure = (context: ConnectionContext, request: Request, error: unknown) => {
    if (phase !== 'live' || context.signal.aborted || (context.attachment && !authority.connected(context.attachment.id))) return;
    if (error instanceof BrowserFailure && error.detail.action && error.detail.dispatchOutcome)
      delivery.noteOutcome(context, request, { action: error.detail.action, dispatchOutcome: error.detail.dispatchOutcome });
  };
  const dispatch = Object.freeze<ProtectedDispatchPort>({
    enroll(context) {
      live(); if (attempted.has(context)) throw unavailable('browser'); attempted.add(context);
      if (context.attachment) contexts.set(context.attachment.id, context);
      opens.set(context, new Map()); requests.set(context, new Map()); staged.set(context, new Map()); delivery.enroll(context);
      if (context.attachment && contexts.get(context.attachment.id) !== context) throw unavailable('browser');
      if (context.attachment && !presented) {
        for (const [host, registration] of windows) { live(); assertShellRegistration(registration, host); registration.offerPresentation(); }
        presented = true;
      }
    },
    authorize,
    closeManagement(context, request, write) {
      authorize(context, request);
      const openWindows = [...windows.keys()].map(host => host.window).filter(window => !window.isDestroyed());
      // The management command does not close a window the person has in front.
      if ([...windows.keys()].some(host => host.hasForegroundWork())) throw windowInUse();
      const ack = delivery.prepareClose(context, request, operations.info().profile);
      const closing = runtime!.beginManagementClose(context, request);
      // Native admission, complete ordinary fence and guarded ACK consumption
      // are one synchronous call chain. Actual shutdown also runs on write loss.
      try {
        for (const window of openWindows) if (!window.isDestroyed() && window.isVisible()) window.hide();
        write(ack.bytes, () => ack.commit(closing.opportunity), closing.finished);
      }
      finally { closing.finished(); }
    },
    async execute(context, request, deadline, signal) {
      authorize(context, request);
      const active = requests.get(context); if (!active) throw unavailable('browser'); active.set(request.id, request);
      try {
        let value: unknown, proof: DeliveryProof;
        if (request.method !== 'tool') {
          // Actual management producer is the owned registry/lifecycle, never a
          // fabricated provider acknowledgement or agent-accessible close.
          if (request.method === 'close') throw unavailable('browser');
          const host = windowForOpen();
          const info = operations.info();
          const registration = windows.get(host);
          if (!registration) throw unavailable('browser');
          assertShellRegistration(registration, host);
          const url = request.params.url;
          const showEmpty = request.params.showEmpty === true;
          const subscriptionProfile = (showEmpty || isSubscriptionHome(url)) && context.canForegroundSubscription?.() === true;
          const empty = tabs().all().length === 0;
          const home = !showEmpty && url === undefined && empty
            ? await registration.subscriptionHome().catch(() => undefined) : undefined;
          const destination = !showEmpty && (url !== undefined || (empty && tabs().all().length === 0))
            ? userURL(url ?? home ?? 'about:blank') : undefined;
          const prepared = preparedPresentations.get(context);
          preparedPresentations.delete(context);
          const isContinuation = () => url !== undefined && prepared?.host === host && performance.now() < prepared.deadline;
          const subscriptionOpen = subscriptionProfile && url !== undefined && isSubscriptionHome(destination);
          // The management command changes nothing in a window the person has in front,
          // unless it continues the presentation it prepared itself.
          const opensInBackground = () => {
            if (!host.hasForegroundWork()) return false;
            if (!isContinuation() || host.window.isDestroyed() || !host.window.isEnabled()) throw windowInUse();
            if (prepared?.empty && tabs().all().length === 0) return false;
            if (!tabs().selected(host)) throw windowInUse();
            return true;
          };
          if (destination !== undefined && !subscriptionOpen) opensInBackground();
          live();
          assertShellRegistration(registration, host);
          const mayShowEarly = () => tabs().all().length === 0 || (host.window.isVisible() && !host.window.isMinimized());
          // The explicit click can focus Browser chrome before the account
          // approval. It cannot yet choose a profile, tab or website.
          if (showEmpty && subscriptionProfile) {
            let shellRaised = false;
            try {
              shellRaised = await registration.foregroundShell(deadline, signal, () => {
                live();
                if (signal.aborted || performance.now() >= deadline || context.canForegroundSubscription?.() !== true)
                  throw refused('request_refused');
              });
              presented = true;
            } catch { /* The approved navigation can still present the window once ready. */ }
            preparedPresentations.set(context, { host, deadline: performance.now() + 60_000, empty, shellRaised });
          } else if (!subscriptionOpen && (!showEmpty || mayShowEarly())) {
            await registration.show(deadline, signal, showEmpty || url !== undefined, showEmpty ? () => {
              if (!mayShowEarly()) throw refused('request_refused');
            } : undefined);
            live(); assertShellRegistration(registration, host);
            presented = true;
            if (showEmpty) preparedPresentations.set(context, { host, deadline: performance.now() + 60_000, empty: tabs().all().length === 0 });
          }
          if (destination !== undefined) {
            if (signal.aborted || performance.now() >= deadline) throw refused('request_refused');
            const background = subscriptionOpen || opensInBackground();
            const previous = subscriptionOpen || isContinuation() ? tabs().all().find(target => {
              const opened = openedDestinations.get(target), page = target.page;
              if (page.window !== host || page.retirement() || page.view.webContents.isDestroyed()) return false;
              const address = page.view.webContents.getURL();
              if (subscriptionOpen ? !isSubscriptionDashboard(address, destination) :
                (opened?.destination !== destination || opened.page !== page || address !== opened.committedURL)) return false;
              return tabs().state(target).pageAvailability === 'ready' && !shell.inTransition(target);
            }) : undefined;
            let target = previous;
            if (target) {
              if (!background && tabs().selected(host) !== target) tabs().select(host, target.id);
            } else {
              target = await tabs().openUser(host, destination, background);
              if (!subscriptionOpen && isContinuation())
                openedDestinations.set(target, { page: target.page, destination, committedURL: target.page.view.webContents.getURL() });
            }
            if (subscriptionOpen) {
              const ready = target, page = ready.page, contents = page.view.webContents;
              const address = contents.getURL();
              const document = authority.document(ready);
              const life = authority.life(ready);
              const guard = () => {
                if (signal.aborted || performance.now() >= deadline || context.canForegroundSubscription?.() !== true ||
                    ready.page !== page || page.window !== host || page.retirement() || contents.isDestroyed() ||
                    contents.getURL() !== address || !isSubscriptionLanding(address, destination) ||
                    tabs().get(ready.id) !== ready) throw refused('request_refused');
                if (authority.life(ready) !== life || shell.inTransition(ready)) throw refused('request_refused');
                authority.assertDocument(ready, document);
              };
              await registration.foreground(ready, deadline, signal, guard,
                () => document.ready && tabs().state(ready).pageAvailability === 'ready', isContinuation() && prepared?.shellRaised);
              void registration.rememberSubscriptionHome(destination).catch(() => {});
              presented = true;
            }
            live(); assertShellRegistration(registration, host);
          }
          value = { profile: info.profile, instance: info.instance, process: process.pid, alreadyRunning: true };
          proof = { kind: 'management', method: 'open' };
        } else {
          const recipient = client(context), params = request.params;
          if (params.name === 'browser_info') { value = { ...operations.info(), client: authority.attachment(recipient) }; proof = { kind: 'info' }; }
          else if (params.name === 'browser_tabs_list') { value = projectAgentTabs(tabs()); proof = { kind: 'tabs' }; }
          else if (params.name === 'browser_tab_open') {
            // The new tab opens behind the tab in front. It is shown only when the profile has no other tab.
            const host = windowForOpen();
            const record: PendingOpen = { action: authority.opaque('act'), recipient, request: request.id, targets: new Map(),
              cancelled: false, committed: false, failedRoots: new Set() };
            opens.get(context)!.set(request.id, record); delivery.noteOutcome(context, request, { action: record.action, dispatchOutcome: 'not_dispatched' });
            const pending = tabs().openAgent(host, recipient, params.arguments.url ?? 'about:blank', scopeFor(context, record));
            if (record.targets.size) delivery.noteOutcome(context, request, { action: record.action, dispatchOutcome: 'outcome_unknown' });
            const target = await pending;
            if (record.cancelled || signal.aborted || performance.now() >= deadline || !record.targets.has(target)) throw new BrowserFailure({
              code: 'request_refused', message: 'The open request was stopped before its tab was ready.', retryable: true,
              action: record.action, dispatchOutcome: 'outcome_unknown' });
            const stamp = authority.capture(target, recipient), receipt = authority.completedOpen(target, recipient, request.id, record.action);
            const tab = projectAgentTabs(tabs()).tabs.find(tab => tab.tab === target.id);
            if (!tab) throw refused('state_changed');
            value = { action: record.action, status: 'completed', tab }; proof = { kind: 'opened', stamp, receipt };
            delivery.noteOutcome(context, request, { action: record.action, dispatchOutcome: 'completed' });
          } else {
            const args = params.arguments;
            if (!('tab' in args)) throw refused('tab_not_found');
            const target = authority.target(args.tab);
            if (params.name === 'browser_tab_close') {
              authority.visible(target, recipient);
              const action = authority.opaque('act');
              delivery.noteOutcome(context, request, { action, dispatchOutcome: 'not_dispatched' });
              try { await activity.request(target, recipient, clientLabel(authority.attachment(recipient).label), signal, deadline); }
              catch (error) {
                if (authority.wasClosed(target) && authority.connected(recipient))
                  delivery.noteOutcome(context, request, { action, dispatchOutcome: 'outcome_unknown' });
                throw error;
              }
              delivery.noteOutcome(context, request, { action, dispatchOutcome: 'completed' });
              const receipt = authority.completedClose(target, recipient, request.id, action);
              value = { action, status: 'completed', tab: target.id, closed: true }; proof = { kind: 'close', receipt };
            } else {
              const mutation = !['browser_snapshot', 'browser_screenshot'].includes(params.name), stamp = authority.capture(target, recipient);
              let inspectionIdentity: string | undefined;
              const result = await queue.run(stamp, params.name, { request: request.id, mutation,
                screenshot: params.name === 'browser_screenshot', ...('snapshot' in args ? { snapshot: args.snapshot } : {}), deadline, signal }, async execution => {
                if (params.name === 'browser_snapshot') inspectionIdentity = authority.reserveSnapshot(stamp);
                if (params.name === 'browser_screenshot' && 'snapshot' in args) inspectionIdentity = args.snapshot;
                // While the action runs, the agents' rule on addresses applies to a navigation
                // that starts in the tab and to a window its page opens.
                const end = mutation ? tabs().beginPopupAction(target, recipient) : () => {};
                try { return await operations.agent(request, execution, inspectionIdentity); } finally { end(); }
              });
              value = result.value;
              if (result.action) {
                delivery.noteOutcome(context, request, { action: result.action, dispatchOutcome: 'completed' });
                proof = { kind: 'action', stamp: result.stamp, action: result.action };
              } else {
                if (!inspectionIdentity) throw unavailable('browser');
                proof = { kind: params.name === 'browser_snapshot' ? 'snapshot' : 'screenshot', stamp: result.stamp, identity: inspectionIdentity };
              }
            }
          }
        }
        if (signal.aborted || performance.now() >= deadline) throw refused('request_refused');
        delivery.stage(context, request, value, proof);
        const records = staged.get(context); if (!records) throw unavailable('browser');
        records.set(request.id, { proof, invalidated: false, ...(proof.kind === 'tabs' ? { listDigest: hash(responseBytes(request.id, true, value)) } : {}) });
        return value;
      } catch (error) {
        noteFailure(context, request, error);
        const recipient = context.attachment?.id;
        const status = recipient ? queue.status(recipient, request.id) : undefined;
        // An action that reached the page and ended without settling gets the bound of a stop.
        if (status?.mutation && status.dispatchOutcome === 'outcome_unknown' && !authority.wasClosed(status.target) && phase === 'live')
          void failures.stopped(status.target).catch(() => {});
        throw error;
      }
    },
    guardControl(context, kind: ControlFrameKind, bytes) {
      live(); delivery.assertContext(context);
      const value: unknown = JSON.parse(Buffer.from(bytes).toString('utf8'));
      if (kind === 'hello') {
        if (!validator('wire.HelloResult')(value) || value.result.attachment?.id !== context.attachment?.id ||
            value.result.attachment?.label !== context.attachment?.label) throw unavailable('browser');
      } else if (kind === 'ping') { if (!validator('wire.Ping')(value)) throw unavailable('browser'); }
      else {
        if (!validator('wire.Response')(value) || !value.ok) throw unavailable('browser');
        if (kind === 'pong' ? Object.keys(value.result).length !== 0 : !validator('wire.CancelResult')(value.result)) throw unavailable('browser');
      }
      delivery.assertContext(context);
    },
    commitResponse(context, request, success, bytes) {
      if (success) {
        delivery.commit(context, request, bytes);
        const record = opens.get(context)?.get(request.id); if (record) record.committed = true;
      } else delivery.commitFailure(context, request, bytes);
    },
    redactedFailure(context, request, error) {
      // A failed open leaves no tab behind. Start closing its tabs now; forget remains a backstop.
      const open = opens.get(context)?.get(request.id);
      if (open && !open.committed) void failOpen(open).catch(() => boundary.fatal.fail('native_retirement_unavailable'));
      let mapped = error;
      const record = staged.get(context)?.get(request.id);
      if (record && error instanceof BrowserFailure && error.detail.code === 'browser_unavailable' && request.method === 'tool') {
        const recipient = client(context), proof = record.proof;
        try {
          if ('stamp' in proof) {
            authority.visible(proof.stamp.target, recipient);
            authority.expected(proof.stamp.target, proof.stamp.life);
            authority.check(proof.stamp);
            if (record.invalidated) throw refused('state_changed');
          } else if (proof.kind === 'tabs') {
            if (record.invalidated || hash(responseBytes(request.id, true, projectAgentTabs(tabs()))) !== record.listDigest) throw refused('state_changed');
          }
        } catch (current) {
          if (current instanceof BrowserFailure && ['tab_not_found', 'state_changed', 'stale_snapshot', 'request_refused'].includes(current.detail.code)) mapped = current;
          else throw current;
        }
      }
      return delivery.redactedFailure(context, request, mapped);
    },
    forget(context, request) {
      endActivity.get(request)?.(); endActivity.delete(request);
      const record = opens.get(context)?.get(request.id);
      if (record && !record.committed) void failOpen(record).catch(() => boundary.fatal.fail('native_retirement_unavailable'));
      delivery.forget(context, request); opens.get(context)?.delete(request.id); requests.get(context)?.delete(request.id); staged.get(context)?.delete(request.id);
    },
    disconnect(context) {
      delivery.disconnect(context);
      if (context.attachment) {
        if (runtime) runtime.disconnect(context); else disconnect(context.attachment.id);
      }
      opens.delete(context);
      requests.delete(context);
      staged.delete(context);
    },
    cancel(context, request) {
      live(); delivery.assertContext(context);
      if (context.endpoint === 'management') return; // lookup ACK is not cancellation/rollback proof
      const recipient = client(context), status = queue.status(recipient, request), open = opens.get(context)?.get(request);
      if (open) {
        void failOpen(open).catch(() => boundary.fatal.fail('native_retirement_unavailable'));
        authority.changed();
      }
      if (status) {
        const original = requests.get(context)?.get(request);
        if (!original) return authority.exhausted();
        if (status.action) delivery.noteOutcome(context, original, { action: status.action, dispatchOutcome: status.dispatchOutcome });
        queue.cancel(recipient, request);
        if (status.mutation && status.dispatchOutcome === 'outcome_unknown' && !authority.wasClosed(status.target))
          void failures.stopped(status.target).catch(() => {});
      }
    },
    fatal() { phase = 'closed'; activity.stop(); return boundary.fatal.fail('native_boundary_unavailable'); },
  });
  return Object.freeze<TabHost>({ authority, lifecycle, shell, control, dispatch,
    bind(registryValue, host, registration) {
      prepared(); assertTabRegistry(registryValue); assertWindowHost(host); assertShellRegistration(registration, host);
      if ((registry && registry !== registryValue) || windows.has(host)) throw unavailable('browser');
      registry = registryValue; everBound = true; windows.set(host, registration);
      host.onClosed(() => { windows.delete(host); runtime?.lastWindowClosed(); });
    },
    bindRuntime(value) {
      prepared(); assertHostLifecycle(value);
      if (runtime || value.phase !== 'starting') throw unavailable('browser'); runtime = value;
      if (everBound && control.windowCount() === 0) runtime.lastWindowClosed();
    },
    runEnd(id) { const context = contexts.get(id); if (context && runtime) runtime.disconnect(context); else disconnect(id); },
    healthFailure(target, fault) {
      live(); return failures.failure(target, fault);
    },
    documentReady(target, receipt) {
      live();
      if (authority.faultAvailability(target) || authority.recovering(target)) return;
      markPrepared(target, authority.life(target), receipt); authority.changed();
      // The person's own drags need the interception off in a document no agent is acting in.
      queue.quiet(target);
    },
    recovered(transition, receipt, assertCurrent) {
      const guard = () => {
        const result: unknown = assertCurrent(); if (result !== undefined) return authority.exhausted();
        live(); authority.assertRecovery(transition); authority.assertDocument(transition.target, receipt);
        if (!receipt.ready || receipt.availability !== 'ready') throw refused('state_changed');
      };
      guard(); const target = transition.target, page = target.page;
      if (page !== receipt.page || page === transition.original) throw refused('request_refused');
      try {
        page.window.guardRetirementTransition(() => {
          const before = page.binding(), after = page.setNativeBlocked(false);
          if (authority.wasClosed(target) || page.retirement()) return;
          if (!receipt.ready || receipt.availability !== 'ready') {
            // Genuine document/fault callbacks may already have reblocked this
            // exact binding. The native wrapper checked its own original ack.
            let actual = page.binding(); if (!actual.blocked) actual = page.setNativeBlocked(true);
            if (actual.retired || actual.id !== before.id || actual.nonce !== before.nonce ||
                actual.webContentsId !== before.webContentsId || !actual.blocked || actual.revision < before.revision + 1)
              return authority.exhausted();
            return;
          }
          if (!before.blocked || after.blocked || after.retired || after.id !== before.id || after.nonce !== before.nonce ||
              after.webContentsId !== before.webContentsId || after.revision !== before.revision + 1) return authority.exhausted();
        });
        guard(); authority.finishRecovery(transition, receipt);
        // Terminal publication: no fallible guard/readback is allowed after it.
      } catch (error) {
        authority.assertHealthy();
        if (!authority.wasClosed(target) && target.page === page && !page.retirement()) {
          page.window.guardRetirementTransition(() => {
            const before = page.binding(); if (before.blocked) return;
            const after = page.setNativeBlocked(true);
            if (authority.wasClosed(target) || page.retirement()) return;
            if (after.retired || !after.blocked || after.id !== before.id || after.nonce !== before.nonce ||
                after.webContentsId !== before.webContentsId || after.revision !== before.revision + 1) return authority.exhausted();
          });
        }
        throw error;
      }
    },
  });
}
