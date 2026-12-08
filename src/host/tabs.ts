import { randomBytes } from 'node:crypto';
import type { Contract } from '../contracts/generated.js';
import { BrowserFailure, invalidInput, unavailable } from '../contracts/errors.js';
import { assertPageRetirement, assertPageSurface, assertWindowHost, type PageSurface, type WindowHost } from './windows.js';
import { agentURL, AgentNavigationPolicy } from '../automation/navigation.js';

export type TabState = Readonly<Contract<'browser.ShellTab'>>;
export interface TabTarget {
  readonly id: string; readonly page: PageSurface;
  /** Set at the start of a top-level navigation, retained for its redirects. */
  readonly agentNavigation: boolean;
}
/** Host-created pending-open transaction, carried only by the actual inherited
 * PopupBudget. Never reconstructed by scanning the profile's other tabs. */
export interface AgentOpenScope {
  assertCurrent(source?: TabTarget): void;
  registered(target: TabTarget, opener?: TabTarget): void;
  failed(target: TabTarget): Promise<void>;
}
/** ABR-10 supplies the sole authority; ABR-11 supplies current-document preparation.
 * No default implementation can register a tab or claim a ready document. */
export interface TabLifecycle {
  assertAdmission(): void;
  connected(client: string): boolean;
  /** The returned predicate says whether the person kept the tab; a failed open then leaves it. */
  register(target: TabTarget, initial: TabState): () => boolean;
  state(target: TabTarget): TabState;
  invalidate(target: TabTarget): void;
  removed(target: TabTarget): void;
  prepare(target: TabTarget, url: string): Promise<void>;
  changed(): void;
  exhausted(): never;
}
export function refused(code: 'request_refused' | 'state_changed' | 'tab_not_found', remedy = 'Read current browser state before trying again.'): BrowserFailure {
  return new BrowserFailure({ code, message: code === 'tab_not_found' ? 'Tab not found.' :
    code === 'state_changed' ? 'The tab or its page changed while the request was under way.' : 'The Browser refused the request.',
    retryable: true, remedy });
}
/** Shared user navigation policy. Never guess a scheme or use a search provider. */
export function userURL(value: string): string {
  if ([...value].length > 8192 || /[\u0000-\u0020\u007f]/u.test(value) || /[\uD800-\uDFFF]/u.test(value)) throw invalidInput();
  if (value === 'about:blank') return value;
  let url: URL; try { url = new URL(value); } catch { throw invalidInput(); }
  if (!['http:', 'https:'].includes(url.protocol) || !url.hostname || url.username || url.password) throw invalidInput();
  return url.href;
}
export interface TabRegistry {
  all(): readonly TabTarget[];
  get(id: string): TabTarget;
  state(target: TabTarget): TabState;
  /** The person's new tab comes to the front, unless `background` keeps it behind. */
  openUser(window: WindowHost, url?: string, background?: boolean): Promise<TabTarget>;
  /** An agent's new tab opens behind the tab in front. It is shown only when the profile has no other tab. */
  openAgent(window: WindowHost, client: string, url: string, scope: AgentOpenScope): Promise<TabTarget>;
  select(window: WindowHost, id: string): TabTarget;
  selected(window: WindowHost): TabTarget | undefined;
  /** Only explicit recovery may publish a fresh physical page on this logical tab. */
  replace(target: TabTarget, original: PageSurface, replacement: PageSurface,
    assertCurrent: () => void, publish: () => void): void;
  /** Closes a tab, for the person and for an agent alike. A tab that is already closing answers
   * with the same close. With `window`, the tab must belong to that window. */
  close(id: string, window?: WindowHost): Promise<void>;
  /** Roll back only this opening's original page, unless the person kept the tab. */
  discardFailedOpen(target: TabTarget, original: PageSurface): Promise<void>;
  retireWindowTabs(window: WindowHost): Promise<void>;
  closeWindow(window: WindowHost): Promise<void>;
  /** From here until the returned function runs, an agent's changing action runs in the tab: the
   * agents' rule on addresses applies to navigations that start, and popups count against it. */
  beginPopupAction(target: TabTarget, client: string): () => void;
}
const registries = new WeakSet<object>();
const assignedPages = new WeakSet<PageSurface>();
const replacementReservations = new WeakMap<PageSurface, object>();
export function assertTabRegistry(value: TabRegistry): void {
  if (!registries.has(value)) throw unavailable('browser');
}
/** One registry per profile, shared by all its windows. IDs never repeat in this process. */
const issued = new Set<string>();
function tabId(exhausted: () => never): string {
  const id = `tab_${randomBytes(16).toString('base64url')}`;
  if (issued.size >= 1000000 || issued.has(id)) return exhausted(); issued.add(id); return id;
}
export function createTabRegistry(lifecycle: TabLifecycle): TabRegistry {
  const tabs = new Map<string, TabTarget>(), closing = new Set<TabTarget>();
  const bindings = new WeakMap<TabTarget, { page: PageSurface; agentNavigation: boolean }>();
  const selection = new Map<WindowHost, TabTarget>();
  interface PendingRetirement { promise: Promise<void>; ready: Promise<void>; start(): void }
  const retirements = new WeakMap<TabTarget, PendingRetirement>();
  const registered = new WeakMap<TabTarget, () => boolean>();
  const registrationAttempted = new WeakSet<TabTarget>();
  const windowClosures = new WeakMap<WindowHost, Promise<void>>();
  interface PopupBudget { count: number; client: string; active: boolean; scope?: AgentOpenScope }
  const openingForAgent = new WeakSet<PageSurface>();
  const actions = new Map<TabTarget, { budget: PopupBudget }>();
  const finishBudget = (budget: PopupBudget) => {
    budget.active = false;
    for (const [target, action] of actions) if (action.budget === budget) actions.delete(target);
  };
  const assertTarget = (target: TabTarget) => {
    lifecycle.assertAdmission(); assertPageSurface(target.page);
    if (tabs.get(target.id) !== target || closing.has(target) || windowClosures.has(target.page.window)) throw refused('tab_not_found');
  };
  const state = (target: TabTarget) => { assertTarget(target); return lifecycle.state(target); };
  function prepareRetirement(target: TabTarget): PendingRetirement {
    const pending = retirements.get(target);
    if (pending) return pending;
    if (tabs.get(target.id) !== target) throw refused('tab_not_found');
    const page = target.page, window = page.window;
    let resolve!: () => void, reject!: (reason: unknown) => void, prepared!: () => void;
    const promise = new Promise<void>((yes, no) => { resolve = yes; reject = no; });
    const ready = new Promise<void>(yes => { prepared = yes; });
    let started = false;
    const record: PendingRetirement = { promise, ready,
      start() {
        if (started) return; started = true;
        void ready.then(() => {
          // This remains the one exact Native provider, after synchronous authority closure.
          void page.retire().then(() => {
            window.guardRetirementTransition(() => {
              tabs.delete(target.id); closing.delete(target); registered.delete(target);
              if (registrationAttempted.has(target)) lifecycle.removed(target);
              lifecycle.changed();
            });
            resolve();
          }, reject);
        });
      },
    };
    retirements.set(target, record);
    closing.add(target); actions.delete(target);
    // Publish guards/promises before any callback can re-enter. No native detach/close here.
    window.guardRetirementTransition(() => {
      const originalRetirement = page.retirement();
      if (originalRetirement) assertPageRetirement(page, originalRetirement);
      else page.setNativeBlocked(true);
      if (selection.get(window) === target) {
        const next = [...tabs.values()].find(tab => registered.has(tab) && tab.page.window === window && !closing.has(tab) && !tab.page.retirement());
        if (!windowClosures.has(window) && next) window.select(next.page, () => { selection.set(window, next); });
        else window.clearSelection(page, () => { if (selection.get(window) === target) selection.delete(window); });
      }
      // A native placement can lose before the first lifecycle registration.
      // Such a blocked tentative tab has no jobs and no authority record to invalidate.
      // Its authentic physical retirement still uses this same once-only path.
      if (registrationAttempted.has(target)) return lifecycle.invalidate(target);
    });
    prepared(); return record;
  }
  function retire(target: TabTarget): Promise<void> {
    const pending = prepareRetirement(target); pending.start(); return pending.promise;
  }
  function discardFailedOpen(target: TabTarget, original: PageSurface): Promise<void> {
    if (target.page !== original) {
      // Recovery replaced this opening's page; its authentic retirement is the cleanup.
      const receipt = original.retirement();
      if (!receipt) return lifecycle.exhausted(); assertPageRetirement(original, receipt);
      if (receipt.phase !== 'retired') return lifecycle.exhausted();
      return Promise.resolve();
    }
    const pending = retirements.get(target);
    if (pending) return pending.promise; // join a genuine close, including one already finished
    if (tabs.get(target.id) !== target) return lifecycle.exhausted();
    // The person kept this tab: its failed open closes nothing. The person can still close it.
    if (registered.get(target)?.()) return Promise.resolve();
    return retire(target);
  }
  async function retireWindowTabs(window: WindowHost): Promise<void> {
    assertWindowHost(window);
    const pending = [...tabs.values()].filter(target => target.page.window === window).map(prepareRetirement);
    await Promise.all(pending.map(target => target.ready));
    for (const target of pending) target.start();
    await Promise.all(pending.map(target => target.promise));
    if ([...tabs.values()].some(target => target.page.window === window)) throw unavailable('profile');
    selection.delete(window);
  }
  function installPageEvents(target: TabTarget, page: PageSurface) {
    // Closures keep the originating page. A stale event cannot resolve the
    // logical target's newer page and acquire its authority or popup budget.
    const current = () => tabs.get(target.id) === target && target.page === page && !closing.has(target) &&
      !windowClosures.has(page.window) && !page.retirement();
    const policy = new AgentNavigationPolicy();
    // A tab has no owner, so the Browser cannot tell who caused a navigation. The agents' rule on
    // addresses applies to one that starts while an agent's changing action runs in the tab.
    const binding = bindings.get(target)!;
    const agent = () => actions.has(target) || openingForAgent.has(page);
    page.view.webContents.setWindowOpenHandler(details => {
      if (current()) void popup(target, page, details.url).catch(() => {});
      return { action: 'deny' };
    });
    page.view.webContents.on('will-navigate', event => {
      try { if (!current()) throw refused('state_changed');
        if (agent()) policy.start(event.url, page.view.webContents.getURL()); else userURL(event.url);
        lifecycle.assertAdmission(); }
      catch { event.preventDefault(); }
    });
    page.view.webContents.on('will-frame-navigate', event => {
      try { if (!current()) throw refused('state_changed');
        if (event.isMainFrame && agent()) agentURL(event.url, page.view.webContents.getURL());
        lifecycle.assertAdmission(); }
      catch { event.preventDefault(); }
    });
    page.view.webContents.on('did-start-navigation', event => {
      if (!current() || !event.isMainFrame) return;
      binding.agentNavigation = agent();
      try { if (binding.agentNavigation) policy.start(event.url, page.view.webContents.getURL()); }
      catch { /* Cancellable barriers own refusal; document authority fences an issued load. */ }
    });
    page.view.webContents.on('will-redirect', (event, address, _inPlace, main) => {
      try { if (!current()) throw refused('state_changed');
        if (main && binding.agentNavigation) policy.redirect(address); else userURL(address);
        lifecycle.assertAdmission(); }
      catch { event.preventDefault(); }
    });
    page.view.webContents.on('will-prevent-unload', event => event.preventDefault());
  }
  /** `client` is the agent whose call opens the tab, or whose running action a page's popup belongs to. */
  async function open(window: WindowHost, url: string, client?: string,
    inheritedBudget?: PopupBudget, background = false, scope?: AgentOpenScope, opener?: TabTarget): Promise<TabTarget> {
    lifecycle.assertAdmission(); assertWindowHost(window); url = client ? agentURL(url) : userURL(url);
    if (windowClosures.has(window)) throw refused('request_refused', 'This browser window is closing.');
    if (tabs.size >= 64 || [...tabs.values()].filter(tab => tab.page.window === window).length >= 7)
      throw refused('request_refused', 'A profile can have up to seven open tabs. Close a tab before opening another.');
    if (client && !lifecycle.connected(client)) throw refused('request_refused');
    if (client && !inheritedBudget && !scope) throw refused('request_refused');
    const budget: PopupBudget | undefined = client ? inheritedBudget ?? { count: 0, client, active: true, ...(scope ? { scope } : {}) } : undefined;
    const scopeCurrent = (source: TabTarget | undefined = opener) => {
      if (budget?.scope) { const result: unknown = budget.scope.assertCurrent(source); if (result !== undefined) return lifecycle.exhausted(); }
    };
    if (budget && (!budget.active || budget.count >= 10 || budget.client !== client)) throw refused('request_refused');
    scopeCurrent();
    if (budget) budget.count++; // shared by every descendant; includes the initial agent-open tab
    const original = window.createPage(), physical = { page: original, agentNavigation: false };
    if (client) openingForAgent.add(original);
    const target: TabTarget = Object.freeze({ id: tabId(() => lifecycle.exhausted()), get page() { return physical.page; },
      get agentNavigation() { return physical.agentNavigation; } });
    bindings.set(target, physical);
    assignedPages.add(physical.page);
    const initial: TabState = { tab: target.id, inputReady: false, pageAvailability: 'unavailable' };
    tabs.set(target.id, target);
    try {
      const register = () => {
        registrationAttempted.add(target);
        registered.set(target, lifecycle.register(target, initial));
        if (budget?.scope) {
          const result: unknown = budget.scope.registered(target, opener);
          if (result !== undefined) return lifecycle.exhausted(); scopeCurrent(target);
        }
      };
      // Register before placement notifications can publish this new target.
      // Unregistered tentative records are never in the external registry view.
      if (!background && (!client || !selection.has(window))) {
        const previous = selection.get(window);
        window.select(physical.page, () => {
          if (tabs.get(target.id) !== target || closing.has(target) || windowClosures.has(window) || target.page !== physical.page)
            throw refused('state_changed');
          selection.set(window, target);
          try { register(); }
          catch (error) {
            if (selection.get(window) === target) { if (previous) selection.set(window, previous); else selection.delete(window); }
            throw error;
          }
        });
      } else register();
      if (budget) actions.set(target, { budget });
      installPageEvents(target, physical.page);
      await lifecycle.prepare(target, url);
      scopeCurrent(target);
      assertTarget(target);
      if (client && !lifecycle.connected(client)) throw refused('state_changed');
      lifecycle.changed(); return target;
    } catch (error) {
      // A tab whose open failed does not stay, unless the person kept it meanwhile: it is listed
      // from registration on. A kept tab does not turn a failed open into a success. The scope
      // also cleans up its own popup descendants. Retirement failures remain profile-fatal.
      if (registered.has(target) && budget?.scope) await budget.scope.failed(target);
      else await discardFailedOpen(target, original);
      throw error;
    } finally {
      openingForAgent.delete(original);
      if (budget && !inheritedBudget) finishBudget(budget);
    }
  }
  async function popup(opener: TabTarget, page: PageSurface, url: string) {
    if (opener.page !== page || page.retirement()) throw refused('state_changed');
    state(opener);
    // A page's new window is a new tab of the same profile behind the tab in front.
    const action = actions.get(opener);
    if (!action) return open(opener.page.window, userURL(url), undefined, undefined, true);
    agentURL(url, page.view.webContents.getURL());
    if (!action.budget.active || action.budget.count >= 10 || !lifecycle.connected(action.budget.client)) throw refused('request_refused');
    return open(opener.page.window, url, action.budget.client, action.budget, true, undefined, opener);
  }
  const registry: TabRegistry = Object.freeze({
    all: () => [...tabs.values()].filter(target => registered.has(target) && !closing.has(target) && !windowClosures.has(target.page.window)),
    get(id: string) { const target = tabs.get(id); if (!target || !registered.has(target)) throw refused('tab_not_found'); assertTarget(target); return target; },
    state,
    openUser: (window: WindowHost, url = 'about:blank', background = false) =>
      open(window, url, undefined, undefined, background),
    openAgent: (window: WindowHost, client: string, url: string, scope: AgentOpenScope) => open(window, url, client, undefined, false, scope),
    select(window: WindowHost, id: string) {
      const target = registry.get(id); if (target.page.window !== window) throw refused('tab_not_found');
      const page = target.page;
      window.select(page, () => { assertTarget(target); if (target.page !== page) throw refused('state_changed'); selection.set(window, target); });
      return target;
    },
    selected: (window: WindowHost) => selection.get(window),
    replace(target: TabTarget, original: PageSurface, replacement: PageSurface, assertCurrent: () => void, publish: () => void) {
      assertTarget(target); assertPageSurface(replacement);
      const check = () => { const value: unknown = assertCurrent(); if (value !== undefined) return lifecycle.exhausted(); };
      check();
      const physical = bindings.get(target), retired = original.retirement();
      if (!physical || physical.page !== original || original === replacement || !retired || closing.has(target) ||
          replacement.window !== original.window || replacement.session !== original.session || replacement.retirement())
        throw refused('state_changed');
      assertPageRetirement(original, retired);
      // The authentic receipt already owns original destroyed/detached proof.
      // Pinned WebContentsView clears its getter after destruction.
      if (retired.phase !== 'retired') throw refused('request_refused');
      if (assignedPages.has(replacement) || replacementReservations.has(replacement) || !original.window.owns(replacement))
        throw refused('request_refused');
      const reservation = Object.freeze({ target, original, replacement }); replacementReservations.set(replacement, reservation);
      const binding = replacement.binding();
      if (!binding.blocked || binding.retired || binding.webContentsId !== replacement.view.webContents.id ||
          binding.id === original.identity.id || binding.nonce === original.identity.nonce)
        return lifecycle.exhausted();
      installPageEvents(target, replacement); check();
      const window = original.window, selected = selection.get(window) === target;
      const commit = () => {
        check();
        if (tabs.get(target.id) !== target || closing.has(target) || windowClosures.has(window) || physical.page !== original ||
            replacementReservations.get(replacement) !== reservation || !window.owns(replacement) || assignedPages.has(replacement) ||
            (selection.get(window) === target) !== selected || (selected && window.selected() !== replacement)) throw refused('state_changed');
        physical.page = replacement; physical.agentNavigation = false; assignedPages.add(replacement); replacementReservations.delete(replacement); actions.delete(target);
        // After publication starts, uncertainty is fatal rather than rollback.
        window.guardRetirementTransition(publish);
      };
      if (selected) window.select(replacement, commit);
      else commit();
      // A failed candidate stays reserved until authentic retirement/collection;
      // it can never be reused as another tab's fresh replacement.
    },
    close(id: string, window?: WindowHost) {
      const target = tabs.get(id); if (!target || (window && target.page.window !== window)) throw refused('tab_not_found');
      const pending = retirements.get(target);
      if (pending) return pending.promise;
      state(target); return retire(target);
    },
    discardFailedOpen, retireWindowTabs,
    closeWindow(window: WindowHost) {
      const pending = windowClosures.get(window); if (pending) return pending;
      assertWindowHost(window);
      let resolve!: () => void, reject!: (reason: unknown) => void;
      const promise = new Promise<void>((yes, no) => { resolve = yes; reject = no; });
      windowClosures.set(window, promise); // precedes every invalidation/native callback
      void retireWindowTabs(window).then(() => window.close()).then(resolve, reject);
      return promise;
    },
    beginPopupAction(target: TabTarget, client: string) {
      state(target);
      if (actions.has(target) || !lifecycle.connected(client)) throw refused('request_refused');
      const action = { budget: { client, count: 0, active: true } };
      actions.set(target, action);
      return () => finishBudget(action.budget);
    },
  });
  registries.add(registry); return registry;
}
