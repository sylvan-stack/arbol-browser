import { BrowserFailure, unavailable } from '../contracts/errors.js';
import { refused, type TabTarget } from './tabs.js';

const tailMs = 30_000, hintMs = 10_000;
type Timer = ReturnType<typeof setTimeout>;
interface Activity { label: string; calls: number; tail?: Timer }
interface Waiter { client: string; label: string; deadline: number; settle(result: Promise<void>): void }
interface Hint { waiters: Set<Waiter>; timer: Timer }
const keptOpen = () => new BrowserFailure({ code: 'tab_kept_open', message: 'The person kept this tab open.', retryable: false });

/** One per profile. Keys are logical tabs and attachment identities, never labels, documents or selection. */
export class TabActivity {
  private readonly working = new Map<TabTarget, Map<string, Activity>>();
  private readonly hints = new Map<TabTarget, Hint>();
  private readonly kept = new WeakSet<TabTarget>();
  constructor(private readonly changed: () => void, private readonly close: (target: TabTarget) => Promise<void>) {}

  /** Whether the person kept the tab. A failed open then leaves it open. */
  isKept(target: TabTarget): boolean { return this.kept.has(target); }

  view(target: TabTarget) {
    const agents = Array.from(this.working.get(target)?.values() ?? [], entry => entry.label);
    const closing = this.hints.get(target)?.waiters.values().next().value?.label;
    return { ...(agents.length ? { agents } : {}), ...(closing ? { closing } : {}) };
  }
  begin(target: TabTarget, client: string, label: string): () => void {
    let agents = this.working.get(target);
    if (!agents) this.working.set(target, agents = new Map());
    const previous = agents.get(client), entry = previous ?? { label, calls: 0 };
    agents.set(client, entry); clearTimeout(entry.tail); entry.calls++;
    if (!previous) this.changed();
    return () => {
      if (agents.get(client) !== entry || --entry.calls !== 0) return;
      entry.tail = setTimeout(() => {
        agents.delete(client); if (!agents.size) this.working.delete(target); this.changed();
      }, tailMs);
    };
  }
  request(target: TabTarget, client: string, label: string, signal: AbortSignal, deadline: number): Promise<void> {
    if (signal.aborted || performance.now() >= deadline) throw refused('state_changed');
    if (this.kept.has(target)) throw keptOpen();
    const window = target.page.window.window;
    if (!window.isVisible() || window.isMinimized()) return this.close(target);
    let hint = this.hints.get(target);
    if (!hint) {
      const timer = setTimeout(() => {
        if (this.hints.get(target) !== group) return;
        // On wake the hint timer and transport deadlines may both be overdue.
        for (const waiter of group.waiters) if (performance.now() >= waiter.deadline) {
          group.waiters.delete(waiter); waiter.settle(Promise.reject(refused('state_changed')));
        }
        if (!group.waiters.size) { this.take(target); this.changed(); return; }
        const failed = (error: unknown) => {
          if (this.hints.get(target) === group) { this.failHint(target, error); this.changed(); }
        };
        // The registry invalidates synchronously; its authentic retirement settles the waiters.
        try { void this.close(target).catch(failed); } catch (error) { failed(error); }
      }, hintMs);
      this.hints.set(target, hint = { timer, waiters: new Set() });
    }
    const group = hint;
    return new Promise<void>((resolve, reject) => {
      const withdraw = () => {
        if (!group.waiters.delete(waiter)) return;
        if (!group.waiters.size) this.take(target);
        reject(refused('state_changed')); this.changed();
      };
      const waiter: Waiter = { client, label, deadline, settle(result) {
        signal.removeEventListener('abort', withdraw); resolve(result);
      } };
      group.waiters.add(waiter); signal.addEventListener('abort', withdraw, { once: true }); this.changed();
    });
  }
  keep(target: TabTarget): void {
    if (!this.hints.has(target)) throw refused('state_changed');
    this.kept.add(target); this.failHint(target, keptOpen()); this.changed();
  }
  private take(target: TabTarget) {
    const hint = this.hints.get(target);
    this.hints.delete(target); clearTimeout(hint?.timer); return hint?.waiters;
  }
  private failHint(target: TabTarget, error: unknown) {
    for (const waiter of this.take(target) ?? []) waiter.settle(Promise.reject(error));
  }
  retiring(target: TabTarget, retirement: () => Promise<void>): void {
    const agents = this.working.get(target);
    if (agents) { for (const entry of agents.values()) clearTimeout(entry.tail); agents.clear(); this.working.delete(target); }
    this.kept.delete(target);
    const waiters = this.take(target);
    if (waiters?.size) {
      const result = retirement(); for (const waiter of waiters) waiter.settle(result);
    }
  }
  disconnect(client: string): void {
    for (const [target, agents] of this.working) {
      clearTimeout(agents.get(client)?.tail); agents.delete(client); if (!agents.size) this.working.delete(target);
    }
    for (const [target, hint] of this.hints) {
      for (const waiter of hint.waiters) if (waiter.client === client) {
        hint.waiters.delete(waiter); waiter.settle(Promise.reject(unavailable('browser')));
      }
      if (!hint.waiters.size) this.take(target);
    }
  }
  stop(): void {
    for (const target of this.hints.keys()) this.failHint(target, unavailable('browser'));
    for (const agents of this.working.values()) { for (const entry of agents.values()) clearTimeout(entry.tail); agents.clear(); }
    this.working.clear();
  }
}
