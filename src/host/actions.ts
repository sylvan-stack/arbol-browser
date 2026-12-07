import { performance } from 'node:perf_hooks';
import type { Contract } from '../contracts/generated.js';
import { BrowserFailure, PageInputRefusal, type ErrorCode } from '../contracts/errors.js';
import { TabAuthority, type AuthorityStamp, type DocumentReceipt, type Invalidation, type NavigationContinuation, type PageLife } from './authority.js';
import type { PageWork } from './tab-host.js';
import { refused, type TabTarget } from './tabs.js';
import { ClassifiedGeometryRefusal, classifiedRefusal } from '../content/sensitive.js';

export type Sequence = 'pointer' | 'drag' | 'composition' | 'key' | 'wheel';
/** A real operation-specific settlement producer must supply these observations.
 * It must prove trusted delivery and balanced sequences (including scroll/drop
 * presentation settlement); command acknowledgement alone cannot produce this. */
export interface OperationSettlement {
  readonly action: string;
  readonly operation: string;
  readonly original: DocumentReceipt;
  readonly current: DocumentReceipt;
  readonly delivered: true;
  readonly quiescent: true;
  readonly command: number;
}
export interface ActionExecution {
  readonly action: string | undefined;
  readonly stamp: AuthorityStamp;
  readonly signal: AbortSignal;
  readonly deadline: number;
  readonly command: number;
  readonly navigation: NavigationContinuation | undefined;
  /** Every actual engine command is admitted here immediately before issue. */
  dispatch<T>(command: () => Promise<T>): Promise<T>;
  beginSequence(sequence: Sequence): void;
  settle(proof: OperationSettlement): void;
}
export interface ActionCompletion<T> { readonly value: T; readonly action?: string; readonly stamp: AuthorityStamp }
interface Task {
  stamp: AuthorityStamp; request: string; operation: string; mutation: boolean; screenshot: boolean; snapshot?: string;
  action?: string; controller: AbortController; deadline: number;
  dispatched: boolean; settled: boolean; retired: boolean; started: boolean; workDone: boolean; countedRead: boolean;
  resultStamp?: AuthorityStamp;
  navigation?: NavigationContinuation;
  command: number; terminal: boolean;
  sequences: Set<Sequence>; issued: Set<Promise<void>>; safe: Promise<void>; safeResolve(): void;
  start(): void; reject(error: unknown): void; cleanup(): void;
  captureHeld?: boolean;
}
export interface CaptureReservation {
  readonly original: DocumentReceipt;
  assertOriginal(): void;
  /** Only after original lifecycle, animation and responsiveness verification. */
  restored(): void;
}
/** Internal recognized condition retains the original read stamp for the final
 * protected failure commitment. No provider message or page text is retained. */
export class ClassifiedReadRefusal extends ClassifiedGeometryRefusal {
  constructor(readonly stamp: AuthorityStamp) { super(); }
}
/** The queue checked the original target and no command on this action was dispatched. */
export class ClassifiedInputRefusal extends PageInputRefusal {
  constructor(readonly stamp: AuthorityStamp, reason: PageInputRefusal['reason'], action: string) { super(reason, action); }
}
/** One tab's line of changing actions. `ending` is set while the tab's drag interception is being
 * switched off: an action that arrives then waits for it. */
interface Slot { active?: Task; waiting: Task[]; ending?: boolean }
interface Preparation {
  target: TabTarget; life: PageLife; controller: AbortController; completion: Promise<void>; retired: boolean;
}
export interface IssuedNavigation {
  readonly token: NavigationContinuation;
  readonly command: number;
  readonly operation: string;
  assertCurrent(): void;
}
const issuedExecutions = new WeakMap<ActionExecution, (authority: TabAuthority) => IssuedNavigation>();
const executionQueues = new WeakMap<ActionExecution, ActionQueue>();
/** Retain the actual queue behind an authentic execution; host composition does
 * not expose or replace the tab host's private queue to install inspection. */
export function owningQueue(execution: ActionExecution): ActionQueue {
  const queue = executionQueues.get(execution); if (!queue) throw refused('request_refused'); return queue;
}
/** Private host adapter proof of an actual ActionQueue-issued command. */
export function issuedNavigation(execution: ActionExecution, authority: TabAuthority): IssuedNavigation {
  const current = issuedExecutions.get(execution);
  if (!current) throw refused('request_refused'); return current(authority);
}
/** The record of the agents' running and waiting actions of one profile: one line of actions
 * per tab, in which the changing actions of every agent run one at a time. */
export class ActionQueue implements PageWork {
  private readonly slots = new Map<TabTarget, Slot>();
  private readonly tasks = new Set<Task>();
  private readonly preparations = new Set<Preparation>();
  private readonly executions = new WeakMap<ActionExecution, Task>();
  private readonly captures = new Map<TabTarget, Task>();
  private reads = 0;
  private screenshots = 0;
  /** `endInterception` switches a tab's drag interception off again. An agent's changing action
   * switches it on; the person's own drags need it off. It never rejects. */
  constructor(readonly authority: TabAuthority,
    readonly endInterception: (target: TabTarget) => Promise<void>) {
    authority.onInvalidate(event => this.invalidate(event));
  }
  private failure(task: Task, code: ErrorCode = 'state_changed'): BrowserFailure {
    return new BrowserFailure({ code, message: 'The browser operation could not complete.', retryable: true,
      remedy: 'Inspect fresh browser state before deciding on another action.',
      ...(task.action ? { action: task.action, dispatchOutcome: task.settled ? 'completed' : task.dispatched ? 'outcome_unknown' : 'not_dispatched' } : {}) });
  }
  private check(task: Task): void {
    this.authority.check(task.stamp);
    if (task.terminal || task.retired || task.controller.signal.aborted || performance.now() >= task.deadline) throw this.failure(task, 'request_refused');
    if (task.mutation) this.authority.requireSnapshot(task.snapshot!, task.stamp);
  }
  private safe(task: Task): void {
    if (task.retired || (task.workDone && !task.captureHeld && task.issued.size === 0 && task.sequences.size === 0 && (!task.dispatched || !task.mutation || task.settled))) {
      task.safeResolve(); this.tasks.delete(task);
    }
  }
  /** Logical wrapper exit/cancellation is not physical capture settlement.
   * Only this exact original surface's terminal retirement can discharge an
   * orphaned reservation; a replacement tab/page cannot free it. */
  private retiredCaptures(): void {
    for (const [target, task] of this.captures) {
      if (task.stamp.document.page.retirement()?.phase !== 'retired') continue;
      this.captures.delete(target); task.captureHeld = false; task.retired = true;
      this.cancelTask(task, 'state_changed');
    }
  }
  run<T>(stamp: AuthorityStamp, operation: string, options: { request: string; mutation: boolean; screenshot?: boolean; snapshot?: string;
    deadline: number; signal: AbortSignal }, work: (execution: ActionExecution) => Promise<T>): Promise<ActionCompletion<T>> {
    this.authority.check(stamp);
    this.retiredCaptures();
    if ([...this.tasks].some(task => task.stamp.attachment === stamp.attachment && task.request === options.request))
      throw refused('request_refused');
    if (options.mutation) {
      if (this.captures.has(stamp.target)) throw refused('request_refused');
      if (!options.snapshot) throw refused('request_refused'); this.authority.requireSnapshot(options.snapshot, stamp);
    } else if (this.reads >= 4 || (options.screenshot && (this.screenshots >= 1 || this.captures.size !== 0))) throw refused('request_refused');
    if (options.signal.aborted || performance.now() >= options.deadline) throw refused('request_refused');
    let slot = this.slots.get(stamp.target);
    if (options.mutation && (slot?.active || slot?.ending) && slot.waiting.length >= 4) throw refused('request_refused');
    if (options.mutation && !slot) { slot = { waiting: [] }; this.slots.set(stamp.target, slot); }
    let resolve!: (result: ActionCompletion<T>) => void, reject!: (error: unknown) => void, safeResolve!: () => void;
    const result = new Promise<ActionCompletion<T>>((yes, no) => { resolve = yes; reject = no; });
    const safe = new Promise<void>(yes => { safeResolve = yes; });
    const task: Task = { stamp, request: options.request, operation, mutation: options.mutation, screenshot: options.screenshot ?? false,
      ...(options.snapshot ? { snapshot: options.snapshot } : {}), ...(options.mutation ? { action: this.authority.opaque('act') } : {}),
      controller: new AbortController(), deadline: options.deadline, dispatched: false, settled: false, retired: false,
      started: false, workDone: false, countedRead: false, command: 0, terminal: false,
      sequences: new Set(), issued: new Set(), safe, safeResolve, reject,
      cleanup: () => options.signal.removeEventListener('abort', abort),
      start: () => { void execute(); } };
    this.tasks.add(task);
    const abort = () => this.cancelTask(task, 'request_refused');
    options.signal.addEventListener('abort', abort, { once: true });
    const execution: ActionExecution = Object.freeze({ action: task.action, stamp, signal: task.controller.signal, deadline: task.deadline,
      get command() { return task.command; }, get navigation() { return task.navigation; },
      dispatch: <U>(command: () => Promise<U>): Promise<U> => {
        this.check(task);
        if (task.command >= Number.MAX_SAFE_INTEGER) return this.authority.exhausted();
        ++task.command;
        if (task.mutation && !task.navigation) task.navigation = this.authority.beginContinuation(stamp, task.action!, operation);
        // Publish an issued slot before the command can synchronously reenter.
        let issuedResolve!: () => void;
        const issued = new Promise<void>(yes => { issuedResolve = yes; }); task.issued.add(issued);
        let promise: Promise<U>;
        try {
          if (task.navigation) this.authority.issuedNavigation(task.navigation, task.command);
          task.dispatched = true;
          promise = Promise.resolve(command());
        }
        catch (error) { promise = Promise.reject(error); }
        return promise.finally(() => { task.issued.delete(issued); issuedResolve(); this.safe(task); });
      },
      beginSequence: (sequence: Sequence) => { this.check(task); if (!task.mutation || task.sequences.has(sequence)) throw this.failure(task);
        task.sequences.add(sequence); },
      settle: (proof: OperationSettlement) => {
        if (!task.mutation || task.terminal || !task.started || task.workDone || task.retired) throw this.failure(task, 'request_refused');
        task.terminal = true;
        if (!task.dispatched ||
            !task.navigation || task.issued.size !== 0 || proof.action !== task.action || proof.command !== task.command ||
            task.command < 1 || performance.now() >= task.deadline || proof.operation !== operation ||
            proof.original !== stamp.document || !proof.delivered || !proof.quiescent)
          throw this.failure(task, 'request_refused');
        // Terminal before providers can reenter; failed/late proof never sets
        // settled and can neither issue more input nor retry this attestation.
        const current = this.authority.settleContinuation(task.navigation, proof.original, proof.current);
        if (performance.now() >= task.deadline || task.retired) throw this.failure(task, 'request_refused');
        if (current) task.resultStamp = current;
        task.settled = true; task.sequences.clear();
        this.safe(task);
      },
    });
    this.executions.set(execution, task);
    executionQueues.set(execution, this);
    issuedExecutions.set(execution, authority => {
      if (authority !== this.authority || !task.navigation || !task.started || task.terminal || task.retired ||
          task.workDone || task.issued.size !== 1 || task.controller.signal.aborted || performance.now() >= task.deadline)
        throw this.failure(task, 'request_refused');
      const token = task.navigation, command = task.command;
      const assertCurrent = () => {
        if (task.retired || task.terminal || task.workDone || task.controller.signal.aborted ||
            task.command !== command || task.issued.size !== 1 || performance.now() >= task.deadline) throw this.failure(task);
        authority.assertNavigationCommand(token, command);
      };
      assertCurrent(); return Object.freeze({ token, command, operation: task.operation, assertCurrent });
    });
    const execute = async () => {
      task.started = true;
      try {
        this.check(task);
        if (!task.mutation) { task.countedRead = true; ++this.reads; if (task.screenshot) ++this.screenshots; }
        const value = await work(execution);
        if (task.mutation && (!task.settled || task.issued.size || task.sequences.size)) throw this.failure(task, 'request_refused');
        const finalStamp = task.resultStamp ?? stamp; this.authority.check(finalStamp);
        if (task.controller.signal.aborted || task.retired || performance.now() >= task.deadline) throw this.failure(task, 'request_refused');
        resolve({ value, stamp: finalStamp, ...(task.action ? { action: task.action } : {}) });
      } catch (error) {
        // The tab's current state outranks a provider's earlier classified
        // refusal. Only this recognized read condition keeps the fixed remedy;
        // arbitrary provider strings never cross the queue.
        let current = error;
        if (task.mutation && !task.dispatched && current instanceof PageInputRefusal) {
          try { this.check(task); reject(new ClassifiedInputRefusal(stamp, current.reason, task.action!)); return; }
          catch (changed) { current = changed; }
        }
        if (!task.mutation && current instanceof ClassifiedGeometryRefusal)
          try { this.authority.check(task.stamp); } catch (changed) { current = changed; }
        if (!task.mutation && !task.controller.signal.aborted && !task.retired && performance.now() < task.deadline &&
            current instanceof ClassifiedGeometryRefusal) reject(new ClassifiedReadRefusal(task.stamp));
        else {
          const code = current instanceof BrowserFailure ? current.detail.code : 'internal'; reject(this.failure(task, code));
        }
      } finally {
        // A sequence reserved before its first actual side effect is only a
        // preparation marker. It cannot strand the tab after known no issue.
        if (!task.dispatched && task.issued.size === 0) task.sequences.clear();
        task.workDone = true; task.cleanup(); this.safe(task);
        if (!task.mutation) { if (task.countedRead) { --this.reads; if (task.screenshot) --this.screenshots; } }
        else {
          const current = this.slots.get(stamp.target);
          if (current?.active === task) {
            // Unsafe orphaned continuations keep the slot occupied until actual
            // settlement/retirement; never dispatch a successor on wrapper exit.
            void task.safe.then(() => {
              if (current.active !== task) return;
              delete current.active; void this.advance(stamp.target, current);
            });
          }
        }
      }
    };
    if (task.mutation) { if (slot!.active || slot!.ending) slot!.waiting.push(task); else { slot!.active = task; task.start(); } }
    else task.start();
    return result;
  }
  /** The tab's line moves on. When no action waits, the tab's drag interception is switched off
   * before the line is given up, so that the interception ends with the last action. */
  private async advance(target: TabTarget, slot: Slot): Promise<void> {
    if (!slot.waiting.length) { slot.ending = true; await this.endInterception(target); delete slot.ending; }
    if (this.slots.get(target) !== slot) return;
    const next = slot.waiting.shift();
    if (next) { slot.active = next; next.start(); } else this.slots.delete(target);
  }
  /** Switches the tab's drag interception off when no changing action runs or waits in the tab. */
  quiet(target: TabTarget): void {
    if (this.slots.has(target)) return;
    const slot: Slot = { waiting: [] }; this.slots.set(target, slot); void this.advance(target, slot);
  }
  /** Capture uses this queue, not a second lock which input could bypass. The
   * reservation precedes every engine-state change and includes orphaned issued
   * work and waiting mutations on the literal original tab. */
  reserveCapture(execution: ActionExecution): CaptureReservation {
    this.retiredCaptures();
    const task = this.executions.get(execution), target = execution.stamp.target;
    if (!task || !this.tasks.has(task) || !task.started || task.workDone || task.mutation || !task.screenshot ||
        this.captures.size !== 0 || this.slots.has(target) ||
        [...this.tasks].some(other => other !== task && other.stamp.target === target &&
          (other.mutation || other.issued.size > 0 || other.sequences.size > 0)) ||
        [...this.preparations].some(other => other.target === target)) throw refused('request_refused');
    this.check(task); const original = task.stamp.document;
    task.captureHeld = true; this.captures.set(target, task);
    const assertOriginal = () => {
      this.authority.assertHealthy();
      if (task.retired || this.captures.get(target) !== task || target.page !== original.page) throw this.failure(task);
      this.authority.documents.assertCurrent(target, original);
    };
    return Object.freeze({ original, assertOriginal,
      restored: () => {
        assertOriginal(); task.captureHeld = false; this.captures.delete(target); this.safe(task);
      } });
  }
  private cancelTask(task: Task, code: ErrorCode): void {
    const error = this.failure(task, code);
    if (!task.started) {
      const waiting = this.slots.get(task.stamp.target)?.waiting;
      const index = waiting?.indexOf(task) ?? -1; if (index >= 0) waiting!.splice(index, 1);
      task.workDone = true;
      task.cleanup();
    }
    // Reject/close authority before abort listeners can reenter engine providers.
    task.reject(error); task.controller.abort(); this.safe(task);
  }
  private invalidate(event: Invalidation): void {
    for (const task of [...this.tasks]) if (task.stamp.target === event.target &&
        (event.recipient === undefined || task.stamp.attachment.id === event.recipient)) {
      // Only the already-issued exact navigation keeps a result/settlement
      // continuation. Its raw dispatch remains fenced to the original stamp.
      if (event.continuation && task.navigation === event.continuation && task.started && task.dispatched && !task.terminal && !task.retired) continue;
      this.cancelTask(task, 'state_changed');
    }
    for (const preparation of this.preparations) if (preparation.target === event.target &&
        (this.authority.wasClosed(event.target) || this.authority.life(event.target) !== preparation.life))
      preparation.controller.abort();
  }
  /** Real initial/readiness work is tracked even before a content stamp exists.
   * The document producer additionally fences its own physical epoch/job on
   * every continuation, including navigation it initiated itself. */
  prepare(target: TabTarget, life: PageLife, work: (signal: AbortSignal, assertCurrent: () => void) => Promise<void>): Promise<void> {
    this.authority.expected(target, life);
    if ([...this.preparations].some(value => value.target === target)) throw refused('request_refused');
    let resolve!: () => void, reject!: (error: unknown) => void;
    const completion = new Promise<void>((yes, no) => { resolve = yes; reject = no; });
    const preparation: Preparation = { target, life, controller: new AbortController(), completion, retired: false };
    this.preparations.add(preparation);
    const assertCurrent = () => {
      this.authority.expected(target, life);
      if (preparation.retired || preparation.controller.signal.aborted || !this.preparations.has(preparation) || target.page.retirement())
        throw refused('state_changed');
    };
    void (async () => { assertCurrent(); await work(preparation.controller.signal, assertCurrent); assertCurrent(); })()
      .then(resolve, reject).finally(() => { this.preparations.delete(preparation); }).catch(() => {});
    return completion;
  }
  status(recipient: string, request: string): Readonly<{ target: TabTarget; mutation: boolean; action?: string;
    dispatchOutcome: Contract<'browser.Outcome'> }> | undefined {
    const task = [...this.tasks].find(task => task.stamp.attachment.id === recipient && task.request === request);
    return task ? Object.freeze({ target: task.stamp.target, mutation: task.mutation,
      ...(task.action ? { action: task.action } : {}),
      dispatchOutcome: task.settled ? 'completed' : task.dispatched ? 'outcome_unknown' : 'not_dispatched' }) : undefined;
  }
  /** Read only the authentic task behind this execution. Providers cannot
   * manufacture terminal queue state with a completed-shaped result. */
  settledStamp(execution: ActionExecution): AuthorityStamp {
    const task = this.executions.get(execution);
    if (!task || !task.mutation || !task.started || task.workDone || task.retired || !task.terminal || !task.settled ||
        !task.dispatched || task.issued.size || task.sequences.size || task.controller.signal.aborted || performance.now() >= task.deadline)
      throw task ? this.failure(task, 'request_refused') : refused('request_refused');
    const stamp = task.resultStamp ?? task.stamp; this.authority.check(stamp); return stamp;
  }
  cancel(recipient: string, request: string): void {
    const task = [...this.tasks].find(task => task.stamp.attachment.id === recipient && task.request === request);
    if (task) this.cancelTask(task, 'request_refused');
  }
  /** The tabs in which the agent has a changing action that reached the page and has not settled. */
  reached(recipient: string): readonly TabTarget[] {
    return [...new Set([...this.tasks].filter(task => task.stamp.attachment.id === recipient && task.mutation && task.dispatched &&
      !task.settled && !task.retired).map(task => task.stamp.target))];
  }
  /** Work that was stopped or that ended without a result: its request was cancelled, its agent
   * disconnected, it reached its deadline, it failed, or its page failed or closed. */
  private ended(target: TabTarget): Task[] {
    return [...this.tasks].filter(task => task.stamp.target === target && !task.retired && (task.workDone || task.controller.signal.aborted));
  }
  /** Whether such work still has a command with the page, holds its capture, left an input sequence
   * unfinished, or reached the page as a changing action and did not settle. */
  stranded(target: TabTarget): boolean {
    return this.ended(target).some(task => task.captureHeld || task.issued.size !== 0 || task.sequences.size !== 0 ||
      (task.mutation && task.dispatched && !task.settled));
  }
  /** Resolves once all such work in the tab has settled. Work that does not settle keeps it waiting. */
  async settled(target: TabTarget): Promise<void> { await Promise.all(this.ended(target).map(task => task.safe)); }
  retired(target: TabTarget): void {
    this.retiredCaptures();
    for (const task of [...this.tasks]) if (task.stamp.target === target) {
      // A stale logical retirement callback cannot discharge actual capture
      // work on an original surface which has not physically retired.
      if (task.captureHeld) continue;
      task.retired = true; this.cancelTask(task, 'state_changed');
    }
    this.slots.delete(target);
    for (const preparation of [...this.preparations]) if (preparation.target === target) {
      preparation.retired = true; this.preparations.delete(preparation); preparation.controller.abort();
    }
  }
}
