import { consumeArmedHostSnapshot, type ArmedHostSnapshot } from '../runtime/custody.js';
import { randomBytes } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import type { Contract } from '../contracts/generated.js';
import { BrowserFailure, unavailable } from '../contracts/errors.js';
import { validator } from '../contracts/schema.js';
import type { NativeFailureBoundary } from '../runtime/bootstrap.js';
import { assertCandidateTrust } from '../native/manifest.js';
import { assertPageRetirement, assertPageSurface, type PageSurface } from './windows.js';
import type { DocumentFault } from './documents.js';
import { refused, type TabState, type TabTarget } from './tabs.js';

/** Supplied by the current-document producer (ABR-11), never a renderer claim.
 * Identity objects denote actual original renderer/document/frame lifetimes.
 * Navigation, including same-document navigation, must replace this receipt. */
export interface DocumentReceipt {
  readonly page: PageSurface;
  readonly renderer: object;
  readonly document: object;
  readonly frame: object;
  readonly epoch: number;
  readonly navigation: string;
  readonly availability: Contract<'browser.Availability'>;
  readonly ready: boolean;
}
export interface DocumentAuthority {
  current(target: TabTarget): DocumentReceipt;
  assertCurrent(target: TabTarget, receipt: DocumentReceipt): void;
  /** Branded original fault evidence remains authentic without a live frame. */
  assertFault(target: TabTarget, fault: DocumentFault): void;
  /** The real producer fences every command and continuation to this job and
   * its current physical document/readiness epoch, including own navigation. */
  prepare(target: TabTarget, url: string, context: { readonly signal: AbortSignal; assertCurrent(): void }): Promise<void>;
  /** Prove this physical navigation is the expected successor of this exact
   * already-issued action. An unrelated navigation cannot claim its ticket. */
  assertSuccessor(target: TabTarget, original: DocumentReceipt, successor: DocumentReceipt,
    action: string, operation: string): void;
}
export interface NavigationContinuation { readonly target: TabTarget; readonly action: string }
interface ContinuationState {
  stamp: AuthorityStamp; operation: string; valid: boolean; used: boolean; successor?: DocumentReceipt; successorEpoch?: number;
  issuedCommand?: number; provisionalEpoch?: number;
}
/** Opaque by identity as well as fields; only completed actual host transitions
 * can mint these. They are never accepted from an agent or renderer. */
export interface CompletedTransition {
  readonly kind: 'open' | 'close'; readonly target: TabTarget;
  readonly recipient: string; readonly request: string; readonly action: string;
  readonly life: PageLife;
}
/** The identity of the page a tab has now. A tab gets a new one when its page is replaced at
 * recovery and when the tab closes, so that work begun on the earlier page can tell. It stays
 * inside the host: no contract and no message carries it. */
export interface PageLife { readonly tab: string }
export interface AuthorityStamp {
  readonly target: TabTarget;
  readonly attachment: Readonly<Contract<'browser.ClientIdentity'>>;
  readonly life: PageLife;
  readonly epoch: number;
  readonly document: DocumentReceipt;
}
export interface Invalidation {
  readonly target: TabTarget;
  /** Absent means every agent and every operation on the tab. Present means the work of one
   * agent that has disconnected. */
  readonly recipient?: string;
  readonly continuation?: NavigationContinuation;
}
interface Entry {
  target: TabTarget;
  life: PageLife;
  epoch: number;
  ready: boolean;
  availability: Contract<'browser.Availability'>;
  document?: DocumentReceipt;
  closed: boolean;
  retired: boolean;
  fault?: Contract<'browser.Availability'>;
}
export interface RecoveryTransition {
  readonly target: TabTarget;
  readonly original: PageSurface;
  readonly life: PageLife;
}
interface RecoveryState {
  entry: Entry; availability: Contract<'browser.Availability'>;
  phase: 'retiring' | 'rebound' | 'complete' | 'failed' | 'cancelled'; replacement?: PageSurface;
}
interface Connection { identity: Readonly<Contract<'browser.ClientIdentity'>>; signal: AbortSignal }
interface Snapshot { stamp: AuthorityStamp; expires: number; delivered: boolean }
/** Host-private state only. No renderer, adapter or label is an authority token. */
export class TabAuthority {
  private readonly entries = new Map<TabTarget, Entry>();
  private readonly ids = new Map<string, TabTarget>();
  private readonly connections = new Map<string, Connection>();
  private readonly issued = new Set<string>();
  private readonly listeners = new Set<() => void>();
  private readonly invalidators = new Set<(event: Invalidation) => void>();
  private readonly snapshots = new Map<string, Snapshot>();
  private readonly closedTargets = new WeakSet<TabTarget>();
  private readonly continuations = new WeakMap<NavigationContinuation, ContinuationState>();
  private readonly activeContinuations = new Map<TabTarget, NavigationContinuation>();
  private readonly receipts = new WeakSet<CompletedTransition>();
  private readonly closes = new WeakMap<TabTarget, PageLife>();
  private readonly recoveries = new WeakMap<RecoveryTransition, RecoveryState>();
  private readonly activeRecoveries = new WeakMap<TabTarget, RecoveryTransition>();
  private sealed = false;
  constructor(readonly boundary: NativeFailureBoundary, readonly documents: DocumentAuthority,
    proof?: ArmedHostSnapshot, operation: object = documents) {
    if (proof) consumeArmedHostSnapshot(proof, boundary.native.trust, 'ownership', operation);
    else assertCandidateTrust(boundary.native.trust);
    this.assertHealthy();
  }
  assertHealthy(): void {
    this.boundary.fatal.assertHealthy(); this.boundary.native.assertIntegrity();
  }
  assertAdmission(): void { this.assertHealthy(); if (this.sealed) throw unavailable('browser'); }
  exhausted(): never { this.sealed = true; return this.boundary.fatal.fail('native_boundary_unavailable'); }
  private increment(value: number): number {
    if (!Number.isSafeInteger(value) || value < 0 || value >= Number.MAX_SAFE_INTEGER) return this.exhausted();
    return value + 1;
  }
  opaque(prefix: 'act' | 'snap' | 'ref'): string {
    this.assertAdmission();
    const id = `${prefix}_${randomBytes(16).toString('base64url')}`;
    if (this.issued.size >= 1000000 || this.issued.has(id)) return this.exhausted();
    this.issued.add(id); return id;
  }
  knowsAction(action: string): boolean { return this.issued.has(action) && validator('browser.ActionId')(action); }
  /** Called once by authenticated transport hello; reconnect must use a new id. */
  connect(identity: Readonly<Contract<'browser.ClientIdentity'>>, signal: AbortSignal): void {
    this.assertAdmission();
    if (!validator('browser.ClientIdentity')(identity) || signal.aborted || this.issued.has(identity.id) ||
        this.connections.size >= 32) throw refused('request_refused');
    if (this.issued.size >= 1000000) return this.exhausted();
    this.issued.add(identity.id); this.connections.set(identity.id, { identity, signal }); this.changed();
  }
  connected(id: string): boolean { const value = this.connections.get(id); return Boolean(value && !value.signal.aborted && !this.sealed); }
  attachment(id: string): Readonly<Contract<'browser.ClientIdentity'>> {
    this.assertAdmission(); const value = this.connections.get(id);
    if (!value || !this.connected(id)) throw unavailable('browser'); return value.identity;
  }
  /** Removes the connection's identity first. The caller then drops the agent's work in every tab. */
  detach(id: string): void { this.connections.delete(id); }
  targets(): readonly TabTarget[] { return [...this.entries.values()].filter(entry => !entry.closed).map(entry => entry.target); }
  knowsTarget(target: TabTarget): boolean { return this.entries.has(target) && this.ids.get(target.id) === target; }
  assertDocument(target: TabTarget, receipt: DocumentReceipt): void {
    try { const result: unknown = this.documents.assertCurrent(target, receipt); if (result !== undefined) return this.exhausted(); }
    catch { this.assertHealthy(); throw staleSnapshot(); }
  }
  private entry(target: TabTarget): Entry {
    const entry = this.entries.get(target);
    if (!entry || this.ids.get(target.id) !== target) throw refused('tab_not_found'); return entry;
  }
  target(id: string): TabTarget {
    this.assertAdmission(); const target = this.ids.get(id);
    if (!target || this.entry(target).closed) throw refused('tab_not_found'); return target;
  }
  register(target: TabTarget, initial: TabState): void {
    this.assertAdmission();
    if (this.entries.has(target) || this.ids.has(target.id) || this.issued.has(target.id) || !validator('browser.ShellTab')(initial) ||
        initial.tab !== target.id || initial.inputReady || initial.pageAvailability !== 'unavailable' ||
        this.entries.size >= 64) return this.exhausted();
    const binding = target.page.binding();
    if (!binding.blocked || binding.retired || binding.webContentsId !== target.page.view.webContents.id) return this.exhausted();
    this.issued.add(target.id); this.ids.set(target.id, target);
    this.entries.set(target, { target, life: this.newLife(target), epoch: 1, ready: false, availability: 'unavailable',
      closed: false, retired: false });
  }
  private newLife(target: TabTarget): PageLife { return Object.freeze({ tab: target.id }); }
  state(target: TabTarget): TabState {
    this.assertHealthy(); const entry = this.entry(target);
    return Object.freeze({ tab: target.id, inputReady: !entry.closed && !entry.fault && entry.ready,
      pageAvailability: entry.availability, ...(entry.document ? { navigation: entry.document.navigation } : {}) });
  }
  life(target: TabTarget): PageLife { this.assertHealthy(); return this.entry(target).life; }
  /** Work that began on one page of a tab goes on only while the tab still has that page. */
  expected(target: TabTarget, expected: PageLife): TabState {
    this.assertAdmission(); const entry = this.entry(target);
    if (entry.closed) throw refused('tab_not_found');
    if (entry.life !== expected) throw refused('state_changed'); return this.state(target);
  }
  /** Every connected agent of the profile sees every open tab of it. */
  visible(target: TabTarget, recipient: string): TabState {
    this.assertAdmission(); const entry = this.entry(target);
    if (!this.connected(recipient)) throw unavailable('browser');
    if (entry.closed) throw refused('tab_not_found'); return this.state(target);
  }
  subscribe(listener: () => void): () => void { this.listeners.add(listener); return () => { this.listeners.delete(listener); }; }
  onInvalidate(invalidate: (event: Invalidation) => void): () => void {
    this.invalidators.add(invalidate); return () => { this.invalidators.delete(invalidate); };
  }
  changed(): void {
    if (this.sealed) return;
    this.assertHealthy();
    try { for (const listener of this.listeners) { const result: unknown = listener(); if (result !== undefined) return this.exhausted(); } }
    catch { return this.exhausted(); }
  }
  /** This function and all registered invalidators must actually return void. */
  invalidate(target: TabTarget, recipient?: string, continuation?: NavigationContinuation): void {
    const entry = this.entry(target);
    const active = this.activeContinuations.get(target);
    if (active && active !== continuation && (recipient === undefined || this.continuations.get(active)?.stamp.attachment.id === recipient)) {
      this.continuations.get(active)!.valid = false; this.activeContinuations.delete(target);
    }
    if (recipient === undefined) entry.epoch = this.increment(entry.epoch);
    for (const [id, snapshot] of this.snapshots)
      if (snapshot.stamp.target === target && (recipient === undefined || snapshot.stamp.attachment.id === recipient)) this.snapshots.delete(id);
    try {
      const event = Object.freeze({ target, ...(recipient === undefined ? {} : { recipient }), ...(continuation ? { continuation } : {}) });
      for (const invalidate of this.invalidators) { const result: unknown = invalidate(event); if (result !== undefined) return this.exhausted(); }
    } catch { return this.exhausted(); }
  }
  /** An action that was stopped and did not settle, or that left an input sequence unfinished,
   * leaves a page nobody can trust. The page counts as failed until the person recovers it. */
  pageStopped(target: TabTarget): void {
    const entry = this.entry(target); if (entry.closed) return;
    entry.fault ??= 'unavailable'; entry.ready = false; entry.availability = entry.fault; this.invalidate(target);
  }
  /** The failed page's process is gone. Its tab stays, without a document, until recovery. */
  pageRetired(target: TabTarget): void {
    const entry = this.entry(target); if (entry.closed) return;
    entry.retired = true; entry.ready = false; entry.availability = entry.fault ?? 'unavailable'; delete entry.document;
  }
  private latchFault(target: TabTarget, fault: DocumentFault): void {
    const checked: unknown = this.documents.assertFault(target, fault);
    if (checked !== undefined) return this.exhausted();
    const entry = this.entry(target);
    if (fault.page !== target.page) throw staleSnapshot();
    if (entry.closed) return;
    if (entry.fault !== 'crashed' || fault.availability === 'crashed') entry.fault = fault.availability;
    entry.ready = false; entry.availability = entry.fault;
  }
  pageFailed(target: TabTarget, fault: DocumentFault): void {
    this.latchFault(target, fault); if (!this.entry(target).closed) this.invalidate(target);
  }
  faultAvailability(target: TabTarget): Contract<'browser.Availability'> | undefined { return this.entry(target).fault; }
  /** Whether the person's recovery of the tab's page is under way. */
  recovering(target: TabTarget): boolean { return this.activeRecoveries.has(target); }
  beginRecovery(target: TabTarget, expected: PageLife): RecoveryTransition {
    const state = this.expected(target, expected), entry = this.entry(target);
    if (state.inputReady || state.pageAvailability === 'ready' || this.activeRecoveries.has(target)) throw refused('request_refused');
    const transition = Object.freeze({ target, original: target.page, life: this.newLife(target) });
    this.recoveries.set(transition, { entry, availability: entry.fault ?? entry.availability, phase: 'retiring' });
    this.activeRecoveries.set(target, transition);
    entry.life = transition.life; entry.ready = false; entry.retired = true; entry.availability = 'unavailable';
    this.invalidate(target); return transition;
  }
  private recovery(transition: RecoveryTransition): RecoveryState {
    this.assertAdmission();
    const record = this.recoveries.get(transition), entry = this.entry(transition.target);
    if (!record || record.entry !== entry || this.activeRecoveries.get(transition.target) !== transition || entry.closed ||
        entry.life !== transition.life || !['retiring', 'rebound'].includes(record.phase)) throw staleSnapshot();
    return record;
  }
  assertRecovery(transition: RecoveryTransition): void {
    const record = this.recovery(transition);
    if (transition.target.page !== (record.replacement ?? transition.original)) throw staleSnapshot();
  }
  rebindRecovery(transition: RecoveryTransition, replacement: PageSurface): void {
    const record = this.recovery(transition), original = transition.original;
    assertPageSurface(replacement);
    const retired = original.retirement();
    if (record.phase !== 'retiring' || !retired || transition.target.page !== replacement || replacement === original ||
        replacement.window !== original.window || replacement.session !== original.session || replacement.retirement()) throw staleSnapshot();
    assertPageRetirement(original, retired); if (retired.phase !== 'retired') throw staleSnapshot();
    const binding = replacement.binding();
    if (!binding.blocked || binding.retired || binding.webContentsId !== replacement.identity.webContentsId ||
        binding.id === original.identity.id || binding.nonce === original.identity.nonce) return this.exhausted();
    record.phase = 'rebound'; record.replacement = replacement;
    record.entry.retired = false; record.entry.ready = false; record.entry.availability = 'unavailable'; delete record.entry.document;
  }
  finishRecovery(transition: RecoveryTransition, receipt: DocumentReceipt): void {
    const record = this.recovery(transition); this.assertRecovery(transition); this.assertDocument(transition.target, receipt);
    const page = transition.target.page;
    if (record.phase !== 'rebound' || record.replacement !== page || receipt.page !== page || !receipt.ready || receipt.availability !== 'ready')
      throw staleSnapshot();
    const binding = page.binding();
    if (binding.blocked || binding.retired || binding.webContentsId !== page.identity.webContentsId) return this.exhausted();
    delete record.entry.fault; record.entry.document = receipt; record.entry.ready = true; record.entry.retired = false;
    record.entry.availability = 'ready'; record.phase = 'complete'; this.activeRecoveries.delete(transition.target);
  }
  failRecovery(transition: RecoveryTransition): void {
    const record = this.recoveries.get(transition);
    if (!record || !['retiring', 'rebound', 'cancelled'].includes(record.phase)) return;
    if (!record.entry.closed && record.entry.life === transition.life &&
        this.activeRecoveries.get(transition.target) === transition && transition.target.page === (record.replacement ?? transition.original)) {
      record.entry.ready = false; record.entry.retired = true;
      record.entry.fault = record.availability === 'ready' ? 'unavailable' : record.availability;
      record.entry.availability = record.entry.fault; this.invalidate(transition.target);
    }
    record.phase = 'failed';
    if (this.activeRecoveries.get(transition.target) === transition) this.activeRecoveries.delete(transition.target);
  }
  /** Close visibility synchronously before ABR-9 starts actual native retirement. */
  closeTab(target: TabTarget): void {
    const entry = this.entry(target); if (entry.closed) return;
    this.closes.set(target, entry.life);
    this.closedTargets.add(target);
    const recovery = this.activeRecoveries.get(target);
    if (recovery) { this.recoveries.get(recovery)!.phase = 'cancelled'; this.activeRecoveries.delete(target); }
    entry.closed = true; entry.ready = false; entry.life = this.newLife(target); this.invalidate(target);
  }
  removed(target: TabTarget): void {
    const entry = this.entry(target); if (!entry.closed) return this.exhausted();
    this.entries.delete(target); this.ids.delete(target.id);
  }
  /** Retained exact identity, including after the registry removes its record. */
  wasClosed(target: TabTarget): boolean { return this.closedTargets.has(target); }
  private mint(kind: CompletedTransition['kind'], target: TabTarget, recipient: string, request: string,
    action: string, life: PageLife): CompletedTransition {
    this.assertAdmission(); this.attachment(recipient);
    if (!this.knowsAction(action) || !validator('browser.RequestId')(request)) throw refused('request_refused');
    const receipt = Object.freeze({ kind, target, recipient, request, action, life });
    this.receipts.add(receipt); return receipt;
  }
  completedOpen(target: TabTarget, recipient: string, request: string, action: string): CompletedTransition {
    return this.mint('open', target, recipient, request, action, this.capture(target, recipient).life);
  }
  /** A hint follows its logical tab across page replacements. Bind the receipt to the page actually retired. */
  completedClose(target: TabTarget, recipient: string, request: string, action: string): CompletedTransition {
    const from = this.closes.get(target), retired = target.page.retirement();
    if (!from || !this.wasClosed(target) || this.entries.has(target) || !retired) throw refused('state_changed');
    assertPageRetirement(target.page, retired); if (retired.phase !== 'retired') throw refused('state_changed');
    return this.mint('close', target, recipient, request, action, from);
  }
  verifyTransition(receipt: CompletedTransition, kind: CompletedTransition['kind'], recipient: string,
    request: string, tab?: string): void {
    this.assertAdmission();
    if (!this.receipts.has(receipt) || receipt.kind !== kind || receipt.recipient !== recipient || receipt.request !== request ||
        (tab !== undefined && receipt.target.id !== tab)) throw refused('state_changed');
    if (kind === 'close') {
      const retired = receipt.target.page.retirement();
      if (!this.wasClosed(receipt.target) || this.entries.has(receipt.target) || !retired) throw refused('state_changed');
      assertPageRetirement(receipt.target.page, retired); if (retired.phase !== 'retired') throw refused('state_changed');
    } else { this.visible(receipt.target, recipient); this.expected(receipt.target, receipt.life); }
  }
  closeAdmission(): void {
    this.sealed = true;
    for (const entry of this.entries.values()) this.closeTab(entry.target);
    this.connections.clear();
  }
  document(target: TabTarget, requireReady = true): DocumentReceipt {
    this.assertAdmission(); const entry = this.entry(target);
    if (entry.closed || entry.retired) throw refused('request_refused');
    const receipt = this.documents.current(target); this.assertDocument(target, receipt);
    if (receipt.page !== target.page || !Number.isSafeInteger(receipt.epoch) || receipt.epoch < 1 ||
        !validator('browser.NavigationId')(receipt.navigation)) return this.exhausted();
    if (requireReady && (!receipt.ready || receipt.availability !== 'ready')) throw refused('request_refused');
    return receipt;
  }
  refreshDocument(target: TabTarget): DocumentReceipt {
    const receipt = this.document(target, false), entry = this.entry(target);
    if (entry.document !== receipt) { entry.ready = false; this.invalidate(target); entry.document = receipt; }
    if (!receipt.ready) entry.ready = false;
    entry.availability = receipt.availability; return receipt;
  }
  /** External/provisional navigation closes dispatch even before a new frame
   * exists. It never needs a live replacement document to revoke old work. */
  suspendDocument(target: TabTarget): void {
    const entry = this.entry(target);
    entry.ready = false; entry.availability = 'unavailable'; this.invalidate(target);
  }
  beginContinuation(stamp: AuthorityStamp, action: string, operation: string): NavigationContinuation {
    this.check(stamp);
    if (!this.issued.has(action) || !validator('browser.ActionId')(action) || this.activeContinuations.has(stamp.target))
      throw refused('request_refused');
    const token = Object.freeze({ target: stamp.target, action });
    this.continuations.set(token, { stamp, operation, valid: true, used: false });
    this.activeContinuations.set(stamp.target, token); return token;
  }
  /** ActionQueue calls this only after reserving the actual issued slot, before
   * invoking the engine producer. A document event cannot mint that slot. */
  issuedNavigation(token: NavigationContinuation, command: number): void {
    const record = this.continuations.get(token);
    if (!record || !record.valid || record.used || record.provisionalEpoch !== undefined ||
        this.activeContinuations.get(token.target) !== token || !Number.isSafeInteger(command) || command < 1)
      throw staleSnapshot();
    this.check(record.stamp); record.issuedCommand = command;
  }
  assertNavigationCommand(token: NavigationContinuation, command: number): void {
    const record = this.continuations.get(token), entry = this.entry(token.target);
    if (!record || !record.valid || record.issuedCommand !== command || this.activeContinuations.get(token.target) !== token)
      throw staleSnapshot();
    const stamp = record.stamp;
    this.visible(token.target, stamp.attachment.id); this.expected(token.target, stamp.life);
    if (this.attachment(stamp.attachment.id) !== stamp.attachment ||
        entry.epoch !== (record.successorEpoch ?? record.provisionalEpoch ?? stamp.epoch) ||
        entry.document !== (record.successor ?? stamp.document)) throw staleSnapshot();
  }
  /** Only the already-issued command enters this one-use quarantine. Close
   * every old reference, delivery and dispatch while retaining its result slot. */
  provisionalNavigation(token: NavigationContinuation, command: number): void {
    this.assertNavigationCommand(token, command);
    const record = this.continuations.get(token)!, entry = this.entry(token.target);
    if (record.used || record.provisionalEpoch !== undefined) throw staleSnapshot();
    entry.ready = false; entry.availability = 'unavailable';
    // Reserve before invalidation callbacks, including synchronous reentry.
    record.provisionalEpoch = this.increment(entry.epoch);
    this.invalidate(token.target, undefined, token);
    this.assertNavigationCommand(token, command);
  }
  /** Called only by the real document producer at the exact expected navigation
   * boundary. Default refreshDocument revokes every operation, including this. */
  acceptNavigation(token: NavigationContinuation, successor: DocumentReceipt): void {
    const record = this.continuations.get(token), entry = this.entry(token.target);
    if (!record || !record.valid || record.used || record.provisionalEpoch === undefined || record.issuedCommand === undefined ||
        this.activeContinuations.get(token.target) !== token) throw staleSnapshot();
    const stamp = record.stamp;
    this.visible(token.target, stamp.attachment.id); this.expected(token.target, stamp.life);
    if (this.attachment(stamp.attachment.id) !== stamp.attachment || entry.epoch !== record.provisionalEpoch ||
        entry.document !== stamp.document ||
        successor.page !== token.target.page || successor === stamp.document || successor.document === stamp.document.document ||
        successor.epoch <= stamp.document.epoch || successor.navigation === stamp.document.navigation) throw staleSnapshot();
    const proof: unknown = this.documents.assertSuccessor(token.target, stamp.document, successor, token.action, record.operation);
    if (proof !== undefined) return this.exhausted();
    this.assertDocument(token.target, successor);
    if (this.documents.current(token.target) !== successor) throw staleSnapshot();
    this.visible(token.target, stamp.attachment.id); this.expected(token.target, stamp.life);
    if (!record.valid || record.used || this.activeContinuations.get(token.target) !== token || entry.epoch !== record.provisionalEpoch ||
        entry.document !== stamp.document || this.attachment(stamp.attachment.id) !== stamp.attachment) throw staleSnapshot();
    // Consume before any invalidation callback reenters; no second successor.
    record.used = true; record.successor = successor;
    entry.ready = false; entry.document = successor; entry.availability = successor.availability;
    this.invalidate(token.target, undefined, token); record.successorEpoch = entry.epoch;
  }
  /** Physical settlement may be known after the tab's state was invalidated, but it never renews
   * a lost stamp. A successor must have been authenticated before invalidation. */
  settleContinuation(token: NavigationContinuation, original: DocumentReceipt, current: DocumentReceipt): AuthorityStamp | undefined {
    const record = this.continuations.get(token);
    if (!record || record.stamp.document !== original || current !== (record.successor ?? original)) throw staleSnapshot();
    this.assertHealthy(); this.assertDocument(token.target, current);
    let result: AuthorityStamp | undefined;
    try {
      if (!record.valid || this.activeContinuations.get(token.target) !== token) throw staleSnapshot();
      const stamp = this.capture(token.target, record.stamp.attachment.id);
      if (stamp.attachment !== record.stamp.attachment || stamp.life !== record.stamp.life || stamp.document !== current ||
          stamp.epoch !== (record.successorEpoch ?? record.stamp.epoch)) throw staleSnapshot();
      result = stamp;
    } catch { /* The action gets no result stamp; its balanced work can still drain. */ }
    record.valid = false;
    if (this.activeContinuations.get(token.target) === token) this.activeContinuations.delete(token.target);
    return result;
  }
  /** Only the verified native/readiness adapter may publish initial readiness. */
  prepared(target: TabTarget, receipt: DocumentReceipt): void {
    this.assertDocument(target, receipt); const entry = this.entry(target);
    if (receipt !== this.document(target) || entry.closed || entry.fault || this.activeRecoveries.has(target)) throw refused('state_changed');
    entry.document = receipt; entry.ready = true; entry.availability = 'ready';
  }
  /** An agent reads and acts in a tab whose page is ready. A page that has failed takes no
   * agent's call until the person recovers it. */
  capture(target: TabTarget, recipient: string): AuthorityStamp {
    const state = this.visible(target, recipient);
    if (!state.inputReady) throw refused('request_refused', 'The page is not ready. Read the tab list and try again when it is.');
    const document = this.document(target), entry = this.entry(target);
    if (entry.document !== document) throw staleSnapshot();
    const binding = target.page.binding();
    if (binding.retired || binding.webContentsId !== target.page.view.webContents.id) return this.exhausted();
    if (binding.blocked) throw refused('state_changed');
    return Object.freeze({ target, attachment: this.attachment(recipient), life: entry.life, epoch: entry.epoch, document });
  }
  check(stamp: AuthorityStamp): void {
    const current = this.capture(stamp.target, stamp.attachment.id);
    if (current.attachment !== stamp.attachment || current.life !== stamp.life || current.epoch !== stamp.epoch ||
        current.document !== stamp.document) throw staleSnapshot();
  }
  /** References are issued by later inspection ports; their snapshot marker is
   * admitted here and activated only at the actual final transport commitment. */
  reserveSnapshot(stamp: AuthorityStamp): string {
    this.check(stamp); const id = this.opaque('snap');
    for (const [key, value] of this.snapshots) if (value.expires <= performance.now()) this.snapshots.delete(key);
    const own = [...this.snapshots].filter(([, value]) => value.stamp.attachment.id === stamp.attachment.id);
    while (own.length >= 8) this.snapshots.delete(own.shift()![0]);
    this.snapshots.set(id, { stamp, expires: performance.now() + 300000, delivered: false }); return id;
  }
  commitSnapshot(id: string, stamp: AuthorityStamp): void {
    this.check(stamp); const snapshot = this.snapshots.get(id);
    if (!snapshot || snapshot.stamp !== stamp || snapshot.expires <= performance.now()) throw staleSnapshot(); snapshot.delivered = true;
  }
  requireSnapshot(id: string, stamp: AuthorityStamp): void {
    this.check(stamp); const snapshot = this.snapshots.get(id);
    if (!snapshot || !snapshot.delivered || snapshot.expires <= performance.now()) throw staleSnapshot();
    this.check(snapshot.stamp);
    if (snapshot.stamp.attachment !== stamp.attachment || snapshot.stamp.target !== stamp.target || snapshot.stamp.document !== stamp.document ||
        snapshot.stamp.epoch !== stamp.epoch) throw staleSnapshot();
  }
}
export function staleSnapshot(): BrowserFailure {
  return new BrowserFailure({ code: 'stale_snapshot', message: 'The page reference is no longer current.', retryable: true,
    remedy: 'Take a fresh snapshot before another page action.' });
}
