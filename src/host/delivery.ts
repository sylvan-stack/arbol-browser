import { createHash, timingSafeEqual } from 'node:crypto';
import type { Contract, ContractTypes } from '../contracts/generated.js';
import { BrowserFailure, PageInputRefusal, WindowInUse, windowInUse, unavailable, type BrowserError } from '../contracts/errors.js';
import { validator, bundles } from '../contracts/schema.js';
import { assertManagementCloseOpportunity, type ManagementCloseOpportunity, type ConnectionContext, type Request } from '../runtime/transport.js';
import { TabAuthority, type AuthorityStamp, type CompletedTransition, type Invalidation } from './authority.js';
import { assertTabRegistry, refused, type TabRegistry } from './tabs.js';
import { projectAgentTab, projectAgentTabs } from './projections.js';
import { ClassifiedInputRefusal, ClassifiedReadRefusal } from './actions.js';
import { classifiedRefusal } from '../content/sensitive.js';

export type DeliveryProof =
  | { readonly kind: 'snapshot' | 'screenshot'; readonly stamp: AuthorityStamp; readonly identity: string }
  | { readonly kind: 'action'; readonly stamp: AuthorityStamp; readonly action: string }
  | { readonly kind: 'opened'; readonly stamp: AuthorityStamp; readonly receipt: CompletedTransition }
  | { readonly kind: 'tabs' }
  | { readonly kind: 'info' }
  | { readonly kind: 'management'; readonly method: 'open' | 'close' }
  | { readonly kind: 'close'; readonly receipt: CompletedTransition };
interface Pending { bytes: Buffer; proof: DeliveryProof; body: unknown }
interface KnownOutcome { action?: string; dispatchOutcome?: Contract<'browser.Outcome'> }
interface ClassifiedFailureProof { stamp: AuthorityStamp; snapshot?: string }
/** Complete framing occurs before any final guard. The transport must write
 * these exact bytes without serialization or callbacks after commit(). */
export function responseBytes(id: string, success: boolean, value: unknown): Buffer {
  const response = success ? { wire: 1, id, ok: true, result: value } : { wire: 1, id, ok: false, error: value };
  const bytes = Buffer.from(JSON.stringify(response) + '\n', 'utf8');
  if (bytes.length - 1 > 8 * 1024 * 1024) throw new BrowserFailure({ code: 'request_refused',
    message: 'The response exceeds browser transport capacity.', retryable: true,
    remedy: 'Request less page content after inspecting current state.' });
  return bytes;
}
const digest = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest();
/** Host-owned per-request final delivery, not an adapter-local post-await check. */
export class DeliveryAuthority {
  private readonly pending = new Map<ConnectionContext, Map<string, Pending>>();
  private readonly failures = new Map<ConnectionContext, Map<string, Buffer>>();
  private readonly outcomes = new Map<ConnectionContext, Map<string, KnownOutcome>>();
  private readonly malformed = new Map<ConnectionContext, Set<string>>();
  private readonly classifiedFailures = new Map<ConnectionContext, Map<string, ClassifiedFailureProof>>();
  constructor(readonly authority: TabAuthority, readonly registry: () => TabRegistry) {
    authority.onInvalidate(event => this.invalidate(event));
  }
  assertContext(context: ConnectionContext): void {
    this.authority.assertAdmission();
    if (!this.pending.has(context) || context.signal.aborted || (context.endpoint === 'agent'
      ? !context.attachment || this.authority.attachment(context.attachment.id) !== context.attachment
      : context.attachment !== undefined)) throw unavailable('browser');
  }
  enroll(context: ConnectionContext): void {
    this.authority.assertAdmission();
    if (this.pending.has(context) || context.signal.aborted || this.pending.size >= 64) throw unavailable('browser');
    const reservation = new Map<string, Pending>();
    // Publish before connect/changed subscribers can synchronously close/revoke.
    this.pending.set(context, reservation); this.failures.set(context, new Map());
    this.outcomes.set(context, new Map()); this.malformed.set(context, new Set());
    this.classifiedFailures.set(context, new Map());
    try {
      if (context.endpoint === 'agent') {
        if (!context.attachment) throw unavailable('browser'); this.authority.connect(context.attachment, context.signal);
      } else if (context.attachment) throw unavailable('browser');
      if (this.pending.get(context) !== reservation) throw unavailable('browser'); this.assertContext(context);
    } catch (error) {
      // Local buffers only. Transport's single attempted-enrollment rollback
      // owns detachment even if connect partially completed.
      this.disconnect(context); throw error;
    }
  }
  disconnect(context: ConnectionContext): void {
    for (const record of this.pending.get(context)?.values() ?? []) record.bytes.fill(0);
    for (const bytes of this.failures.get(context)?.values() ?? []) bytes.fill(0);
    this.pending.delete(context); this.failures.delete(context); this.outcomes.delete(context); this.malformed.delete(context);
    this.classifiedFailures.delete(context);
  }
  /** Fixed content-free acknowledgment only. The normal delivery gate is
   * sealed before commit; this closure retains exactly one native-admitted
   * management request, never a general bypass for page or tool delivery. */
  prepareClose(context: ConnectionContext, request: Extract<Request, { method: 'close' }>, profile: string): Readonly<{
    bytes: Buffer; commit(opportunity: ManagementCloseOpportunity): void;
  }> {
    this.assertContext(context);
    if (context.endpoint !== 'management' || context.attachment) throw unavailable('browser');
    const value = { profile, closed: false, dataRemoved: false };
    if (!validator('wire.CloseResult')(value)) throw unavailable('browser');
    const bytes = responseBytes(request.id, true, value), original = Buffer.from(bytes);
    let used = false;
    return Object.freeze({ bytes, commit: opportunity => {
      if (used) throw unavailable('browser'); used = true;
      assertManagementCloseOpportunity(opportunity, context, request);
      this.authority.assertHealthy();
      if (context.signal.aborted || !this.pending.has(context) || bytes.length !== original.length ||
          !timingSafeEqual(bytes, original)) throw unavailable('browser');
    } });
  }
  noteOutcome(context: ConnectionContext, request: Request, outcome: KnownOutcome): void {
    this.assertContext(context);
    if (outcome.action && (!this.authority.knowsAction(outcome.action) || !outcome.dispatchOutcome)) throw unavailable('browser');
    const entries = this.outcomes.get(context)!;
    if (entries.size >= 32 && !entries.has(request.id)) throw unavailable('browser'); entries.set(request.id, { ...outcome });
  }
  private shape(request: Request, value: unknown): boolean {
    if (request.method !== 'tool') return validator(request.method === 'open' ? 'wire.OpenResult' : 'wire.CloseResult')(value);
    if (request.params.name === 'browser_screenshot') return validator('browser.ScreenshotPayload')(value);
    const name = bundles.browser['x-tools'][request.params.name].success.$ref.split('/').at(-1)!;
    return validator(`browser.${name}` as keyof ContractTypes)(value);
  }
  private verify(context: ConnectionContext, request: Request, proof: DeliveryProof, value: unknown): void {
    this.assertContext(context);
    if (!this.shape(request, value)) throw unavailable('browser');
    const body = value as Record<string, unknown>;
    if (proof.kind === 'management') {
      if (context.endpoint !== 'management' || request.method !== proof.method) throw unavailable('browser');
      this.assertContext(context); return;
    }
    if (context.endpoint !== 'agent' || !context.attachment || request.method !== 'tool') throw unavailable('browser');
    const recipient = context.attachment.id, args = request.params.arguments;
    const checkStamp = (stamp: AuthorityStamp) => {
      if (context.attachment !== stamp.attachment || !('tab' in args) || args.tab !== stamp.target.id) throw unavailable('browser');
      this.authority.check(stamp);
    };
    switch (proof.kind) {
      case 'snapshot': case 'screenshot': {
        if (request.params.name !== (proof.kind === 'snapshot' ? 'browser_snapshot' : 'browser_screenshot')) throw unavailable('browser');
        checkStamp(proof.stamp);
        const data = proof.kind === 'screenshot' ? body.metadata as Record<string, unknown> : body;
        if (data.tab !== proof.stamp.target.id || data.navigation !== proof.stamp.document.navigation ||
            data.snapshot !== proof.identity) throw unavailable('browser');
        if (proof.kind === 'screenshot') {
          if (!('snapshot' in args) || args.snapshot !== proof.identity) throw unavailable('browser');
          this.authority.requireSnapshot(proof.identity, proof.stamp);
        }
        break;
      }
      case 'action':
        if (!['browser_navigate', 'browser_click', 'browser_type', 'browser_press_key', 'browser_scroll', 'browser_drag'].includes(request.params.name))
          throw unavailable('browser');
        checkStamp(proof.stamp);
        if (body.tab !== proof.stamp.target.id || body.action !== proof.action ||
            !this.authority.knowsAction(proof.action) || body.status !== 'completed' ||
            (body.navigation !== undefined && body.navigation !== proof.stamp.document.navigation)) throw unavailable('browser');
        break;
      case 'opened': {
        if (request.params.name !== 'browser_tab_open' || context.attachment !== proof.stamp.attachment ||
            proof.stamp.target !== proof.receipt.target || proof.stamp.life !== proof.receipt.life) throw unavailable('browser');
        this.authority.verifyTransition(proof.receipt, 'open', recipient, request.id); this.authority.check(proof.stamp);
        const tab = body.tab as Contract<'browser.Tab'>;
        if (body.action !== proof.receipt.action || tab.tab !== proof.stamp.target.id || !tab.inputReady ||
            tab.pageAvailability !== 'ready' || tab.navigation !== proof.stamp.document.navigation) throw unavailable('browser');
        // Title and address can change without a new document. Never release obsolete page metadata.
        const fresh = projectAgentTab(this.registry(), proof.stamp.target);
        if (tab.url !== fresh.url || tab.title !== fresh.title) throw refused('state_changed');
        this.authority.check(proof.stamp);
        break;
      }
      case 'tabs':
        if (request.params.name !== 'browser_tabs_list') throw unavailable('browser'); break;
      case 'close': {
        if (request.params.name !== 'browser_tab_close' || !('tab' in args)) throw unavailable('browser');
        this.authority.verifyTransition(proof.receipt, 'close', recipient, request.id, args.tab);
        if (body.action !== proof.receipt.action || body.status !== 'completed' ||
            body.tab !== proof.receipt.target.id || body.closed !== true) throw unavailable('browser');
        break;
      }
      case 'info': {
        const client = body.client as Contract<'browser.ClientIdentity'>;
        if (request.params.name !== 'browser_info' || client.id !== recipient || client.label !== context.attachment.label)
          throw unavailable('browser');
        break;
      }
      default: throw unavailable('browser');
    }
    this.assertContext(context);
  }
  stage(context: ConnectionContext, request: Request, value: unknown, proof: DeliveryProof): void {
    this.assertContext(context);
    if (!this.shape(request, value)) { this.malformed.get(context)!.add(request.id); throw unavailable('browser'); }
    const entries = this.pending.get(context)!;
    if (entries.has(request.id) || entries.size >= 32) throw unavailable('browser');
    const bytes = responseBytes(request.id, true, value);
    const body: unknown = JSON.parse(bytes.toString('utf8')).result;
    if (!this.shape(request, body)) { this.malformed.get(context)!.add(request.id); throw unavailable('browser'); }
    this.verify(context, request, proof, body); entries.set(request.id, { bytes, proof, body });
  }
  /** Called on the exact complete success buffer immediately before socket.write. */
  commit(context: ConnectionContext, request: Request, bytes: Uint8Array): void {
    this.assertContext(context); const entries = this.pending.get(context)!, record = entries.get(request.id);
    if (!record || !timingSafeEqual(digest(bytes), digest(record.bytes))) throw unavailable('browser');
    this.verify(context, request, record.proof, record.body);
    if (record.proof.kind === 'tabs') {
      const registry = this.registry(); assertTabRegistry(registry);
      const fresh = responseBytes(request.id, true, projectAgentTabs(registry));
      if (!timingSafeEqual(digest(fresh), digest(bytes))) throw refused('state_changed');
    }
    this.assertContext(context);
    if (entries.get(request.id) !== record || this.malformed.get(context)?.has(request.id)) throw unavailable('browser');
    if (record.proof.kind === 'snapshot') this.authority.commitSnapshot(record.proof.identity, record.proof.stamp);
    this.assertContext(context);
    record.bytes.fill(0); entries.delete(request.id); this.outcomes.get(context)!.delete(request.id);
  }
  /** Never forward provider strings or stale content in the fallback envelope.
   * The original admitted action outcome survives a stale-success refusal. */
  redactedFailure(context: ConnectionContext, request: Request, error: unknown): BrowserError {
    this.assertContext(context);
    if (this.malformed.get(context)?.has(request.id)) throw unavailable('browser');
    const known = this.outcomes.get(context)!.get(request.id);
    let current = error, classified: ClassifiedFailureProof | undefined, fixed: BrowserError | undefined;
    this.classifiedFailures.get(context)!.delete(request.id);
    if (error instanceof ClassifiedReadRefusal || error instanceof ClassifiedInputRefusal) {
      try {
        if (context.endpoint !== 'agent' || context.attachment !== error.stamp.attachment || request.method !== 'tool')
          throw unavailable('browser');
        const { name, arguments: args } = request.params;
        if (!('tab' in args) || args.tab !== error.stamp.target.id) throw unavailable('browser');
        if (error instanceof ClassifiedReadRefusal) {
          if (known || (name !== 'browser_snapshot' && name !== 'browser_screenshot')) throw unavailable('browser');
        } else if (!['browser_click', 'browser_type', 'browser_press_key', 'browser_scroll', 'browser_drag'].includes(name) ||
            known?.dispatchOutcome !== 'not_dispatched' || !known.action || known.action !== error.detail.action) throw unavailable('browser');
        const snapshot = 'snapshot' in args ? args.snapshot : 'root' in args ? args.root?.snapshot : undefined;
        this.authority.check(error.stamp);
        if (snapshot !== undefined) this.authority.requireSnapshot(snapshot, error.stamp);
        classified = { stamp: error.stamp, ...(snapshot !== undefined ? { snapshot } : {}) };
        // Reconstruct the public words from a closed classification, never a provider's detail.
        fixed = error instanceof ClassifiedReadRefusal ? classifiedRefusal().detail : new PageInputRefusal(error.reason).detail;
      } catch (changed) { current = changed; }
    } else if (error instanceof WindowInUse && context.endpoint === 'management' && request.method !== 'tool' && !known) {
      fixed = windowInUse().detail;
    }
    const code = current instanceof BrowserFailure ? current.detail.code : 'internal';
    const value: BrowserError = { ...(fixed ?? { code, message: 'The browser request could not complete.',
      retryable: code !== 'tab_kept_open', remedy: 'Inspect fresh browser state before deciding on another action.' }),
      ...(known?.action ? { action: known.action, dispatchOutcome: known.dispatchOutcome! } : {}) };
    if (!validator('browser.BrowserError')(value)) throw unavailable('browser');
    const old = this.pending.get(context)!.get(request.id); old?.bytes.fill(0); this.pending.get(context)!.delete(request.id);
    const failures = this.failures.get(context)!;
    if (failures.size >= 32 && !failures.has(request.id)) throw unavailable('browser');
    failures.get(request.id)?.fill(0); failures.set(request.id, responseBytes(request.id, false, value));
    if (classified) this.classifiedFailures.get(context)!.set(request.id, classified);
    return value;
  }
  commitFailure(context: ConnectionContext, request: Request, bytes: Uint8Array): void {
    this.assertContext(context); const failures = this.failures.get(context)!, expected = failures.get(request.id);
    if (!expected || !timingSafeEqual(digest(bytes), digest(expected))) throw unavailable('browser');
    const classified = this.classifiedFailures.get(context)!.get(request.id);
    if (classified) {
      this.authority.check(classified.stamp);
      if (classified.snapshot !== undefined) this.authority.requireSnapshot(classified.snapshot, classified.stamp);
    }
    // No previous success proof is reused to authorize this new redacted frame.
    this.assertContext(context); expected.fill(0); failures.delete(request.id); this.outcomes.get(context)!.delete(request.id);
    this.classifiedFailures.get(context)!.delete(request.id);
  }
  forget(context: ConnectionContext, request: Request): void {
    this.pending.get(context)?.get(request.id)?.bytes.fill(0); this.pending.get(context)?.delete(request.id);
    this.failures.get(context)?.get(request.id)?.fill(0); this.failures.get(context)?.delete(request.id);
    this.outcomes.get(context)?.delete(request.id);
    this.malformed.get(context)?.delete(request.id);
    this.classifiedFailures.get(context)?.delete(request.id);
  }
  private invalidate(event: Invalidation): void {
    for (const [context, entries] of this.pending) for (const [id, record] of entries) {
      const proof = record.proof;
      if ((event.recipient === undefined || context.attachment?.id === event.recipient) &&
          (proof.kind === 'tabs' || ('stamp' in proof && proof.stamp.target === event.target) ||
          (proof.kind === 'close' && proof.receipt.target === event.target))) {
        record.bytes.fill(0); entries.delete(id);
      }
    }
  }
}
