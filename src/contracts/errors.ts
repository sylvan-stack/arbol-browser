import type { Contract } from './generated.js';
export type BrowserError = Contract<'browser.BrowserError'>;
export type ErrorCode = Contract<'browser.ErrorCode'>;
export type ExitCode = 0 | 2 | 3 | 4 | 5 | 70;

/** Only fixed, non-content messages reach stdout or diagnostics (BRW-0.2). */
export class BrowserFailure extends Error {
  constructor(readonly detail: BrowserError, readonly exitCode: ExitCode = 4) {
    super(detail.message);
    this.name = 'BrowserFailure';
  }
}
/** A classified target refusal, before input. Neither page text nor the requested input is echoed. */
export class PageInputRefusal extends BrowserFailure {
  constructor(readonly reason: 'password' | 'native_picker', action?: string) {
    super({ code: 'request_refused', retryable: false,
      message: reason === 'password' ? 'Agents cannot enter authentication secrets.' : 'Agents cannot operate a native picker.',
      remedy: reason === 'password' ? 'Ask the person to type the secret themselves in the same tab.'
        : 'Use a page control that does not open a native picker.',
      ...(action ? { action, dispatchOutcome: 'not_dispatched' as const } : {}) });
  }
}
/** Only management Open/Close can be refused because the window is in use. */
export class WindowInUse extends BrowserFailure {
  constructor() { super({ code: 'request_refused', message: 'The Browser window is in use.', retryable: true,
    remedy: 'Try again when the window is no longer active and has no open dialog.' }); }
}
export function windowInUse(): BrowserFailure { return new WindowInUse(); }
export function unavailable(stage: 'profile' | 'browser'): BrowserFailure {
  return new BrowserFailure({ code: stage === 'profile' ? 'profile_unavailable' : 'browser_unavailable',
    message: 'This candidate does not provide the required browser stage.', retryable: false,
    remedy: 'Use a qualified complete browser Build.' });
}
export function invalidInput(): BrowserFailure {
  return new BrowserFailure({ code: 'invalid_input', message: 'Invalid command arguments.', retryable: false }, 2);
}
export function publicFailure(error: unknown): BrowserFailure {
  return error instanceof BrowserFailure ? error : new BrowserFailure({ code: 'internal',
    message: 'The browser command could not complete.', retryable: false }, 70);
}
