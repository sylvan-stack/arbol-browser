import type { Contract } from '../contracts/generated.js';
import { validator } from '../contracts/schema.js';
import { unavailable } from '../contracts/errors.js';
import { publicPageContext } from '../content/sensitive.js';
import { assertTabRegistry, type TabRegistry, type TabState, type TabTarget } from './tabs.js';

/** A label is display text on one line. Format characters go first, then every run of spaces,
 * line breaks and Unicode separators becomes one space, so that a label can neither break
 * its line nor fill it with blank width (BRW-D58). */
export function clientLabel(value: string): string {
  const plain = value.replace(/\p{Cf}/gu, '').replace(/[\s\p{Z}]+/gu, ' ').replace(/\p{Cc}/gu, '');
  return [...plain].slice(0, 80).join('').trim() || 'Agent';
}
/** Shell receives host facts, not private native handles or arbitrary record properties. */
export function projectShellTab(value: TabState): TabState {
  const result: TabState = { tab: value.tab, inputReady: value.inputReady, pageAvailability: value.pageAvailability,
    ...(value.navigation !== undefined ? { navigation: value.navigation } : {}) };
  if (!validator('browser.ShellTab')(result)) throw unavailable('browser');
  return Object.freeze(result);
}
/** The same public metadata for every connection. A failed tab stays listed even after its
 * contents have been destroyed; in that case there is no live address or title to read. */
export function projectAgentTab(tabs: TabRegistry, target: TabTarget): Contract<'browser.Tab'> {
  assertTabRegistry(tabs);
  const state = projectShellTab(tabs.state(target)), page = target.page;
  const contents = !page.retirement() && page.view.webContents;
  const context = contents && !contents.isDestroyed() ? publicPageContext(contents.getURL(), contents.getTitle()) : { url: '', title: '' };
  return { ...state, ...context };
}
/** The caller authenticates the connection to this profile, including at final byte commitment. */
export function projectAgentTabs(tabs: TabRegistry): Contract<'browser.TabsResult'> {
  assertTabRegistry(tabs);
  const result = { tabs: tabs.all().map(target => projectAgentTab(tabs, target)) };
  if (!validator('browser.TabsResult')(result)) throw unavailable('browser');
  return result;
}
