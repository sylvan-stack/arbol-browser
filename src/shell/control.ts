import type { Contract } from '../contracts/generated.js';
import type { ProfileNavigationEntry, ProfileNavigationRequest, ProfileNavigationState } from '../host/profile-navigation.js';
type State = Contract<'browser.ShellEvent'>;
type Request = Contract<'browser.ShellRequest'>;
/** The bridge adds the envelope here; keep each method paired with its own parameters. */
type Command<R = Request> = R extends Request ? Omit<R, 'ui' | 'id'> : never;
interface ShellBridge {
  request(request: Request): Promise<Contract<'browser.ShellSuccess'> | Contract<'browser.ShellFailure'>>;
  subscribe(receive: (state: State) => void): () => void;
  resync(): Promise<State>;
  profiles(request: ProfileNavigationRequest): Promise<ProfileNavigationState | { error: string } | null>;
}
declare global { interface Window { browserShell: ShellBridge } }
const api = window.browserShell;
const element = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
const button = (id: string) => element<HTMLButtonElement>(id);
const address = element<HTMLInputElement>('address');
let state: State | undefined, selected = '', synchronized = false, pending = 0, recoveryTab = '';
let syncTask: Promise<void> | undefined, newestRevision = 0, selecting = false;
let tabOrder: string[] = [], focusOwed = false;
const requests = new Set<string>();
const profileList = element('profile-list'), tabList = element('tabs');
const profileStatus = element('profile-status'), alert = element('problem');
let profiles: ProfileNavigationState | undefined, changingProfile = false, refreshingProfiles = false, profileRevision = 0;
let openingProfileKey = '', refreshOwed = false;

function profileLabel(id: string): string {
  if (id === 'default') return 'Default';
  if (/^seqoya-[0-9a-f]{32}$/.test(id)) return `Seqoya · ${id.slice(-8)}`;
  return id.split('-').map(word => word ? word[0]!.toUpperCase() + word.slice(1) : '').join(' ');
}
type Row = Pick<Contract<'browser.ShellTab'>, 'agents' | 'closing'> & { id: string; title: string };
function activityWords(row?: Pick<Row, 'agents' | 'closing'>) {
  const agents = row?.agents ?? [], name = row?.closing ?? agents[0];
  if (!name) return;
  const words = row?.closing ? 'is about to close this tab' : agents.length === 1 ? 'is working in this tab' : `and ${agents.length - 1} more are working in this tab`;
  const text = `${name} ${words}`;
  return { name, words, tooltip: !row?.closing && agents.length > 1 ? [text, ...agents].join('\n') : text };
}
function makeButton(className: string) {
  const node = document.createElement('button'); node.type = 'button'; node.className = className; return node;
}
/** Update controls in place: an activity pulse or another tab's hint must not disturb focus. */
function tabRows(list: HTMLElement, rows: Row[], profile: string | undefined, own: boolean, select: (tab: string) => void) {
  const old = new Map(Array.from(list.children, el => [(el as HTMLElement).dataset.tab!, el as HTMLElement]));
  let next = list.firstElementChild;
  for (const item of rows) {
    const title = item.title || 'New tab', said = activityWords(item);
    let row = old.get(item.id); old.delete(item.id);
    if (!row) {
      row = document.createElement('div'); row.className = 'tab-row'; row.dataset.tab = item.id;
      const node = makeButton('tab'); node.dataset.key = item.id; node.dir = 'auto'; node.append(document.createElement('span')); row.append(node);
      if (own) {
        const close = makeButton('icon tab-close'); close.textContent = '×'; close.title = 'Close tab'; close.dataset.key = 'close-' + item.id;
        close.onclick = () => { void send({ method: 'close_tab', params: { tab: item.id } }); }; row.append(close);
      }
    }
    const node = row.firstElementChild as HTMLButtonElement, label = node.firstElementChild!;
    if (label.textContent !== title) label.textContent = title;
    node.title = said ? `${title}\n${said.tooltip}` : title; node.onclick = () => select(item.id);
    if (own && item.id === selected) node.setAttribute('aria-current', 'page'); else node.removeAttribute('aria-current');
    node.setAttribute('aria-disabled', String(own ? !synchronized || selecting || pending > 0 : changingProfile));
    row.classList.toggle('agent', !!said);
    const close = row.querySelector<HTMLButtonElement>('.tab-close');
    if (close) { close.setAttribute('aria-label', 'Close tab: ' + title); close.setAttribute('aria-disabled', String(!synchronized || selecting)); }
    let hint = row.querySelector<HTMLDivElement>('.closing');
    if (item.closing && profile) {
      if (!hint) {
        hint = document.createElement('div'); hint.className = 'closing'; const heading = document.createElement('span'); heading.textContent = 'About to close';
        const keep = makeButton('keep'); keep.textContent = 'Leave tab open'; keep.dataset.key = 'keep-' + item.id;
        hint.append(heading, keep); row.append(hint);
      }
      const keep = hint.lastElementChild as HTMLButtonElement;
      keep.setAttribute('aria-label', 'Leave tab open: ' + title); keep.disabled = !synchronized;
      keep.onclick = () => { void send({ method: 'keep_tab', params: { profile, tab: item.id } }); };
    } else hint?.remove();
    if (row !== next) list.insertBefore(row, next); next = row.nextElementSibling;
  }
  for (const row of old.values()) row.remove();
}
function updateProfileControls(): void {
  profileList.setAttribute('aria-busy', String(changingProfile));
}
function renderProfiles(): void {
  // Once the card has finished opening, return its message to the foot of the sidebar.
  if (!openingProfileKey && profileStatus.parentElement !== alert.parentElement) alert.before(profileStatus);
  // Live members supply the rows now; the slower catalogue supplies names and offline cards.
  // Never apply a previous instance's metadata to a new profile with the same id.
  const members = new Map(state?.profileTabs?.map(member => [member.id, member]));
  const entries: ProfileNavigationEntry[] = (profiles?.profiles ?? []).map(entry => {
    const member = members.get(entry.id);
    if (!member) return entry;
    members.delete(entry.id);
    return { id: member.id, instance: member.instance, ...(entry.instance === member.instance && entry.label ? { label: entry.label } : {}) };
  });
  entries.push(...members.values());
  const keys = new Set(entries.map(entry => entry.id + ':' + entry.instance));
  const chrome = new Map(state?.profileTabs?.map(profile => [profile.id + ':' + profile.instance, profile.tabs]));
  const existing = new Map<string, HTMLElement>();
  const focused = document.activeElement as HTMLElement | null;
  for (const row of profileList.querySelectorAll<HTMLElement>('[data-profile-key]')) {
    const key = row.dataset.profileKey!;
    if (keys.has(key)) existing.set(key, row);
    else row.remove();
  }
  let next = profileList.firstElementChild;
  for (const [index, entry] of entries.entries()) {
    const key = entry.id + ':' + entry.instance;
    const active = entry.id === (state?.profile ?? profiles?.current);
    const opening = key === openingProfileKey;
    const name = entry.label ?? profileLabel(entry.id);
    const row = existing.get(key) ?? document.createElement('div');
    const choice = row.firstElementChild as HTMLButtonElement | null ?? document.createElement('button');
    const label = choice.firstElementChild ?? document.createElement('span');
    if (!existing.has(key)) row.className = 'profile-card';
    row.dataset.color = String(index % 12);
    row.toggleAttribute('data-active', active);
    const text = entry.unavailable ? name + ' (unavailable)' : name;
    if (label.textContent !== text) label.textContent = text;
    choice.title = text;
    choice.disabled = entry.unavailable === true;
    choice.setAttribute('aria-disabled', String(changingProfile || choice.disabled));
    choice.toggleAttribute('data-opening', opening);
    if (!existing.has(key)) {
      row.dataset.profileKey = key;
      choice.type = 'button';
      choice.className = 'profile';
      choice.append(label);
      row.append(choice);
    }
    if (active) {
      choice.setAttribute('aria-current', 'true');
      choice.setAttribute('aria-controls', 'tabs');
      choice.onclick = null;
      tabList.setAttribute('aria-label', 'Open tabs in ' + name);
      if (tabList.parentElement !== row) row.append(tabList);
    } else {
      choice.removeAttribute('aria-current');
      choice.removeAttribute('aria-controls');
      choice.onclick = () => { void profileAction({ method: 'open', profile: entry.id, instance: entry.instance }); };
    }
    let inactiveTabs = row.querySelector<HTMLDivElement>('.inactive-tabs');
    if (active) inactiveTabs?.remove();
    else {
      const links = chrome.get(key) ?? [];
      if (!inactiveTabs) {
        inactiveTabs = document.createElement('div');
        inactiveTabs.className = 'tabs inactive-tabs';
        inactiveTabs.setAttribute('role', 'group');
        row.append(inactiveTabs);
      }
      inactiveTabs.setAttribute('aria-label', 'Open tabs in ' + name);
      tabRows(inactiveTabs, links, entry.id, false, tab => {
        void profileAction({ method: 'open', profile: entry.id, instance: entry.instance, tab });
      });
    }
    if (opening && profileStatus.parentElement !== row) row.append(profileStatus);
    if (row !== next) profileList.insertBefore(row, next);
    next = row.nextElementSibling;
  }
  if (!tabList.isConnected) profileList.after(tabList);
  if (document.hasFocus() && focused && focused !== document.activeElement && profileList.contains(focused))
    focused.focus({ preventScroll: true });
}
async function profileAction(request: ProfileNavigationRequest): Promise<void> {
  if (request.method === 'create') return;
  const listing = request.method === 'list';
  if (state?.profileNavigationReady !== true) return;
  if (changingProfile || (listing && refreshingProfiles)) { if (listing) refreshOwed = true; return; }
  const revision = listing ? profileRevision : ++profileRevision;
  if (listing) refreshingProfiles = true;
  else {
    changingProfile = true;
    if (request.method === 'open' && !state?.profileTabs?.some(profile =>
      profile.id === request.profile && profile.instance === request.instance)) {
      openingProfileKey = request.profile + ':' + request.instance;
      renderProfiles();
    }
    updateProfileControls();
  }
  if (!listing || !profiles)
    profileStatus.textContent = request.method === 'open' ? openingProfileKey ? 'Opening profile…' : '' : 'Loading profiles…';
  try {
    if (request.method === 'open' && !profiles?.profiles.some(entry =>
      entry.id === request.profile && entry.instance === request.instance && !entry.unavailable)) {
      // A click can precede the catalogue refresh too. Use its ordinary validated open path;
      // only Keep routes directly to the live member without a switch or a catalogue read.
      const fresh = await api.profiles({ method: 'list' });
      if (!fresh || 'error' in fresh) { profileStatus.textContent = fresh?.error ?? ''; return; }
      profiles = fresh; render();
    }
    const result = await api.profiles(request);
    if (revision !== profileRevision) return;
    if (!result) { profileStatus.textContent = ''; return; }
    if ('error' in result) { profileStatus.textContent = result.error; return; }
    if (JSON.stringify(result) !== JSON.stringify(profiles)) {
      profiles = result;
      render();
    }
    profileStatus.textContent = '';
  } catch {
    if (revision === profileRevision) profileStatus.textContent = 'Could not load or change the Browser profiles.';
  }
  finally {
    if (listing) refreshingProfiles = false;
    else {
      changingProfile = false;
      if (openingProfileKey) {
        openingProfileKey = '';
        renderProfiles();
      }
    }
    updateProfileControls();
    if (refreshOwed && !changingProfile && !refreshingProfiles) { refreshOwed = false; void profileAction({ method: 'list' }); }
  }
}
const current = () => state?.tabs.find(tab => tab.tab === selected);
const problem = (text: string) => { alert.textContent = text; };
/** Writes a fact only when it changed, so that a refresh does not announce it again. */
const fact = (id: string, text: string) => { const node = element(id); if (node.textContent !== text) node.textContent = text; };
function accept(value: State, snapshot = false) {
  if (!value || value.ui !== 1 || value.event !== 'state' || !Number.isSafeInteger(value.revision) || value.revision < 1 ||
      !Array.isArray(value.tabs)) { synchronized = false; render(); return; }
  newestRevision = Math.max(newestRevision, value.revision);
  if (state && value.revision <= state.revision) { if (snapshot && value.revision === state.revision) synchronized = state.revision >= newestRevision; render(); return; }
  if (!snapshot && state && value.revision !== state.revision + 1) { synchronized = false; render(); void resync(); return; }
  const before = state?.profileTabs, after = value.profileTabs;
  const refreshCatalogue = value.profileNavigationReady && (!state?.profileNavigationReady || before?.length !== after?.length ||
    after?.some((member, i) => member.id !== before?.[i]?.id || member.instance !== before?.[i]?.instance));
  state = value; synchronized = value.revision >= newestRevision;
  const front = value.tabs[0]; // authoritative versioned native selection, never a reply
  if (!front || front.tab !== selected || front.pageAvailability === 'ready') recoveryTab = '';
  selected = front?.tab ?? '';
  const ids = value.tabs.map(tab => tab.tab);
  tabOrder = [...tabOrder.filter(id => ids.includes(id)), ...ids.filter(id => !tabOrder.includes(id))];
  render();
  if (refreshCatalogue) void profileAction({ method: 'list' });
}
async function resync(force = false): Promise<void> {
  if (syncTask) { await syncTask; if (!force) return; return resync(true); }
  const task = (async () => {
    try { do { accept(await api.resync(), true); } while (state && state.revision < newestRevision); }
    catch { synchronized = false; problem('Browser state is unavailable. Close and reopen this window.'); render(); }
  })();
  syncTask = task;
  try { await task; } finally { if (syncTask === task) syncTask = undefined; }
}
function requestId() {
  return `req_${btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(16)))).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '')}`;
}
async function send(command: Command) {
  const { method, params } = command;
  const keep = method === 'keep_tab';
  const priority = keep || method === 'close_tab' || method === 'close_window';
  const key = `${'tab' in params ? params.tab : ''}:${method}`;
  if ((method !== 'close_window' && (!synchronized || (selecting && !keep))) || requests.has(key) || (pending > 0 && !priority)) return;
  const foreground = ['select', 'new_tab', 'close_tab'].includes(method);
  if (foreground) selecting = true;
  pending++; requests.add(key); problem(''); render();
  try {
    const reply = await api.request({ ui: 1, id: requestId(), ...command });
    if (!reply.ok) problem(`${reply.error.message} ${reply.error.remedy ?? ''}`);
    await resync(true); // a request begun before this transition cannot acknowledge its selection
  } catch { problem('The request did not complete. Read current state before trying again.'); synchronized = false; }
  finally { pending--; if (foreground) selecting = false; requests.delete(key); render(); }
}
function render() {
  const tab = current();
  const enabled = synchronized && !selecting, idleRequest = enabled && pending === 0;
  const focus = document.activeElement as HTMLElement | null;
  const hadFocus = document.hasFocus() && !!focus && focus !== document.body;
  renderProfiles();
  const entries = tabOrder.flatMap(id => {
    const index = state?.tabs.findIndex(tab => tab.tab === id) ?? -1;
    if (!state || index < 0) return [];
    return [{ ...state.tabs[index]!, id, title: state.tabChrome?.[index]?.title || 'New tab' }];
  });
  const profile = state?.profile;
  tabRows(tabList, entries, profile, true, id => { if (id !== selected) void send({ method: 'select', params: { tab: id } }); });
  const said = activityWords(tab);
  document.querySelector('.toolbar')!.classList.toggle('agent', !!said);
  fact('agent-name', said?.name ?? ''); fact('agent-words', said?.words ?? '');
  element('activity').title = said?.tooltip ?? '';
  fact('activity-announcement', said ? `${said.name} ${said.words}` : '');
  const keep = button('keep'); keep.hidden = !tab?.closing || !profile; keep.disabled = !synchronized;
  keep.onclick = () => { if (profile && tab) void send({ method: 'keep_tab', params: { profile, tab: tab.tab } }); };
  const hints = new Map<string, string>();
  for (const item of entries) if (item.closing && item.id !== selected) hints.set(item.id, item.title);
  for (const card of state?.profileTabs ?? []) if (card.id !== profile)
    for (const item of card.tabs) if (item.closing) hints.set(item.id, item.title || 'New tab');
  const region = element('closing-announcements');
  for (const node of region.querySelectorAll<HTMLElement>('[data-tab]')) if (!hints.delete(node.dataset.tab!)) node.remove();
  for (const [id, title] of hints) {
    const node = document.createElement('span'); node.dataset.tab = id; node.textContent = 'About to close: ' + title; region.append(node);
  }
  fact('empty', tab ? '' : 'No open tabs');
  fact('availability', tab ? 'Page ' + tab.pageAvailability : '');
  element('availability').classList.toggle('warning', !!tab && tab.pageAvailability !== 'ready');
  fact('input', !tab ? '' : tab.inputReady ? 'Input ready' : 'Input unavailable');
  fact('status', !synchronized ? (state ? 'Browser state unavailable' : 'Connecting to browser…') :
    selecting ? 'Selecting tab…' : '');
  button('new').disabled = !idleRequest || entries.length >= 7;
  button('new').title = entries.length >= 7 ? 'Close a tab before opening an eighth tab in this profile' : 'New tab';
  const canNavigate = idleRequest && tab?.pageAvailability === 'ready';
  const chrome = state?.tabChrome?.[0];
  button('back').disabled = !canNavigate || !chrome?.back;
  button('forward').disabled = !canNavigate || !chrome?.forward;
  button('reload').disabled = !canNavigate;
  address.disabled = tab ? !canNavigate : !idleRequest;

  const offersRecovery = !!tab && tab.pageAvailability !== 'ready';
  element('recovery').hidden = !offersRecovery;
  element('recovery-confirmation').hidden = !offersRecovery || recoveryTab !== tab?.tab;
  button('recover').disabled = button('recover-confirm').disabled = !idleRequest || !offersRecovery;
  // Reordering a surviving row can blur its button. Restore it only if the shell itself still has focus.
  if (hadFocus && document.hasFocus() && focus.isConnected && !focus.closest('[hidden]') &&
      document.activeElement === document.body && !focus.matches(':disabled')) focus.focus({ preventScroll: true });
  if (document.hasFocus() && ((hadFocus && (!focus.isConnected || focus.closest('[hidden]'))) ||
      (focusOwed && document.activeElement === document.body))) {
    // The control that had focus left the window. The selected tab's title takes focus, or New tab without a tab (BRW-D59).
    const next = tabList.querySelector<HTMLElement>('.tab[aria-current="page"]') ?? button('new');
    next.focus({ preventScroll: true });
    focusOwed = document.activeElement !== next;
  } else focusOwed = false;
}
button('new').onclick = () => { void send({ method: 'new_tab', params: {} }); };
let profileRefresh: ReturnType<typeof setTimeout> | undefined;
window.addEventListener('focus', () => {
  clearTimeout(profileRefresh);
  profileRefresh = setTimeout(() => { if (document.hasFocus()) void profileAction({ method: 'list' }); }, 600);
});
for (const method of ['back', 'forward', 'reload'] as const) {
  button(method).onclick = () => { void send({ method, params: { tab: selected } }); };
}
button('recover').onclick = () => { recoveryTab = selected; render(); button('recover-cancel').focus(); };
button('recover-confirm').onclick = () => {
  if (!recoveryTab || recoveryTab !== selected) return;
  recoveryTab = ''; void send({ method: 'recover', params: { tab: selected } });
};
button('recover-cancel').onclick = () => { recoveryTab = ''; render(); button('recover').focus(); };
element<HTMLFormElement>('navigate').onsubmit = event => {
  event.preventDefault();
  const draft = address.value.trim();
  if (!draft || address.disabled) return;
  const url = /^[a-z][a-z0-9+.-]*:/i.test(draft) ? draft : 'https://' + draft;
  void send(selected ? { method: 'user_navigate', params: { tab: selected, url } } : { method: 'new_tab', params: { url } });
};
api.subscribe(value => accept(value));
render(); void resync();
