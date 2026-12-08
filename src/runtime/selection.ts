import { isAbsolute, resolve, dirname, basename, join, sep } from 'node:path';
import { userInfo } from 'node:os';
import { closeSync, constants, fstatSync, lstatSync, openSync, readSync, realpathSync, type Stats } from 'node:fs';
import { validator } from '../contracts/schema.js';
import { unavailable } from '../contracts/errors.js';
import { parseStrictJson } from '../profiles/strict-json.js';
import installation from './installation-paths.json' with { type: 'json' };

/** ARC-5.15: Builds signed before ARC-5.12 recorded the retired places in their
 * signed policy and in digest-bound exit history, which must stay as written.
 * Only while the installer's relocation record proves that the retired support
 * folder is the installed one, renamed, does a recorded retired Build root name
 * the moved installed layout. Returns the moved root and guard, or undefined
 * without any filesystem access for every other path. */
export function relocatedBuild(build: string, recordedRoot: string):
  { readonly retiredGuard: string; readonly buildRoot: string; readonly guard: string } | undefined {
  const home = userInfo().homedir, from = `${home}/.local/lib/sylvan-stack/arbol-browser`;
  const to = join(home, ...installation.application), applications = `${home}/Applications/Arbol Browser`;
  if (!validator('browser.Build')(build) || recordedRoot !== `${applications}/.mounted/arbol-browser/${build}`) return undefined;
  // The account home must be canonical, as native physicalAccountHome requires.
  try { if (!isAbsolute(home) || realpathSync(home) !== home) return undefined; } catch { return undefined; }
  const owned = (stat: Stats, mode: number) => stat.uid === process.geteuid?.() && (stat.mode & 0o7777) === mode;
  const shape = (value: unknown, names: string[]): value is Record<string, any> => !!value && typeof value === 'object' &&
    !Array.isArray(value) && Object.keys(value).sort().join(',') === [...names].sort().join(',');
  const digest = (value: unknown) => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
  try {
    const path = join(to, 'relocation.json'), fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    let bytes: Buffer;
    try {
      const held = fstatSync(fd), named = lstatSync(path);
      if (!held.isFile() || !owned(held, 0o600) || held.nlink !== 1 || held.size < 2 || held.size > 16384 ||
          held.dev !== named.dev || held.ino !== named.ino) return undefined;
      bytes = Buffer.alloc(held.size);
      if (readSync(fd, bytes, 0, held.size, 0) !== held.size) return undefined;
    } finally { closeSync(fd); }
    if (bytes.indexOf(0x0a) !== bytes.length - 1) return undefined;
    const record = parseStrictJson(bytes, 16384) as Record<string, any>, { from: was, predecessor } = record ?? {};
    const support = lstatSync(to), selected = predecessor?.selection?.build;
    if (!shape(record, ['format', 'kind', 'from', 'to', 'predecessor']) || record.format !== 1 ||
        record.kind !== 'browser-installation-relocation' || !shape(record.to, ['support']) || record.to.support !== to ||
        !shape(was, ['support', 'identity', 'buildRoot', 'executable', 'alias', 'applications']) || was.support !== from ||
        was.executable !== `${applications}/bin/arbol-browser` || was.alias !== `${home}/.local/bin/arbol-browser` ||
        was.applications !== applications || !shape(predecessor, ['selection', 'receipt', 'receiptSha256', 'profileFormat']) ||
        ![1, 2].includes(predecessor.profileFormat) || !digest(predecessor.receiptSha256) ||
        !shape(predecessor.selection, ['format', 'build', 'imageSha256']) || predecessor.selection.format !== 1 ||
        !validator('browser.Build')(selected) || was.buildRoot !== `Applications/Arbol Browser/.mounted/arbol-browser/${selected}` ||
        predecessor.receipt?.build !== selected || predecessor.receipt?.imageSha256 !== predecessor.selection.imageSha256 ||
        !digest(predecessor.receipt?.launcherSha256) || !shape(was.identity, ['device', 'inode', 'uid', 'mode']) ||
        !support.isDirectory() || was.identity.device !== String(support.dev) || was.identity.inode !== String(support.ino) ||
        was.identity.uid !== support.uid || was.identity.mode !== (support.mode & 0o7777) || !owned(support, 0o700)) return undefined;
    // Only a Build the moved installation holds a release receipt for.
    const receipt = lstatSync(join(to, 'releases', `${build}.json`));
    if (!receipt.isFile() || !owned(receipt, 0o600) || receipt.nlink !== 1) return undefined;
  } catch { return undefined; }
  return Object.freeze({ retiredGuard: `${from}/uses/${build}`,
    buildRoot: join(home, ...installation.stableBuilds, build), guard: join(home, ...installation.stableUses, build) });
}

export interface BuildSelection {
  readonly build: string; readonly explicit: boolean;
  readonly directory: string; readonly guard: string;
}
/** Paths describe the package and its guard. Signature and image proof remain separate. */
export interface PackagedLayout {
  readonly build: string; readonly buildRoot: string; readonly bundle: string;
  readonly guard: string; readonly scope: 'isolated' | 'installed';
  readonly payload: string; readonly launcher: string; readonly engine: string;
  readonly bootstrap: string;
  readonly cliEntry: string; readonly hostEntry: string;
}
/** Tool contract 1 belongs to the installed production Builds up to 5e, the last
 * Build before contract 2. The number only selects the reader of a package as
 * predecessor evidence; its signature, image and digests are what prove it.
 * The same rule as contractOneBuild and claimContract in attempt.hpp. */
export function contractOneBuild(layout: Pick<PackagedLayout, 'build' | 'scope'>): boolean {
  return layout.scope === 'installed' && validator('browser.Build')(layout.build) && parseInt(layout.build, 16) <= 0x5e;
}
export function buildLocation(build: string, buildRoot: string): Pick<PackagedLayout, 'guard' | 'scope'> | undefined {
  if (!validator('browser.Build')(build) || !isAbsolute(buildRoot) || resolve(buildRoot) !== buildRoot ||
      basename(buildRoot) !== build || basename(dirname(buildRoot)) !== 'arbol-browser') return undefined;
  const component = dirname(buildRoot);
  if (component.endsWith(sep + join(...installation.stableBuilds))) {
    const home = userInfo().homedir;
    if (component !== join(home, ...installation.stableBuilds)) return undefined;
    return { scope: 'installed', guard: join(home, ...installation.stableUses, build) };
  }
  return { scope: 'isolated', guard: join(component, '.uses', build) };
}
export function packagedLayout(build: string, payload: string): PackagedLayout {
  if (!validator('browser.Build')(build) || !isAbsolute(payload) || resolve(payload) !== payload ||
      basename(payload) !== 'browser' || basename(dirname(payload)) !== 'Resources' ||
      basename(dirname(dirname(payload))) !== 'Contents') throw unavailable('browser');
  const bundle = dirname(dirname(dirname(payload))), parent = dirname(bundle);
  const buildRoot = basename(parent) === 'app' ? dirname(parent) : parent;
  const location = buildLocation(build, buildRoot);
  if (basename(bundle) !== 'ArbolBrowser.app' || !location ||
      (location.scope === 'installed' && basename(parent) !== 'app')) throw unavailable('browser');
  return Object.freeze({ build, buildRoot, bundle, payload, ...location,
    launcher: join(payload, 'native/host-launch'),
    bootstrap: join(bundle, 'Contents/MacOS/arbol-browser-native'),
    engine: join(payload, 'runtime/Electron.app/Contents/MacOS/Electron'),
    cliEntry: join(payload, 'lib/cli/main.mjs'), hostEntry: join(payload, 'lib/host/main.mjs') });
}
/** The immutable starter exists even before a bootstrap has claimed a launch.
 * Later actor paths must agree; none may select a different package layout. */
export function claimedLayout(attempt: {
  readonly build: string; readonly buildRoot: string; readonly buildGuard: string;
  readonly starter: { readonly executable: string };
  readonly bootstrap: { readonly executable: string } | null;
  readonly engine: { readonly executable: string } | null;
}): PackagedLayout {
  const suffix = '/runtime/Electron.app/Contents/MacOS/Electron';
  if (!attempt.starter.executable.endsWith(suffix)) throw unavailable('browser');
  // A relocated record keeps its retired strings; the layout is the moved one.
  const found = relocatedBuild(attempt.build, attempt.buildRoot);
  const moved = found && attempt.buildGuard === found.retiredGuard ? found : undefined;
  const place = (path: string) => moved && path.startsWith(`${attempt.buildRoot}/`)
    ? moved.buildRoot + path.slice(attempt.buildRoot.length) : path;
  const starter = place(attempt.starter.executable);
  const layout = selectedLayout({ build: attempt.build, directory: moved?.buildRoot ?? attempt.buildRoot,
    guard: moved?.guard ?? attempt.buildGuard, explicit: true }, starter.slice(0, -suffix.length));
  if (starter !== layout.engine ||
      (attempt.bootstrap !== null && place(attempt.bootstrap.executable) !== layout.bootstrap) ||
      (attempt.engine !== null && place(attempt.engine.executable) !== layout.engine)) throw unavailable('browser');
  return layout;
}
export function selectedLayout(selection: BuildSelection, payload: string): PackagedLayout {
  const layout = packagedLayout(selection.build, payload);
  if (selection.directory !== layout.buildRoot ||
      selection.guard !== layout.guard) throw unavailable('browser');
  return layout;
}
/** The physical CLI lives below Contents/Resources/browser, not at Build root.
 * A launcher hint can neither relocate that payload nor select its older base. */
export function consumePackagedSelection(build: string, payload: string,
  environment: NodeJS.ProcessEnv = process.env): BuildSelection {
  const layout = packagedLayout(build, payload);
  const selection = consumeSelection(build, layout.buildRoot, environment);
  selectedLayout(selection, payload); return selection;
}
/** Private launcher input is a selection hint, never signature/native authority.
 * Consume once and erase before spawning anything. Direct isolated candidates
 * have no launcher context and cannot acquire a production Build-use lease. */
export function consumeSelection(packagedBuild: string, directory: string,
  environment: NodeJS.ProcessEnv = process.env): BuildSelection {
  const raw = environment.ARBOL_BROWSER_SELECTION;
  delete environment.ARBOL_BROWSER_SELECTION;
  if (!validator('browser.Build')(packagedBuild)) throw unavailable('browser');
  if (raw === undefined) return Object.freeze({ build: packagedBuild, explicit: false, directory, guard: '' });
  try {
    if (Buffer.byteLength(raw) > 16384) throw new Error();
    const value = JSON.parse(raw);
    if (!value || Object.keys(value).sort().join(',') !== 'build,directory,explicit,format,guard' ||
        value.format !== 1 || value.build !== packagedBuild || typeof value.explicit !== 'boolean' ||
        typeof value.directory !== 'string' || !isAbsolute(value.directory) || resolve(value.directory) !== directory ||
        typeof value.guard !== 'string' || !isAbsolute(value.guard) || resolve(value.guard) !== value.guard ||
        value.guard !== buildLocation(packagedBuild, directory)?.guard) throw new Error();
    return Object.freeze({ build: packagedBuild, explicit: value.explicit, directory, guard: value.guard });
  } catch { throw unavailable('browser'); }
}
export function expectedBuild(selection: BuildSelection): { expectedBuild?: string } {
  return selection.explicit ? { expectedBuild: selection.build } : {};
}
