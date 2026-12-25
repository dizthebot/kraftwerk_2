// Global UI state: one small store with subscriptions (useStore picks a
// slice and re-renders when it changes).

import { useSyncExternalStore } from 'react';
import {
  api, big, hex, type FunctionExtent, type FunctionRow, type LiftOptions,
  type LiftResult, type SessionInfo, type AgentConfig, type Summary, type AnalysisStatus, type NamingStatus,
  type CveResult, type LiftAllStatus, type DiscoveryOptions, type DiscoveryStatus, type Features,
  type ModelsStatus, type OssIdentifyResult } from './api';
import { demangledOf } from './demangle';
import { loadDexSession, refreshDexAnnotations } from './components/DexPanes';
import { loadJsSession, refreshJsView } from './components/JsPanes';
import { loadWasmSession } from './components/WasmPanes';
import { loadModelSession } from './components/ModelPanes';

export type ThemeName =
  | 'dark' | 'light' | 'solarized-dark' | 'solarized-light' | 'nord' | 'monokai' | 'classic'
  | 'starfield' | 'cyberpunk' | 'softice' | 'lcars';

export const THEMES: { id: ThemeName; label: string }[] = [
  { id: 'dark', label: 'Dark' },
  { id: 'light', label: 'Light' },
  { id: 'solarized-dark', label: 'Solarized dark' },
  { id: 'solarized-light', label: 'Solarized light' },
  { id: 'nord', label: 'Nord' },
  { id: 'monokai', label: 'Monokai' },
  { id: 'classic', label: 'Classic light' },
  { id: 'starfield', label: 'Starfield' },
  { id: 'cyberpunk', label: 'Cyberpunk' },
  { id: 'softice', label: 'SoftICE' },
  { id: 'lcars', label: 'LCARS' },
];

export interface UiSettings {
  /** Empty string = theme default. */
  codeFont: string;
  codeFontSize: number;
  /** Empty string = theme default. */
  uiFont: string;
  uiFontSize: number;
}

export const DEFAULT_UI_SETTINGS: UiSettings = {
  codeFont: '',
  codeFontSize: 12.5,
  uiFont: '',
  uiFontSize: 13,
};

function loadUiSettings(): UiSettings {
  try {
    const raw = localStorage.getItem('kw.settings');
    if (raw) {
      const p = JSON.parse(raw);
      return {
        codeFont: typeof p.codeFont === 'string' ? p.codeFont : '',
        codeFontSize: typeof p.codeFontSize === 'number' && p.codeFontSize >= 8 && p.codeFontSize <= 32 ? p.codeFontSize : DEFAULT_UI_SETTINGS.codeFontSize,
        uiFont: typeof p.uiFont === 'string' ? p.uiFont : '',
        uiFontSize: typeof p.uiFontSize === 'number' && p.uiFontSize >= 9 && p.uiFontSize <= 24 ? p.uiFontSize : DEFAULT_UI_SETTINGS.uiFontSize,
      };
    }
  } catch { /* ignore */ }
  return { ...DEFAULT_UI_SETTINGS };
}

function writeUiSettingsCss(s: UiSettings) {
  const root = document.documentElement.style;
  if (s.codeFont.trim()) root.setProperty('--font-mono', s.codeFont.trim());
  else root.removeProperty('--font-mono');
  if (s.uiFont.trim()) root.setProperty('--font-ui', s.uiFont.trim());
  else root.removeProperty('--font-ui');
  root.setProperty('--font-size-code', `${s.codeFontSize}px`);
  root.setProperty('--font-size-ui', `${s.uiFontSize}px`);
}

export interface ChatMessage {
  role: 'user' | 'assistant' | 'tool' | 'system';
  content: string;
  tool_calls?: { id: string; type: 'function'; function: { name: string; arguments: string } }[];
  tool_call_id?: string;
  name?: string;
}

/** What the agent pane shows: chat history plus tool cards and live text. */
export interface AgentItem {
  kind: 'user' | 'assistant' | 'tool' | 'error' | 'reasoning' | 'stepCap';
  text: string;
  tool?: { id: string; name: string; args: string; result?: string; chars?: number; seconds?: number };
}

export interface LiftState {
  key: string;
  addr: bigint;
  job?: string;
  running: boolean;
  elapsed: number;
  phase?: string;
  result?: LiftResult;
  error?: string;
  /** The options the result was lifted with. */
  options?: LiftOptions;
}

/** A CVE marker at one instruction: which side of the fix its evidence is
 *  ("fix": the fix is there, "vulnerable": the code the fix removes, "site":
 *  the function the fix changes), what it is, and the hunk (diff). */
export interface CveMarkAt { side: 'fix' | 'vulnerable' | 'site'; what: string; hunk: number }

/** Shows a CVE check's evidence in the listing, graph and code views. */
export function setCveResult(r: CveResult | null) {
  const marks = new Map<bigint, CveMarkAt[]>();
  r?.hunks.forEach((h, hunk) =>
    h.candidates.forEach((c) =>
      (c.marks ?? []).forEach((m) => {
        const a = big(m.addr);
        const list = marks.get(a) ?? [];
        if (!list.some((x) => x.side === m.side && x.what === m.what))
          list.push({ side: m.side as CveMarkAt['side'], what: m.what, hunk });
        marks.set(a, list);
      })));
  setState({ cve: r, cveMarks: marks, cveDiff: null, cveError: '' });
}

/** Runs a CVE check (deep link ?cve=ID, or ?cve_advisory=FILE.json
 *  [&cve_patch=FILE.patch]) and shows it like the CVE pane does. */
export async function runCveCheck(body: { id?: string; advisory_file?: string; patch_file?: string }) {
  setState({ cveBusy: true, cveError: '' });
  try {
    setCveResult(await api.cve(body));
  } catch (e: any) {
    setState({ cveError: String(e.message ?? e) });
  } finally {
    setState({ cveBusy: false });
  }
}

export interface State {
  session: SessionInfo | null;
  functions: FunctionRow[];
  names: Map<bigint, string>;
  comments: Map<bigint, string>;
  annotationsVersion: number;
  cursor: bigint | null;
  cursorLen: number;
  func: FunctionExtent | null;
  history: bigint[];
  future: bigint[];
  liftOptions: LiftOptions;
  lift: LiftState | null;
  outputTab: 'c' | 'mach' | 'llvm' | 'llvmOpt' | 'asm' | 'diag' | 'lean';
  /** Functions marked in the functions pane (Ctrl/Shift-click), by address. */
  selectedFunctions: Set<string>;
  theme: ThemeName;
  uiSettings: UiSettings;
  /** Show C++ names demangled in every view (remembered per browser). */
  demangle: boolean;
  /** The last CVE check (CVE pane), its evidence by instruction address and
   *  the diff pop-up a marker opened. */
  cve: CveResult | null;
  cveMarks: Map<bigint, CveMarkAt[]>;
  cveDiff: { hunk: number; addr: string; x: number; y: number; marks: CveMarkAt[] } | null;
  cveBusy: boolean;
  cveError: string;
  agent: AgentConfig | null;
  /** The server's Kraftwerk version. */
  version: string;
  /** What this build of the server can do. */
  features: Features;
  chat: ChatMessage[];
  agentItems: AgentItem[];
  agentBusy: boolean;
  status: string;
  /** Opening a binary: what the loading box says (null: hidden). */
  loading: string | null;
  xrefsFor: bigint | null;
  /** The entry the Types pane shows (set by other panes to open one). */
  typeFocus: { kind: 'func' | 'type' | 'consts'; name: string } | null;
  /** The type library box shown for a function name under the mouse. */
  typeHover: { name: string; x: number; y: number } | null;
  /** Import slots by address ("KERNEL32.dll!CreateFileW"), for names. */
  importNames: Map<bigint, string>;
  summaries: Map<string, Summary>;
  analysis: AnalysisStatus | null;
  discovery: DiscoveryStatus | null;
  liftAll: LiftAllStatus | null;
  naming: NamingStatus | null;
  modelsStatus: ModelsStatus | null;
  ossReport: OssIdentifyResult | null;
  dialog: null | { kind: 'open' | 'goto' | 'rename' | 'comment' | 'loader' | 'memoryDump' | 'agentSettings' | 'models' | 'settings' | 'nameAll' | 'nameAllDex' | 'renameVar' | 'setType' | 'userTypes' | 'debugInfo' | 'discover'; addr?: bigint; word?: string; tab?: 'llm' | 'embed' | 'agent' | 'presets' };
  /** Bumped when the user types change (the Types pane searches again). */
  typesVersion: number;
}

const savedTheme = (() => {
  try {
    const raw = localStorage.getItem('kw.theme');
    return THEMES.some((t) => t.id === raw) ? (raw as ThemeName) : 'starfield';
  } catch { return 'starfield'; }
})();
const savedLiftOptions = (() => {
  try {
    const s = localStorage.getItem('kw.liftOptions');
    // Lean verification is expensive: never carried over from an earlier
    // session (older versions saved it).
    if (s) return { ...(JSON.parse(s) as LiftOptions), lean: false };
  } catch { /* ignore */ }
  return null;
})();

const savedDemangle = (() => {
  try { return localStorage.getItem('kw.functions.demangle') === '1'; } catch { return false; }
})();

let state: State = {
  session: null,
  functions: [],
  names: new Map(),
  comments: new Map(),
  annotationsVersion: 0,
  cursor: null,
  cursorLen: 1,
  func: null,
  history: [],
  future: [],
  liftOptions: savedLiftOptions ?? { abi: '', resolve: true, mba: false, optimize: true, optLevel: 2, returns: 'rax', calleeArity: true, snapshot: false },
  lift: null,
  outputTab: 'c',
  selectedFunctions: new Set(),
  theme: savedTheme,
  uiSettings: loadUiSettings(),
  demangle: savedDemangle,
  cve: null,
  cveMarks: new Map(),
  cveDiff: null,
  cveBusy: false,
  cveError: '',
  agent: null,
  version: '',
  features: { emulation: true, app: false },
  chat: [],
  agentItems: [],
  agentBusy: false,
  status: '',
  loading: null,
  xrefsFor: null,
  typeFocus: null,
  typeHover: null,
  importNames: new Map(),
  summaries: new Map(),
  analysis: null,
  discovery: null,
  liftAll: null,
  naming: null,
  modelsStatus: null,
  ossReport: null,
  dialog: null,
  typesVersion: 0,
};

const listeners = new Set<() => void>();

export function getState() { return state; }

export function setState(patch: Partial<State> | ((s: State) => Partial<State>)) {
  const p = typeof patch === 'function' ? patch(state) : patch;
  state = { ...state, ...p };
  listeners.forEach((l) => l());
}

export async function refreshModelsStatus(refreshGpus = false): Promise<ModelsStatus | null> {
  try {
    const ms = await api.modelsStatus(refreshGpus);
    setState({ modelsStatus: ms });
    return ms;
  } catch {
    return null;
  }
}

export function useStore<T>(sel: (s: State) => T): T {
  return useSyncExternalStore(
    (cb) => { listeners.add(cb); return () => listeners.delete(cb); },
    () => sel(state),
  );
}

export function setStatus(status: string) { setState({ status }); }

//===----------------------------------------------------------------------===//
// Actions
//===----------------------------------------------------------------------===//

export function applyTheme(t: ThemeName) {
  document.documentElement.dataset.theme = t;
  try { localStorage.setItem('kw.theme', t); } catch { /* ignore */ }
  setState({ theme: t });
}

export function applyUiSettings(patch: Partial<UiSettings>) {
  const uiSettings: UiSettings = { ...state.uiSettings, ...patch };
  writeUiSettingsCss(uiSettings);
  try { localStorage.setItem('kw.settings', JSON.stringify(uiSettings)); } catch { /* ignore */ }
  setState({ uiSettings });
}

writeUiSettingsCss(state.uiSettings);

export function setLiftOptions(o: Partial<LiftOptions>) {
  const liftOptions = { ...state.liftOptions, ...o };
  try { localStorage.setItem('kw.liftOptions', JSON.stringify({ ...liftOptions, lean: false })); } catch { /* ignore */ }
  setState({ liftOptions });
}

export async function loadSession(session: SessionInfo | null) {
  setState({
    session, functions: [], selectedFunctions: new Set(), cursor: null, func: null, history: [], future: [],
    lift: null, chat: [], agentItems: [], xrefsFor: null, importNames: new Map(),
    cve: null, cveMarks: new Map(), cveDiff: null, ossReport: null,
  });
  if (!session) return;
  try { localStorage.setItem('kw.lastFile', session.path); } catch { /* private mode */ }
  // Lift options are remembered across binaries: an ABI of the other
  // architecture falls back to none.
  if (session.kind === 'model') {
    await loadModelSession(session.name);
    try {
      const saved = await api.getExtra('agent');
      if (saved && Array.isArray(saved.chat)) setState({ chat: saved.chat, agentItems: saved.items ?? [] });
    } catch { /* none */ }
    return;
  }
  if (session.kind === 'wasm') {
    await loadWasmSession(session.name);
    try {
      const saved = await api.getExtra('agent');
      if (saved && Array.isArray(saved.chat)) setState({ chat: saved.chat, agentItems: saved.items ?? [] });
    } catch { /* none */ }
    return;
  }
  if (session.kind === 'js') {
    await loadJsSession(session.name);
    try {
      const saved = await api.getExtra('agent');
      if (saved && Array.isArray(saved.chat)) setState({ chat: saved.chat, agentItems: saved.items ?? [] });
    } catch { /* none */ }
    return;
  }
  const isRv64 = (a?: string) => a === 'lp64d' || a === 'lp64';
  const isRv32 = (a?: string) => a === 'ilp32d' || a === 'ilp32';
  if (session.kind !== 'dex' && state.liftOptions.abi &&
      ((state.liftOptions.abi === 'aapcs64') !== (session.abi === 'aapcs64') ||
       (state.liftOptions.abi === 'ebpf') !== (session.abi === 'ebpf') ||
       isRv64(state.liftOptions.abi) !== isRv64(session.abi) ||
       isRv32(state.liftOptions.abi) !== isRv32(session.abi)))
    setLiftOptions({ abi: '' });
  if (session.kind === 'dex') {
    await loadDexSession(session.name, session.format);
    const unit = session.format === 'JAR' ? 'JAR' : session.format === 'CLASS' ? 'class file' : `${session.dexFiles} DEX file(s)`;
    setStatus(`${session.name}: ${session.classes} classes, ${session.methods} methods in ${unit}`);
    // The agent conversation is saved in the project database like a binary's.
    try {
      const saved = await api.getExtra('agent');
      if (saved && Array.isArray(saved.chat)) setState({ chat: saved.chat, agentItems: saved.items ?? [] });
    } catch { /* none */ }
    return;
  }
  // The binary decides the calling convention: win64 for PE, aapcs64 for
  // AArch64, lp64d/lp64 (ilp32d/ilp32) for RV64 (RV32), sysv for other ELF
  // and x86-64 Mach-O (the toolbar can still change it for this session).
  if (state.liftOptions.abi !== session.abi) setLiftOptions({ abi: session.abi });
  if (session.snapshot && !state.liftOptions.snapshot) setLiftOptions({ snapshot: true });
  setStatus(`Loading ${session.name}…`);
  setState({ loading: `Loading ${session.name}…` });
  // The disassembly shows at once (the listing does not wait for the
  // function list); the list and names follow.
  const listed = Promise.all([api.functions(), refreshAnnotations(), refreshSummaries()]);
  let start: bigint | null = null;
  try {
    const last = await api.getExtra('cursor');
    if (typeof last === 'string') start = big(last);
  } catch { /* ignore */ }
  if (start === null && big(session.entry) !== 0n) start = big(session.entry);
  if (start !== null) navigate(start, false);
  let functions: Awaited<typeof listed>[0];
  try {
    setState({ loading: `Loading ${session.name}: reading the functions…` });
    [functions] = await listed;
  } finally {
    if (getState().session === session) setState({ loading: null });
  }
  if (getState().session !== session) return; // another binary was opened meanwhile
  setState({ functions });
  if (start === null && functions.length) navigate(big(functions[0].addr), false);
  setStatus(`${session.name}: ${functions.length} functions` +
            (session.notes?.length ? ` · ${session.notes.join(' · ')}` : ''));
  // A PE that names a PDB: ask once per project (Not now is kept).
  const dbg = session.debugInfo;
  if (dbg?.kind === 'pdb' && (dbg.state === 'available' || dbg.state === 'missing'))
    setState({ dialog: { kind: 'debugInfo' } });
  // The first open of a binary: offer function discovery (the answer is
  // kept in the project, extra "discovery").
  else {
    try {
      const d = await api.getExtra('discovery');
      if (d === null && getState().dialog === null) setState({ dialog: { kind: 'discover' } });
    } catch { /* ignore */ }
  }
  pollDiscovery(); // still running (page reloaded)
  // Restore the agent conversation for this binary.
  try {
    const saved = await api.getExtra('agent');
    if (saved && Array.isArray(saved.chat))
      setState({ chat: saved.chat, agentItems: saved.items ?? [] });
  } catch { /* ignore */ }
  pollLiftAll(); // a lift of all functions still running (page reloaded)
}

/** Names and comments from the server; true if a name changed (the shown
 *  lift was then reloaded). */
export async function refreshAnnotations(): Promise<boolean> {
  const a = await api.annotations();
  const names = new Map(Object.entries(a.names).map(([k, v]) => [big(k), v]));
  const old = state.names;
  const renamed = names.size !== old.size || [...names].some(([k, v]) => old.get(k) !== v);
  setState((s) => ({
    names,
    comments: new Map(Object.entries(a.comments).map(([k, v]) => [big(k), v])),
    annotationsVersion: s.annotationsVersion + 1,
  }));
  // Renames (the user's or the agent's) rewrite the lifts stored in the
  // project database: show the updated text (no new lift).
  if (renamed) {
    clearLiftCache();
    if (state.lift?.result) void liftCurrent(false);
  }
  return renamed;
}

export async function refreshFunctions() {
  setState({ functions: await api.functions() });
}

let saveCursorTimer: number | undefined;

/** Moves the cursor; `record` pushes the old position on the history;
 *  `show` brings the listing to the front on phones, unless the pane in
 *  front shows the place itself. */
export async function navigate(addr: bigint, record = true, show = record) {
  const s = state;
  if (show) revealPane('disasm', ['graph', 'hex']);
  if (record && s.cursor !== null && s.cursor !== addr)
    setState({ history: [...s.history.slice(-200), s.cursor], future: [] });
  const f = state.func;
  // Inside: one of its instructions (its end is the highest one reached;
  // a far tail jump makes that range span megabytes of other code).
  const inside = f && addr >= big(f.addr) && addr < big(f.end) && f.instructions.includes(hex(addr));
  // Outside the shown function: forget it at once, so F5 lifts the new
  // place (not the old function) while the server looks the new one up.
  setState(inside ? { cursor: addr } : { cursor: addr, func: null });
  window.clearTimeout(saveCursorTimer);
  saveCursorTimer = window.setTimeout(() => { api.setExtra('cursor', hex(addr)).catch(() => {}); }, 1000);
  if (!inside) {
    try {
      const func = await api.functionAt(addr);
      if (state.cursor === addr) setState({ func });
    } catch { /* ignore */ }
  }
}

/** Set by the app: brings a pane to the front (re-adding it if closed). */
let paneFocus: (id: string) => void = () => {};
export function setPaneFocus(f: (id: string) => void) { paneFocus = f; }

/** Phones show one pane at a time: brings the pane with the result of what
 *  the user did to the front (phone.tsx), unless one of `unless` is there.
 *  Does nothing on the desktop, where the panes are side by side. */
let paneReveal: (id: string, unless?: string[]) => void = () => {};
export function setPaneReveal(f: (id: string, unless?: string[]) => void) { paneReveal = f; }
export function revealPane(id: string, unless?: string[]) { paneReveal(id, unless); }

/** The mapped segment that contains `a`, if any. */
export function segmentOf(a: bigint) {
  for (const sg of state.session?.segments ?? []) {
    const start = big(sg.addr);
    if (a >= start && a < start + BigInt(sg.size)) return sg;
  }
  return undefined;
}

/** A known name for exactly `a` (user name or function symbol), else null. */
export function knownName(a: bigint): string | null {
  const n = state.names.get(a);
  if (n) return n;
  const h = hex(a);
  return state.functions.find((f) => f.addr === h)?.name ?? null;
}

/** Follows an address operand: moves the cursor and shows the disassembly view for
 *  code (an executable section) or the hex view for data. */
export function followAddress(a: bigint) {
  const sg = segmentOf(a);
  navigate(a);
  paneFocus(sg && !sg.exec ? 'hex' : 'disasm');
}

/** Navigates to a function and shows its lift (cached result, or a new lift
 *  with the toolbar options, superseding one still running for another
 *  function). Used by the function list. */
export async function openFunction(addr: bigint) {
  const moved = navigate(addr, true, false);
  revealPane('output');
  await moved;
  showLiftAt(addr, true);
}

let walkTimer: number | undefined;
let walking = false;

/** A step through the function list (arrow keys): moves at once, shows the
 *  lift once the keys rest (holding a key starts no lift per function);
 *  one history entry per walk (Esc goes back to where it started). */
export async function walkToFunction(addr: bigint) {
  const record = !walking;
  walking = true;
  window.clearTimeout(walkTimer);
  walkTimer = window.setTimeout(() => { walking = false; showLiftAt(addr, true); }, 300);
  await navigate(addr, record, false);
}

/** After a move to `addr`: the lift of its function (cached, running or
 *  new), unless the user moved on meanwhile; `any`: also where no function
 *  is known (lift at addr). */
function showLiftAt(addr: bigint, any = false) {
  if (state.cursor !== addr) return;
  const f = state.func;
  if (!f && !any) return; // data: only the cursor moves
  const target = f ? big(f.addr) : addr;
  if (state.lift && state.lift.addr === target && (state.lift.running || state.lift.result)) return;
  liftCurrent();
}

/** Go to (g): moves the cursor and, inside a function, shows that
 *  function's lift like the function list does (data only moves). */
export async function goTo(addr: bigint) {
  const moved = navigate(addr, true, false);
  revealPane('disasm', ['graph', 'hex', 'output']);
  await moved;
  showLiftAt(addr);
}

export function setCursorLen(n: number) { if (n !== state.cursorLen) setState({ cursorLen: n }); }

export function goBack() {
  const s = state;
  if (!s.history.length || s.cursor === null) return;
  const prev = s.history[s.history.length - 1];
  setState({ history: s.history.slice(0, -1), future: [s.cursor, ...s.future] });
  // Back (Esc) to another function shows its lift too.
  void navigate(prev, false).then(() => showLiftAt(prev));
}

export function goForward() {
  const s = state;
  if (!s.future.length || s.cursor === null) return;
  const next = s.future[0];
  setState({ future: s.future.slice(1), history: [...s.history, s.cursor] });
  void navigate(next, false).then(() => showLiftAt(next));
}

export function nameOf(addr: bigint): string | undefined {
  return state.names.get(addr);
}

const liftCache = new Map<string, LiftResult>();

function liftKey(addr: bigint, o: LiftOptions) {
  // (Another loader run or dump: another image, also for lifts still running.)
  return `${state.session?.state ?? ''}|${hex(addr)}|${o.abi}|${o.resolve}|${o.mba}|${o.optimize}|${o.optLevel}|${o.returns ?? 'state'}|${o.calleeArity ?? true}|${o.devirtualize ? 'V' : ''}|${o.snapshot ? 'S' : ''}|${o.evalLoops === false ? 'noL' : ''}|${o.lean ? 'lean' : ''}|${state.session?.loader ? 'L' : ''}`;
}

export function clearLiftCache() { liftCache.clear(); }

/** Lifts the function at the cursor (F5). */
// Lifts run as server jobs in the background: switching to another
// function leaves them running; coming back attaches to the running job
// (or shows the stored result). Key -> running job id.
const runningJobs = new Map<string, string>();

export async function liftCurrent(force = false) {
  const s = state;
  const addr = s.func ? big(s.func.addr) : s.cursor;
  if (addr === null) return;
  const key = liftKey(addr, s.liftOptions);
  const options = { ...s.liftOptions };
  if (!force && liftCache.has(key)) {
    const cached = liftCache.get(key)!;
    const patch: Partial<State> = { lift: { key, addr, running: false, elapsed: 0, result: cached, options } };
    if (cached.ok && state.outputTab === 'diag') patch.outputTab = 'c';
    else if (!cached.ok) patch.outputTab = 'diag';
    setState(patch);
    return;
  }
  const running = runningJobs.get(key);
  if (!force && running) {
    setState({ lift: { key, addr, job: running, running: true, elapsed: 0 } });
    return;
  }
  setState({ lift: { key, addr, running: true, elapsed: 0 } });
  try {
    // F5 (force) lifts again instead of using the result stored in the
    // project database (the server joins a running job for the same lift).
    const { job } = await api.lift(addr, force ? { ...options, fresh: true } : options);
    runningJobs.set(key, job);
    setState((st) => ({ lift: st.lift && st.lift.key === key ? { ...st.lift, job } : st.lift }));
    void pollJob(key, addr, job, options);
  } catch (e: any) {
    setState({ lift: { key, addr, running: false, elapsed: 0, error: String(e.message ?? e) } });
  }
}

/** Tags the function at `addr` "lifted" in the function list (the server
 *  stored its lift; /api/functions says so from then on), and "mba" /
 *  "deobf" when the lift found or simplified MBA. */
function markLifted(addr: bigint, r?: LiftResult) {
  const a = hex(addr);
  const m = r?.mba;
  const done = m ? m.simplified + m.llvmSimplified + m.llvmOpaque : 0;
  const add = ['lifted'];
  if (m && (m.candidates > 0 || done > 0)) add.push('mba');
  if (done > 0) add.push('deobf');
  setState((st) => {
    const i = st.functions.findIndex((f) => f.addr === a);
    if (i < 0) return {};
    const tags = st.functions[i].tags ?? [];
    const missing = add.filter((t) => !tags.includes(t));
    if (missing.length === 0) return {};
    const functions = st.functions.slice();
    functions[i] = { ...functions[i], tags: [...tags, ...missing] };
    return { functions };
  });
}

/** Follows a lift job to its end, whatever function is shown meanwhile. */
async function pollJob(key: string, addr: bigint, job: string, options: LiftOptions) {
  try {
    for (;;) {
      await new Promise((r) => setTimeout(r, 300));
      const r = await api.job(job);
      if (r.done) {
        runningJobs.delete(key);
        if ((r as LiftResult).ok !== undefined) liftCache.set(key, r as LiftResult);
        if ((r as LiftResult).ok) markLifted(addr, r as LiftResult);
        if (state.lift?.key === key) {
          const ok = (r as LiftResult).ok;
          const patch: Partial<State> = { lift: { key, addr, job, running: false, elapsed: (r as LiftResult).seconds, result: r as LiftResult, options } };
          if (!ok) patch.outputTab = 'diag';
          else if (state.outputTab === 'diag') patch.outputTab = 'c';
          setState(patch);
        }
        refreshSummaries();
        return;
      }
      if (state.lift?.key === key)
        setState((st) => ({ lift: st.lift ? { ...st.lift, job, elapsed: r.elapsed, phase: r.phase } : st.lift }));
    }
  } catch (e: any) {
    runningJobs.delete(key);
    if (state.lift?.key === key)
      setState({ lift: { key, addr, running: false, elapsed: 0, error: String(e.message ?? e) } });
  }
}

/** Cancels the background lift job `job` (Jobs pane). */
export function cancelJob(job: string) {
  api.cancelJob(job).catch(() => {});
  for (const [k, j] of runningJobs) if (j === job) runningJobs.delete(k);
  if (state.lift?.job === job) setState((st) => ({ lift: st.lift ? { ...st.lift, running: false, error: 'cancelled' } : st.lift }));
}

export function cancelLift() {
  const l = state.lift;
  if (l?.running && l.job) cancelJob(l.job);
  else if (l) setState({ lift: { ...l, running: false, error: 'cancelled' } });
}

export async function rename(addr: bigint, name: string) {
  await api.annotate(addr, { name });
  await refreshAnnotations();
  await refreshFunctions();
  const f = state.func;
  if (f && big(f.addr) === addr) setState({ func: { ...f, name: name || f.name } });
}

/** Reloads the shown lift from the server (its stored result, with the
 *  current variable names), not lifting again. */
export function reloadLift() {
  clearLiftCache();
  if (state.lift) void liftCurrent();
}

/** Names a variable of the pseudo C lifted at `func` (the rename_variables
 *  tool, checked against the text shown); the tool's message on failure. */
export async function renameVariable(func: bigint, from: string, to: string): Promise<string | null> {
  const shown = state.lift?.result?.pseudoC?.text;
  // its line addresses: names are kept by where a variable is set
  const addrs = state.lift?.result?.pseudoC?.addrs;
  const out = await api.tool('rename_variables', { addr: hex(func), names: { [from]: to }, ...(shown ? { pseudo: shown, ...(addrs ? { addrs } : {}) } : {}) });
  if (!out.startsWith('renamed') || out.includes('not renamed:')) return out.replace(/^error:\s*/, '');
  reloadLift();
  return null;
}

/** After the user types changed: stored lifts are gone on the server,
 *  names may have changed (a prototype renames its function). */
export async function userTypesChanged() {
  setState({ typesVersion: state.typesVersion + 1 });
  await refreshAnnotations();
  await refreshFunctions();
  clearLiftCache();
  if (state.lift) void liftCurrent(true);
}

export async function comment(addr: bigint, text: string) {
  await api.annotate(addr, { comment: text });
  await refreshAnnotations();
}

export function setDemangle(on: boolean) {
  setState({ demangle: on });
  try { localStorage.setItem('kw.functions.demangle', on ? '1' : '0'); } catch { /* private mode */ }
}

/** `name` as shown: demangled when "demangle" is on and it is a C++ name. */
export function shownName(name: string): string;
export function shownName(name: string | undefined | null): string | undefined;
export function shownName(name: string | undefined | null): string | undefined {
  if (!name) return name ?? undefined;
  return (state.demangle && demangledOf(name)) || name;
}

export function displayName(addr: bigint): string {
  return state.names.get(addr) ?? state.functions.find((f) => big(f.addr) === addr)?.name ??
    (state.importNames.has(addr) ? '__imp_' + state.importNames.get(addr) : 'sub_' + addr.toString(16));
}

/** Abi the summaries are shown for: the lift option, else the format's. */
export function summaryAbi(): string {
  const s = state;
  return s.liftOptions.abi || s.session?.abi || 'win64';
}

export async function refreshSummaries() {
  try {
    const list = await api.summaries(summaryAbi());
    setState({ summaries: new Map(list.map((x) => [x.addr, x])) });
  } catch { /* ignore */ }
}

let analysisTimer: number | undefined;

/** Whole-binary analysis (parallel, bottom-up over the call graph). */
export async function startAnalysis(redo = false) {
  try {
    await api.analyze(summaryAbi(), redo, getState().liftOptions.snapshot);
  } catch (e: any) {
    setStatus(String(e.message ?? e));
  }
  pollAnalysis();
}

export function pollAnalysis() {
  window.clearTimeout(analysisTimer);
  api.analysis().then((a) => {
    setState({ analysis: a });
    if (a.running) {
      if ((a.done ?? 0) % 50 === 0) refreshSummaries();
      analysisTimer = window.setTimeout(pollAnalysis, 500);
    } else {
      refreshSummaries();
      if (a.phase) setStatus(`analysis ${a.phase}: ${a.done}/${a.total} functions in ${(a.seconds ?? 0).toFixed(1)}s, ${a.incomplete} incomplete, ${a.failed} failed`);
    }
  }).catch(() => {});
}

export function cancelAnalysis() { api.cancelAnalysis().catch(() => {}); }

let discoveryTimer: number | undefined;

/** Function discovery (lib/Service/FunctionDiscovery.cpp): every function's
 *  start and extent, in the background; the function list and the
 *  disassembly's function headers follow as it finishes. */
export async function startDiscovery(o: DiscoveryOptions) {
  try {
    await api.discover(o);
  } catch (e: any) {
    setStatus(String(e.message ?? e));
  }
  pollDiscovery();
}

export function pollDiscovery() {
  window.clearTimeout(discoveryTimer);
  api.discovery().then(async (d) => {
    const was = getState().discovery;
    setState({ discovery: d.phase ? d : null });
    if (d.running) {
      discoveryTimer = window.setTimeout(pollDiscovery, 300);
    } else if (was?.running) {
      await refreshFunctions();
      if (d.cancelled) { setStatus('Function discovery cancelled'); return; }
      const by = Object.entries(d.bySource ?? {}).sort((a, b) => b[1] - a[1]).map(([k, n]) => `${n} ${k}`).join(', ');
      setStatus(`Function discovery: ${d.found} functions in ${(d.seconds ?? 0).toFixed(2)}s (${by})` +
                (d.noReturn ? `, ${d.noReturn} never return` : ''));
    }
  }).catch(() => {});
}

export function cancelDiscovery() { api.cancelDiscovery().catch(() => {}); }

let liftAllTimer: number | undefined;
let liftAllRefreshed = 0;

/** Lifts every function with the toolbar's lift options (stored in the
 *  project database: the functions open without lifting again). */
export async function startLiftAll() {
  try {
    // Lean verification is per lift (it can take minutes per function).
    await api.liftAll({ ...getState().liftOptions, lean: false });
  } catch (e: any) {
    setStatus(String(e.message ?? e));
  }
  liftAllRefreshed = Date.now();
  pollLiftAll();
}

export function pollLiftAll() {
  window.clearTimeout(liftAllTimer);
  api.liftAllStatus().then((a) => {
    const was = getState().liftAll;
    setState({ liftAll: a.phase ? a : null });
    if (a.running) {
      // The lifted tags and signatures as they come.
      if (Date.now() - liftAllRefreshed > 3000) {
        liftAllRefreshed = Date.now();
        refreshFunctions();
        refreshSummaries();
      }
      liftAllTimer = window.setTimeout(pollLiftAll, 700);
    } else if (was?.running) {
      refreshFunctions();
      refreshSummaries();
      setStatus(`lift all ${a.phase}: ${a.done}/${a.total} functions in ${(a.seconds ?? 0).toFixed(1)}s` +
                (a.already ? `, ${a.already} were stored` : '') + (a.failed ? `, ${a.failed} failed` : ''));
    }
  }).catch(() => {});
}

export function cancelLiftAll() { api.cancelLiftAll().catch(() => {}); }

/** Progress of lifting all functions, 0-100, over both phases: the
 *  signatures and the lifts count against their sum (one run from 0 to
 *  100, not one per phase). */
export function liftAllPercent(a: LiftAllStatus): number {
  if (a.phase === 'done') return 100;
  const st = a.signaturesTotal ?? 0, sd = Math.min(a.signaturesDone ?? 0, st);
  const lt = a.total ?? 0;
  const ld = a.phase === 'signatures' ? 0 : Math.min(a.done ?? 0, lt);
  const t = st + lt;
  return t ? Math.min(100, Math.floor((100 * (sd + ld)) / t)) : 0;
}

/** "1/2 signatures" / "2/2 lifting", the phase of lifting all functions. */
export function liftAllPhase(a: LiftAllStatus): string {
  return a.phase === 'signatures' ? '1/2 signatures' : a.phase === 'lifting' ? '2/2 lifting' : a.phase ?? '';
}

/** Functions per second in the current phase and the seconds it still
 *  needs (stored lifts skipped in the lifting phase are not counted in the
 *  rate); null until there is enough to measure. */
export function liftAllRate(a: LiftAllStatus): { perSecond: number; left: number } | null {
  const secs = a.phaseSeconds ?? 0;
  if (!a.running || secs < 1) return null;
  const [done, total, skipped] = a.phase === 'signatures'
    ? [a.signaturesDone ?? 0, a.signaturesTotal ?? 0, 0]
    : [a.done ?? 0, a.total ?? 0, a.already ?? 0];
  const worked = done - skipped;
  if (worked <= 0) return null;
  const perSecond = worked / secs;
  return { perSecond, left: Math.max(0, total - done) / perSecond };
}

/** 75 -> "1 m 15 s". */
export function shortDuration(s: number): string {
  s = Math.round(s);
  if (s < 60) return `${s} s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m} m ${s % 60} s`;
  return `${Math.floor(m / 60)} h ${m % 60} m`;
}

/** Short argument column text: "2", "1+s2", "?" (not reliable). */
export function argText(s: Summary | undefined): string {
  if (!s) return '';
  const n = s.intArgs + s.fpArgs;
  return (s.complete ? '' : '?') + n + (s.stackArgs ? `+s${s.stackArgs}` : '');
}

let namingTimer: number | undefined;
let lastRenamed = -1;
let lastNamingDone = -1;
let namingListRefreshed = 0;
const namingSeen = new Set<string>();
const namingVarsSeen = new Set<string>();

/** Polls the agent's naming job; refreshes names and pseudo-C variables as they arrive. */
export function pollNaming(freshStart = false) {
  window.clearTimeout(namingTimer);
  if (freshStart) {
    lastRenamed = -1;
    lastNamingDone = -1;
    namingSeen.clear();
    namingVarsSeen.clear();
  }
  api.naming().then(async (n) => {
    setState({ naming: n });
    const native = !getState().session?.kind;
    let sawFreshName = false;
    let sawFreshVars = false;
    // Each result as it comes: its name goes into the function list and the
    // names at once (from the job's log), then the shown lift is reloaded.
    if (native && n.log) {
      const fresh = new Map<string, string>();
      for (const e of n.log) {
        if (!e.addr || e.skipped || e.error) continue;
        if (e.name && !e.kept) {
          const key = `${e.addr}=${e.name}`;
          if (!namingSeen.has(key)) {
            namingSeen.add(key);
            fresh.set(big(e.addr).toString(), e.name);
            sawFreshName = true;
          }
        }
        if ((e.variables ?? 0) > 0) {
          const vkey = `${e.addr}:${e.variables}`;
          if (!namingVarsSeen.has(vkey)) {
            namingVarsSeen.add(vkey);
            sawFreshVars = true;
          }
        }
      }
      if (fresh.size) {
        setState((st) => {
          const names = new Map(st.names);
          for (const [k, v] of fresh) names.set(BigInt(k), v);
          return {
            names,
            functions: st.functions.map((f) => {
              const v = fresh.get(big(f.addr).toString());
              return v ? { ...f, name: v, demangled: undefined } : f;
            }),
            annotationsVersion: st.annotationsVersion + 1,
          };
        });
      }
    }
    const changed = sawFreshName || sawFreshVars ||
      (n.renamed ?? 0) + (n.variables ?? 0) !== lastRenamed ||
      (n.done ?? 0) !== lastNamingDone;
    if (changed) {
      const varsChanged = sawFreshVars || sawFreshName || (n.variables ?? 0) + (n.renamed ?? 0) !== lastRenamed;
      lastRenamed = (n.renamed ?? 0) + (n.variables ?? 0);
      lastNamingDone = n.done ?? 0;
      if (getState().session?.kind === 'js') {
        await refreshJsView();
      } else if (getState().session?.kind === 'dex') {
        await refreshDexAnnotations();
      } else {
        // comments and the server's view of the names; the lift right away
        const reloaded = await refreshAnnotations();
        if (!reloaded && varsChanged) reloadLift(); // variables/names updated in the shown lift
        // the whole list (tags, sizes) and signatures less often
        if (!n.running || Date.now() - namingListRefreshed > 3000) {
          namingListRefreshed = Date.now();
          void refreshFunctions();
          void refreshSummaries();
        }
      }
    }
    if (n.running) namingTimer = window.setTimeout(() => pollNaming(false), 400);
    else if (n.phase) setStatus(`naming ${n.phase}: ${n.renamed} renamed${n.variables ? `, ${n.variables} variables named` : ''}, ${n.failed} failed, ${n.skipped} skipped of ${n.total}${n.error ? ' — ' + n.error : ''}`);
  }).catch(() => {});
}
