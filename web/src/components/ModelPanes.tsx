// Kraftwerk Studio for ML model files (pickles, PyTorch, NumPy, joblib,
// GGUF): Overview with every finding (a click jumps to its opcode, tensor,
// metadata key, template line or bytes), Pickle (opcodes, pseudo-Python,
// calls), GGUF Metadata, Tensors, Structure and Tokenizer, the chat Template
// with its lint, a Hex view, and the Agent. Nothing in the file is executed.

import { useEffect, useMemo, useRef, useState, useSyncExternalStore } from 'react';
import { DockviewReact, type DockviewApi, type DockviewReadyEvent } from 'dockview';
import { AgentPane } from './AgentPane';
import { CodeView, type TextMark } from './CodeView';
import { VirtualList, type VirtualListHandle } from './VirtualList';
import { jinjaLanguage, pickleLanguage, pythonLanguage } from '../lang/languages';

//===--- API ----------------------------------------------------------------===//

export type Verdict = 'allowed' | 'unknown' | 'dangerous';
export type Severity = 'info' | 'warning' | 'error';
export type Target =
  | { kind: 'hex'; offset: number }
  | { kind: 'pickle'; unit: number; offset: number }
  | { kind: 'tensor'; name: string }
  | { kind: 'metadata'; name: string }
  | { kind: 'template'; name: string; line: number; col: number };
export interface ModelFinding { offset: number; severity: Severity; message: string; target: Target }
export interface ModelPickleInfo {
  index: number; name: string; offsetNote: string; begin: number; end: number;
  protocol: number; ops: number; verdict: Verdict; readByLoader: boolean; complete: boolean;
}
export interface ModelOverview {
  name: string; path: string; format: string; size: number; verdict: Verdict; noCode: boolean;
  summary: string;
  info: { key: string; value: string }[];
  entries: { name: string; offset: number; dataOffset: number; size: number; compressedSize: number; method: number }[];
  pickles: ModelPickleInfo[];
  templates: { name: string; length: number; verdict: Verdict; findings: number; known: string }[];
  findings: ModelFinding[];
  weightsOnly?: boolean; weightsOnlyReject?: string;
  gguf?: { version: number; bigEndian: boolean; tensors: number; keys: number; architecture: string;
           alignment: number; dataStart: number; complete: boolean };
}
export interface ModelPickle {
  index: number; name: string; offsetNote: string; verdict: Verdict;
  disasm: string; offsets: number[]; python: string; calls: string;
  callees: { name: string; verdict: Verdict; why: string; calls: number; offsets: number[]; weightsOnly: boolean }[];
  findings: { offset: number; severity: Severity; message: string }[];
}
export interface GgufKey { key: string; offset: number; valueOffset: number; type: string; value: string }
export interface GgufTensorRow {
  name: string; dims: number[]; type: string; elements: number; bytes: number | null;
  offset: number; infoOffset: number; bpw: number | null;
}
export interface ChatTemplate {
  name: string; text: string; ast: string;
  lint: {
    verdict: Verdict; parsed: boolean; length: number; depth: number; sha256: string; known: string;
    findings: { line: number; col: number; severity: Severity; message: string }[];
    emitted: { line: number; conditional: boolean; text: string }[];
  };
}
export interface HexChunk { offset: number; size: number; hex: string }

async function call<T>(url: string): Promise<T> {
  const r = await fetch(url);
  const data = await r.json();
  if (!r.ok) throw new Error(data?.error ?? r.statusText);
  return data as T;
}

export const modelApi = {
  overview: () => call<ModelOverview>('/api/model/overview'),
  pickle: (unit: number) => call<ModelPickle>(`/api/model/pickle?unit=${unit}`),
  metadata: () => call<GgufKey[]>('/api/model/gguf/metadata'),
  tensors: () => call<GgufTensorRow[]>('/api/model/gguf/tensors'),
  text: (view: 'structure' | 'tokenizer') => call<{ text: string }>(`/api/model/gguf/${view}`),
  template: (name: string) => call<ChatTemplate>(`/api/model/template?name=${encodeURIComponent(name)}`),
  hex: (offset: number, len: number) => call<HexChunk>(`/api/model/hex?offset=${offset}&len=${len}`),
};

//===--- State --------------------------------------------------------------===//

type PickleTab = 'ops' | 'python' | 'calls';
type GgufTextTab = 'structure' | 'tokenizer';

interface ModelState {
  overview: ModelOverview | null;
  unit: number;
  pickle: ModelPickle | null;
  pickleTab: PickleTab;
  /** The opcode to show (file offset) and a sequence to re-scroll. */
  pickleFocus: { offset: number; seq: number } | null;
  metadata: GgufKey[];
  metaFocus: string;
  tensors: GgufTensorRow[];
  tensorFocus: string;
  ggufText: Record<GgufTextTab, string>;
  ggufTab: GgufTextTab;
  templateName: string;
  template: ChatTemplate | null;
  templateTab: 'text' | 'ast';
  templateFocus: { line: number; seq: number } | null;
  hexOffset: number;
  hexFocus: { offset: number; len: number } | null;
  hex: HexChunk | null;
  status: string;
  busy: boolean;
}

const initial: ModelState = {
  overview: null, unit: 0, pickle: null, pickleTab: 'ops', pickleFocus: null,
  metadata: [], metaFocus: '', tensors: [], tensorFocus: '',
  ggufText: { structure: '', tokenizer: '' }, ggufTab: 'structure',
  templateName: '', template: null, templateTab: 'text', templateFocus: null,
  hexOffset: 0, hexFocus: null, hex: null, status: '', busy: false,
};
let ms: ModelState = initial;
let seq = 0;
let dockApi: DockviewApi | null = null;

const listeners = new Set<() => void>();
function setMs(p: Partial<ModelState>) {
  ms = { ...ms, ...p };
  listeners.forEach((l) => l());
}
function useMs<T>(sel: (s: ModelState) => T): T {
  return useSyncExternalStore(
    (cb) => { listeners.add(cb); return () => listeners.delete(cb); },
    () => sel(ms),
  );
}

const HEX_WINDOW = 4096;
const hx = (n: number) => '0x' + n.toString(16);
const fmtBytes = (n: number) =>
  n >= 1 << 30 ? `${(n / (1 << 30)).toFixed(2)} GiB` : n >= 1 << 20 ? `${(n / (1 << 20)).toFixed(2)} MiB`
  : n >= 1024 ? `${(n / 1024).toFixed(1)} KiB` : `${n} B`;

function showPanel(id: string) {
  dockApi?.getPanel(id)?.api.setActive();
}

async function selectPickle(unit: number, focus?: number) {
  try {
    const pickle = ms.pickle?.index === unit ? ms.pickle : await modelApi.pickle(unit);
    setMs({ unit, pickle, pickleFocus: focus !== undefined ? { offset: focus, seq: ++seq } : null });
  } catch (e: any) {
    setMs({ status: String(e.message ?? e) });
  }
}

async function selectTemplate(name: string, line?: number) {
  try {
    const template = ms.template?.name === name ? ms.template : await modelApi.template(name);
    setMs({ templateName: name, template, templateTab: line ? 'text' : ms.templateTab,
            templateFocus: line ? { line, seq: ++seq } : null });
  } catch (e: any) {
    setMs({ status: String(e.message ?? e) });
  }
}

async function showHex(offset: number, len = 1) {
  const start = Math.max(0, Math.floor(offset / 16) * 16 - 16 * 8);
  try {
    const hex = await modelApi.hex(start, HEX_WINDOW);
    setMs({ hex, hexOffset: start, hexFocus: { offset, len } });
  } catch (e: any) {
    setMs({ status: String(e.message ?? e) });
  }
}

/** Jumps to where a finding points. */
export async function goTarget(t: Target) {
  switch (t.kind) {
    case 'pickle':
      showPanel('modelpickle');
      setMs({ pickleTab: 'ops' });
      await selectPickle(t.unit, t.offset);
      break;
    case 'tensor': {
      showPanel('modeltensors');
      setMs({ tensorFocus: t.name });
      const tensor = ms.tensors.find((x) => x.name === t.name);
      if (tensor) await showHex(tensor.infoOffset, 1);
      break;
    }
    case 'metadata':
      showPanel('modelmeta');
      setMs({ metaFocus: t.name });
      break;
    case 'template':
      showPanel('modeltemplate');
      await selectTemplate(t.name, t.line);
      break;
    case 'hex':
      showPanel('modelhex');
      await showHex(t.offset, 1);
      break;
  }
}

export async function loadModelSession(name: string) {
  setMs({ ...initial, status: `Loading ${name}…`, busy: true });
  try {
    const overview = await modelApi.overview();
    setMs({ overview });
    const loads: Promise<unknown>[] = [showHex(0, 0)];
    if (overview.pickles.length) loads.push(selectPickle(0));
    if (overview.gguf) {
      loads.push(modelApi.metadata().then((metadata) => setMs({ metadata })));
      loads.push(modelApi.tensors().then((tensors) => setMs({ tensors })));
      loads.push(Promise.all([modelApi.text('structure'), modelApi.text('tokenizer')])
        .then(([s, t]) => setMs({ ggufText: { structure: s.text, tokenizer: t.text } })));
    }
    if (overview.templates.length) loads.push(selectTemplate(overview.templates[0].name));
    await Promise.all(loads);
    const counts = overview.findings.reduce((a, f) => { a[f.severity]++; return a; },
                                            { error: 0, warning: 0, info: 0 } as Record<Severity, number>);
    setMs({
      busy: false,
      status: `${name}: ${overview.format}, ${fmtBytes(overview.size)} · ` +
              (overview.noCode ? 'no code' : `verdict ${overview.verdict}`) +
              ` · ${counts.error} errors, ${counts.warning} warnings`,
    });
  } catch (e: any) {
    setMs({ status: String(e.message ?? e), busy: false });
  }
}

export function modelContext() {
  const o = ms.overview;
  const active = dockApi?.activePanel?.id ?? '';
  let view = '';
  if (active === 'modelpickle' && ms.pickle) view = `pickle ${ms.pickle.name} (${ms.pickleTab})`;
  else if (active === 'modeltemplate' && ms.template) view = `chat template ${ms.template.name}`;
  else if (active === 'modeltensors') view = ms.tensorFocus ? `tensor ${ms.tensorFocus}` : 'tensor list';
  else if (active === 'modelmeta') view = ms.metaFocus ? `metadata key ${ms.metaFocus}` : 'metadata';
  else if (active === 'modelhex' && ms.hexFocus) view = `bytes at ${hx(ms.hexFocus.offset)}`;
  return { view: o ? `${view || 'overview'} of ${o.name} (${o.format})` : view };
}

export function useModelStatus() { return useMs((s) => s.status); }

//===--- Small parts --------------------------------------------------------===//

/** Scrolls row `index` of a VirtualList into view when `key` changes. */
function useReveal(index: number, key: unknown) {
  const ref = useRef<VirtualListHandle>(null);
  useEffect(() => {
    if (index >= 0) requestAnimationFrame(() => ref.current?.reveal(index));
  }, [key, index]);
  return ref;
}

function VerdictBadge({ v, noCode }: { v: Verdict; noCode?: boolean }) {
  const color = noCode ? 'var(--ok)' : v === 'dangerous' ? 'var(--danger)' : v === 'unknown' ? 'var(--warn)' : 'var(--ok)';
  return (
    <span style={{ color, border: `1px solid ${color}`, borderRadius: 3, padding: '0 5px', fontSize: 11, whiteSpace: 'nowrap' }}>
      {noCode ? 'no code' : v}
    </span>
  );
}

const sevColor = (s: Severity) => s === 'error' ? 'var(--danger)' : s === 'warning' ? 'var(--warn)' : 'var(--fg-dim)';

function targetLabel(t: Target) {
  switch (t.kind) {
    case 'pickle': return `op ${hx(t.offset)}`;
    case 'tensor': return 'tensor';
    case 'metadata': return 'key';
    case 'template': return `${t.line}:${t.col}`;
    case 'hex': return hx(t.offset);
  }
}

const section: React.CSSProperties = { padding: '6px 8px 2px', fontSize: 11, color: 'var(--fg-dim)', textTransform: 'uppercase', letterSpacing: 0.5 };

//===--- Panes --------------------------------------------------------------===//

function OverviewPane() {
  const o = useMs((s) => s.overview);
  const busy = useMs((s) => s.busy);
  const [showSummary, setShowSummary] = useState(false);
  if (!o) return <div className="pane"><div className="empty">{busy ? 'Loading…' : 'No model file'}</div></div>;
  return (
    <div className="pane">
      <div className="pane-header">
        <span className="mono" style={{ fontSize: 12, overflow: 'hidden', textOverflow: 'ellipsis' }}>{o.format} · {fmtBytes(o.size)}</span>
        <VerdictBadge v={o.verdict} noCode={o.noCode} />
        <button className="btn ghost" style={{ marginLeft: 'auto', fontSize: 11 }} onClick={() => setShowSummary(!showSummary)}>
          {showSummary ? 'Structured' : 'Text'}
        </button>
      </div>
      <div className="pane-body" style={{ overflow: 'auto' }}>
        {showSummary ? <pre className="mono" style={{ margin: 8, fontSize: 12, whiteSpace: 'pre-wrap' }}>{o.summary}</pre> : (
          <>
            {o.weightsOnly !== undefined && (
              <div style={{ padding: '6px 8px', fontSize: 12 }}>
                torch.load(weights_only=True): {o.weightsOnly
                  ? <span style={{ color: 'var(--ok)' }}>loads</span>
                  : <span style={{ color: 'var(--danger)' }}>rejects ({o.weightsOnlyReject})</span>}
              </div>
            )}
            <div style={section}>Findings ({o.findings.length})</div>
            {o.findings.length === 0 && <div className="dim" style={{ padding: '2px 8px', fontSize: 12 }}>none</div>}
            {o.findings.map((f, i) => (
              <div key={i} className="xrow link" style={{ height: 'auto', alignItems: 'flex-start', padding: '2px 8px', gap: 6 }}
                   onClick={() => goTarget(f.target)} title="Show where it is">
                <span style={{ color: sevColor(f.severity), width: 52, flexShrink: 0, fontSize: 11 }}>{f.severity}</span>
                <span style={{ flex: 1, fontSize: 12, wordBreak: 'break-word', whiteSpace: 'normal' }}>{f.message}</span>
                <span className="dim mono" style={{ fontSize: 11, flexShrink: 0 }}>{targetLabel(f.target)}</span>
              </div>
            ))}
            {o.pickles.length > 0 && <>
              <div style={section}>Pickles ({o.pickles.length})</div>
              {o.pickles.map((p) => (
                <div key={p.index} className="xrow link mono" style={{ padding: '0 8px', gap: 6 }}
                     onClick={() => { showPanel('modelpickle'); selectPickle(p.index); }}
                     title={`${p.name}: ${hx(p.begin)}-${hx(p.end)}${p.offsetNote ? ` (${p.offsetNote})` : ''}`}>
                  <span className="fname">{p.name}{p.readByLoader ? '' : ' (not read by the loader)'}</span>
                  <span className="dim" style={{ fontSize: 11 }}>p{p.protocol} · {p.ops} ops{p.complete ? '' : ' · incomplete'}</span>
                  <VerdictBadge v={p.verdict} />
                </div>
              ))}
            </>}
            {o.templates.length > 0 && <>
              <div style={section}>Chat templates ({o.templates.length})</div>
              {o.templates.map((t) => (
                <div key={t.name} className="xrow link mono" style={{ padding: '0 8px', gap: 6 }}
                     onClick={() => { showPanel('modeltemplate'); selectTemplate(t.name); }}>
                  <span className="fname">{t.name}</span>
                  <span className="dim" style={{ fontSize: 11 }}>{t.length} B · {t.findings} findings{t.known ? ` · ${t.known}` : ''}</span>
                  <VerdictBadge v={t.verdict} />
                </div>
              ))}
            </>}
            {o.gguf && <>
              <div style={section}>GGUF</div>
              <div className="mono" style={{ padding: '0 8px', fontSize: 12, lineHeight: 1.6 }}>
                version {o.gguf.version}{o.gguf.bigEndian ? ' (big-endian)' : ''} · {o.gguf.architecture || 'no architecture'}<br />
                {o.gguf.tensors} tensors · {o.gguf.keys} keys · alignment {o.gguf.alignment} · data at {hx(o.gguf.dataStart)}
                {!o.gguf.complete && <span style={{ color: 'var(--danger)' }}> · not completely readable</span>}
              </div>
            </>}
            {o.info.length > 0 && <>
              <div style={section}>File</div>
              {o.info.map((x, i) => (
                <div key={i} className="mono" style={{ padding: '0 8px', fontSize: 12 }}>
                  <span className="dim">{x.key}:</span> {x.value}
                </div>
              ))}
            </>}
            {o.entries.length > 0 && <>
              <div style={section}>Container entries ({o.entries.length})</div>
              {o.entries.map((e, i) => (
                <div key={i} className="xrow link mono" style={{ padding: '0 8px', gap: 6 }}
                     onClick={() => goTarget({ kind: 'hex', offset: e.dataOffset })}>
                  <span className="fname">{e.name}</span>
                  <span className="dim" style={{ fontSize: 11 }}>
                    {e.method === 0 ? 'stored' : e.method === 8 ? 'deflate' : `method ${e.method}`} · {fmtBytes(e.size)} at {hx(e.dataOffset)}
                  </span>
                </div>
              ))}
            </>}
            <div style={{ height: 12 }} />
          </>
        )}
      </div>
    </div>
  );
}

function PicklePane() {
  const o = useMs((s) => s.overview);
  const unit = useMs((s) => s.unit);
  const p = useMs((s) => s.pickle);
  const tab = useMs((s) => s.pickleTab);
  const focus = useMs((s) => s.pickleFocus);
  const scrollToLine = useMemo(() => {
    if (!p || !focus || tab !== 'ops') return undefined;
    let line = p.offsets.findIndex((x) => x >= focus.offset);
    if (line < 0) line = p.offsets.length - 1;
    return { line: line + 1, seq: focus.seq };
  }, [p, focus, tab]);
  // Opcodes that import or call something judged unknown/dangerous.
  const marks = useMemo<TextMark[]>(() => {
    if (!p || tab !== 'ops') return [];
    const bad = new Map<number, string>();
    for (const c of p.callees)
      if (c.verdict !== 'allowed') for (const off of c.offsets) bad.set(off, `${c.verdict}: ${c.name}${c.why ? ` (${c.why})` : ''}`);
    for (const f of p.findings) if (f.severity !== 'info' && !bad.has(f.offset)) bad.set(f.offset, f.message);
    const out: TextMark[] = [];
    p.offsets.forEach((off, i) => {
      const title = bad.get(off);
      if (title) out.push({ line: i + 1, col: 0, len: 8, title, className: 'cm-text-mark' });
    });
    return out;
  }, [p, tab]);
  if (!o?.pickles.length) return <div className="pane"><div className="empty">No pickle in this file</div></div>;
  const text = !p ? '' : tab === 'ops' ? p.disasm : tab === 'python' ? p.python : p.calls;
  return (
    <div className="pane">
      <div className="pane-header tabs">
        <button className={'tab' + (tab === 'ops' ? ' active' : '')} onClick={() => setMs({ pickleTab: 'ops' })}>Opcodes</button>
        <button className={'tab' + (tab === 'python' ? ' active' : '')} onClick={() => setMs({ pickleTab: 'python' })}>Pseudo-Python</button>
        <button className={'tab' + (tab === 'calls' ? ' active' : '')} onClick={() => setMs({ pickleTab: 'calls' })}>Calls</button>
        <span style={{ flex: 1 }} />
        {o.pickles.length > 1 && (
          <select value={unit} onChange={(e) => selectPickle(Number(e.target.value))} style={{ maxWidth: 260 }}>
            {o.pickles.map((x) => <option key={x.index} value={x.index}>{x.name}</option>)}
          </select>
        )}
        {p && <VerdictBadge v={p.verdict} />}
      </div>
      <div className="pane-body">
        {p ? <CodeView text={text} language={tab === 'ops' ? pickleLanguage : pythonLanguage}
                       marks={marks} scrollToLine={scrollToLine} />
           : <div className="empty">Loading…</div>}
      </div>
      {p?.offsetNote && (
        <div className="pane-header" style={{ borderTop: '1px solid var(--border)', borderBottom: 'none', color: 'var(--fg-dim)', fontSize: 12 }}>
          offsets: {p.offsetNote}
        </div>
      )}
    </div>
  );
}

function MetadataPane() {
  const rows = useMs((s) => s.metadata);
  const focus = useMs((s) => s.metaFocus);
  const o = useMs((s) => s.overview);
  const [filter, setFilter] = useState('');
  const [open, setOpen] = useState<GgufKey | null>(null);
  const shown = useMemo(() => {
    const f = filter.toLowerCase();
    return f ? rows.filter((r) => r.key.toLowerCase().includes(f) || r.value.toLowerCase().includes(f)) : rows;
  }, [rows, filter]);
  useEffect(() => { if (focus) { setFilter(''); setOpen(rows.find((r) => r.key === focus) ?? null); } }, [focus, rows]);
  const listRef = useReveal(focus ? shown.findIndex((r) => r.key === focus) : -1, focus);
  if (!o?.gguf) return <div className="pane"><div className="empty">Not a GGUF file</div></div>;
  return (
    <div className="pane">
      <div className="pane-header">
        <input type="text" placeholder="filter keys and values" value={filter} onChange={(e) => setFilter(e.target.value)} />
        <span className="dim" style={{ fontSize: 12 }}>{shown.length}</span>
      </div>
      <div className="pane-body">
        <VirtualList ref={listRef} count={shown.length} render={(i, style) => {
          const r = shown[i];
          return (
            <div key={r.key} style={style} className={'xrow link mono' + (r.key === focus ? ' active' : '')}
                 onClick={() => setOpen(r)} title={`${r.key} (${r.type}) at ${hx(r.offset)}`}>
              <span className="faddr" style={{ width: 64 }}>{r.offset.toString(16).padStart(8, '0')}</span>
              <span style={{ width: '34%', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{r.key}</span>
              <span className="dim" style={{ width: 110, fontSize: 11, overflow: 'hidden', whiteSpace: 'nowrap' }}>{r.type}</span>
              <span className="fname">{r.value}</span>
            </div>
          );
        }} />
      </div>
      {open && (
        <div style={{ borderTop: '1px solid var(--border)', maxHeight: '40%', overflow: 'auto', padding: 8 }}>
          <div style={{ display: 'flex', gap: 6, alignItems: 'center', marginBottom: 4 }}>
            <span className="mono" style={{ fontSize: 12 }}>{open.key}</span>
            <span className="dim" style={{ fontSize: 11 }}>{open.type}</span>
            <button className="btn ghost" style={{ fontSize: 11 }} onClick={() => goTarget({ kind: 'hex', offset: open.valueOffset })}>Bytes</button>
            {open.key.startsWith('tokenizer.chat_template') && (
              <button className="btn ghost" style={{ fontSize: 11 }}
                      onClick={() => { showPanel('modeltemplate'); selectTemplate(open.key === 'tokenizer.chat_template' ? 'default' : open.key.slice('tokenizer.chat_template.'.length)); }}>
                Template
              </button>
            )}
            <button className="btn ghost" style={{ marginLeft: 'auto', fontSize: 11 }} onClick={() => setOpen(null)}>✕</button>
          </div>
          <pre className="mono" style={{ margin: 0, fontSize: 12, whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>{open.value}</pre>
        </div>
      )}
    </div>
  );
}

function TensorsPane() {
  const rows = useMs((s) => s.tensors);
  const focus = useMs((s) => s.tensorFocus);
  const o = useMs((s) => s.overview);
  const [filter, setFilter] = useState('');
  const shown = useMemo(() => {
    const f = filter.toLowerCase();
    return f ? rows.filter((r) => r.name.toLowerCase().includes(f) || r.type.toLowerCase() === f) : rows;
  }, [rows, filter]);
  useEffect(() => { if (focus) setFilter(''); }, [focus]);
  const focusIndex = focus ? shown.findIndex((r) => r.name === focus) : -1;
  const listRef = useReveal(focusIndex, focus);
  if (!o?.gguf) return <div className="pane"><div className="empty">Not a GGUF file</div></div>;
  return (
    <div className="pane">
      <div className="pane-header">
        <input type="text" placeholder="filter by name or exact type" value={filter} onChange={(e) => setFilter(e.target.value)} />
        <span className="dim" style={{ fontSize: 12 }}>{shown.length}</span>
      </div>
      <div className="pane-body">
        <VirtualList ref={listRef} count={shown.length} render={(i, style) => {
          const r = shown[i];
          return (
            <div key={r.name + i} style={style} className={'xrow link mono' + (r.name === focus ? ' active' : '')}
                 onClick={() => { setMs({ tensorFocus: r.name }); showHex(r.offset, Math.min(r.bytes ?? 16, 256)); }}
                 title={`${r.name}: ${r.elements} elements, data at ${hx(r.offset)}, info at ${hx(r.infoOffset)}`}>
              <span className="fname" style={{ flex: 1 }}>{r.name}</span>
              <span className="dim" style={{ width: 130, fontSize: 11 }}>[{r.dims.join(', ')}]</span>
              <span style={{ width: 60, fontSize: 11 }}>{r.type}</span>
              <span className="dim" style={{ width: 76, fontSize: 11, textAlign: 'right' }}>{r.bytes === null ? '?' : fmtBytes(r.bytes)}</span>
              <span className="faddr" style={{ width: 80, textAlign: 'right' }}>{hx(r.offset)}</span>
            </div>
          );
        }} />
      </div>
    </div>
  );
}

function GgufTextPane() {
  const tab = useMs((s) => s.ggufTab);
  const text = useMs((s) => s.ggufText);
  const o = useMs((s) => s.overview);
  if (!o?.gguf) return <div className="pane"><div className="empty">Not a GGUF file</div></div>;
  return (
    <div className="pane">
      <div className="pane-header tabs">
        <button className={'tab' + (tab === 'structure' ? ' active' : '')} onClick={() => setMs({ ggufTab: 'structure' })}>Structure</button>
        <button className={'tab' + (tab === 'tokenizer' ? ' active' : '')} onClick={() => setMs({ ggufTab: 'tokenizer' })}>Tokenizer</button>
      </div>
      <div className="pane-body" style={{ overflow: 'auto' }}>
        <pre className="mono" style={{ margin: 8, fontSize: 12 }}>{text[tab] || '…'}</pre>
      </div>
    </div>
  );
}

function TemplatePane() {
  const o = useMs((s) => s.overview);
  const name = useMs((s) => s.templateName);
  const t = useMs((s) => s.template);
  const tab = useMs((s) => s.templateTab);
  const focus = useMs((s) => s.templateFocus);
  const marks = useMemo<TextMark[]>(() => {
    if (!t) return [];
    const lines = t.text.split('\n');
    const enc = new TextEncoder();
    return t.lint.findings.filter((f) => f.severity !== 'info').map((f) => {
      // The word at the finding (columns are 1-based bytes).
      const lineText = lines[f.line - 1] ?? '';
      const bytes = enc.encode(lineText);
      const rest = new TextDecoder().decode(bytes.slice(f.col - 1));
      const m = rest.match(/^[\w.'"~|]+/);
      return { line: f.line, col: f.col - 1, len: Math.max(1, Math.min(60, enc.encode(m ? m[0] : rest.slice(0, 2)).length)),
               title: `${f.severity}: ${f.message}`, className: 'cm-text-mark' };
    });
  }, [t]);
  if (!o?.templates.length) return <div className="pane"><div className="empty">No chat template</div></div>;
  return (
    <div className="pane">
      <div className="pane-header tabs">
        <button className={'tab' + (tab === 'text' ? ' active' : '')} onClick={() => setMs({ templateTab: 'text' })}>Template</button>
        <button className={'tab' + (tab === 'ast' ? ' active' : '')} onClick={() => setMs({ templateTab: 'ast' })}>Syntax tree</button>
        <span style={{ flex: 1 }} />
        {o.templates.length > 1 && (
          <select value={name} onChange={(e) => selectTemplate(e.target.value)}>
            {o.templates.map((x) => <option key={x.name} value={x.name}>{x.name}</option>)}
          </select>
        )}
        {t && <VerdictBadge v={t.lint.verdict} />}
      </div>
      <div className="pane-body">
        {!t ? <div className="empty">Loading…</div>
          : tab === 'text'
            ? <CodeView text={t.text} language={jinjaLanguage} marks={marks}
                        scrollToLine={focus ?? undefined} />
            : <CodeView text={t.ast} language={pickleLanguage} />}
      </div>
      {t && (
        <div style={{ borderTop: '1px solid var(--border)', maxHeight: '38%', overflow: 'auto', fontSize: 12 }}>
          <div className="dim mono" style={{ padding: '4px 8px', fontSize: 11 }}>
            {t.lint.length} bytes · sha256 {t.lint.sha256.slice(0, 16)}… · {t.lint.known ? `known: ${t.lint.known}` : 'no known template'} ·
            {t.lint.parsed ? ' parsed' : ' parse errors'} · depth {t.lint.depth}
          </div>
          {t.lint.findings.map((f, i) => (
            <div key={i} className="xrow link" style={{ height: 'auto', padding: '1px 8px', gap: 6, alignItems: 'flex-start' }}
                 onClick={() => setMs({ templateTab: 'text', templateFocus: { line: f.line, seq: ++seq } })}>
              <span className="mono dim" style={{ width: 52, flexShrink: 0, fontSize: 11 }}>{f.line}:{f.col}</span>
              <span style={{ color: sevColor(f.severity), width: 52, flexShrink: 0, fontSize: 11 }}>{f.severity}</span>
              <span style={{ flex: 1, whiteSpace: 'normal' }}>{f.message}</span>
            </div>
          ))}
          {t.lint.emitted.length > 0 && <>
            <div style={section}>Text it emits</div>
            {t.lint.emitted.map((e, i) => (
              <div key={i} className="xrow link" style={{ height: 'auto', padding: '1px 8px', gap: 6, alignItems: 'flex-start' }}
                   onClick={() => setMs({ templateTab: 'text', templateFocus: { line: e.line, seq: ++seq } })}>
                <span className="mono dim" style={{ width: 52, flexShrink: 0, fontSize: 11 }}>line {e.line}</span>
                <span style={{ width: 80, flexShrink: 0, fontSize: 11, color: e.conditional ? 'var(--fg-dim)' : 'var(--warn)' }}>
                  {e.conditional ? 'conditional' : 'always'}
                </span>
                <span style={{ flex: 1, wordBreak: 'break-word', whiteSpace: 'pre-wrap' }}>{e.text}</span>
              </div>
            ))}
          </>}
        </div>
      )}
    </div>
  );
}

function HexPaneModel() {
  const chunk = useMs((s) => s.hex);
  const focus = useMs((s) => s.hexFocus);
  const [goto, setGoto] = useState('');
  const rows = useMemo(() => {
    if (!chunk) return [];
    const out: { off: number; bytes: number[] }[] = [];
    const n = chunk.hex.length / 2;
    for (let i = 0; i < n; i += 16) {
      const bytes: number[] = [];
      for (let k = i; k < Math.min(i + 16, n); k++) bytes.push(parseInt(chunk.hex.substr(k * 2, 2), 16));
      out.push({ off: chunk.offset + i, bytes });
    }
    return out;
  }, [chunk]);
  const inFocus = (o: number) => !!focus && focus.len > 0 && o >= focus.offset && o < focus.offset + focus.len;
  const focusRow = focus ? rows.findIndex((r) => focus.offset >= r.off && focus.offset < r.off + 16) : -1;
  const listRef = useReveal(focusRow, focus);
  const move = (delta: number) => {
    if (!chunk) return;
    const start = Math.max(0, Math.min(chunk.size - 1, chunk.offset + delta));
    modelApi.hex(start, HEX_WINDOW).then((hex) => setMs({ hex, hexOffset: start })).catch(() => {});
  };
  return (
    <div className="pane">
      <div className="pane-header">
        <input type="text" placeholder="go to offset (0x…)" value={goto} onChange={(e) => setGoto(e.target.value)}
               onKeyDown={(e) => {
                 if (e.key !== 'Enter') return;
                 const n = Number(goto.trim());
                 if (Number.isFinite(n) && n >= 0) showHex(n, 1);
               }} style={{ width: 150 }} />
        <button className="btn ghost" style={{ fontSize: 11 }} onClick={() => move(-HEX_WINDOW)} disabled={!chunk || chunk.offset === 0}>◀</button>
        <button className="btn ghost" style={{ fontSize: 11 }} onClick={() => move(HEX_WINDOW)}
                disabled={!chunk || chunk.offset + HEX_WINDOW >= chunk.size}>▶</button>
        <span className="dim" style={{ fontSize: 12, marginLeft: 'auto' }}>
          {chunk ? `${hx(chunk.offset)}–${hx(chunk.offset + chunk.hex.length / 2)} of ${fmtBytes(chunk.size)}` : ''}
        </span>
      </div>
      <div className="pane-body mono">
        <VirtualList ref={listRef} count={rows.length} render={(i, style) => {
          const r = rows[i];
          return (
            <div key={r.off} style={{ ...style, fontSize: 12, whiteSpace: 'pre' }} className="xrow">
              <span className="faddr" style={{ width: 72 }}>{r.off.toString(16).padStart(8, '0')}</span>
              {r.bytes.map((b, k) => (
                <span key={k} style={{ width: 20, background: inFocus(r.off + k) ? 'var(--hl)' : undefined,
                                       color: b === 0 ? 'var(--fg-dim)' : undefined }}>
                  {b.toString(16).padStart(2, '0')}
                </span>
              ))}
              <span style={{ marginLeft: 8 + (16 - r.bytes.length) * 20 }}>
                {r.bytes.map((b, k) => (
                  <span key={k} style={{ background: inFocus(r.off + k) ? 'var(--hl)' : undefined }}>
                    {b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : '.'}
                  </span>
                ))}
              </span>
            </div>
          );
        }} />
      </div>
    </div>
  );
}

//===--- Dock ---------------------------------------------------------------===//

const components = {
  modeloverview: () => <OverviewPane />,
  modelpickle: () => <PicklePane />,
  modelmeta: () => <MetadataPane />,
  modeltensors: () => <TensorsPane />,
  modelggufinfo: () => <GgufTextPane />,
  modeltemplate: () => <TemplatePane />,
  modelhex: () => <HexPaneModel />,
  agent: () => <AgentPane />,
};

function defaultLayout(a: DockviewApi, gguf: boolean) {
  a.clear();
  const w = a.width || window.innerWidth;
  if (gguf) {
    a.addPanel({ id: 'modeltemplate', component: 'modeltemplate', title: 'Chat Template' });
    a.addPanel({ id: 'modelmeta', component: 'modelmeta', title: 'Metadata', position: { referencePanel: 'modeltemplate', direction: 'within' } });
    a.addPanel({ id: 'modeltensors', component: 'modeltensors', title: 'Tensors', position: { referencePanel: 'modeltemplate', direction: 'within' } });
    a.addPanel({ id: 'modelggufinfo', component: 'modelggufinfo', title: 'Structure', position: { referencePanel: 'modeltemplate', direction: 'within' } });
    a.addPanel({ id: 'modeloverview', component: 'modeloverview', title: 'Overview', position: { referencePanel: 'modeltemplate', direction: 'left' } });
    a.addPanel({ id: 'modelhex', component: 'modelhex', title: 'Hex', position: { referencePanel: 'modeltemplate', direction: 'right' } });
    a.addPanel({ id: 'agent', component: 'agent', title: 'Agent', position: { referencePanel: 'modelhex', direction: 'below' }, initialHeight: 340 });
    a.getPanel('modeloverview')?.group.api.setSize({ width: Math.round(w * 0.28) });
    a.getPanel('modelhex')?.group.api.setSize({ width: Math.round(w * 0.32) });
    a.getPanel('modeltemplate')?.api.setActive();
  } else {
    a.addPanel({ id: 'modelpickle', component: 'modelpickle', title: 'Pickle' });
    a.addPanel({ id: 'modeloverview', component: 'modeloverview', title: 'Overview', position: { referencePanel: 'modelpickle', direction: 'left' } });
    a.addPanel({ id: 'modelhex', component: 'modelhex', title: 'Hex', position: { referencePanel: 'modelpickle', direction: 'right' } });
    a.addPanel({ id: 'agent', component: 'agent', title: 'Agent', position: { referencePanel: 'modelhex', direction: 'below' }, initialHeight: 340 });
    a.getPanel('modeloverview')?.group.api.setSize({ width: Math.round(w * 0.28) });
    a.getPanel('modelhex')?.group.api.setSize({ width: Math.round(w * 0.32) });
    a.getPanel('modelpickle')?.api.setActive();
  }
  a.getPanel('modeloverview')?.api.setActive();
}

export function ModelDock({ gguf }: { gguf: boolean }) {
  const layoutKey = gguf ? 'kw.layout.model.gguf.v1' : 'kw.layout.model.pickle.v1';
  useEffect(() => () => { dockApi = null; }, []);
  const onReady = (e: DockviewReadyEvent) => {
    dockApi = e.api;
    let restored = false;
    try {
      const saved = localStorage.getItem(layoutKey);
      if (saved) { e.api.fromJSON(JSON.parse(saved)); restored = e.api.panels.length > 0; }
    } catch { restored = false; }
    if (!restored) defaultLayout(e.api, gguf);
    e.api.onDidLayoutChange(() => {
      try { localStorage.setItem(layoutKey, JSON.stringify(e.api.toJSON())); } catch { /* ignore */ }
    });
  };
  return <DockviewReact components={components} onReady={onReady} theme={{ name: 'kw', className: 'dockview-theme-kw' }} />;
}
