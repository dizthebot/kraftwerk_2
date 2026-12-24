// Kraftwerk Studio for .NET: Types & Methods tree, Pseudo-C# (default),
// IL listing, CLR MLIR, User Strings, P/Invoke imports, Resources, and Xrefs.

import { useEffect, useMemo, useState, useSyncExternalStore } from 'react';
import { type DockviewApi, type DockviewReadyEvent } from 'dockview';
import { Dock } from '../phone';
import { revealPane } from '../store';
import { CodeView } from './CodeView';
import { VirtualList } from './VirtualList';
import { cLanguage, mlirLanguage } from '../lang/languages';

//===--- API ----------------------------------------------------------------===//

export interface ClrField {
  rid: number;
  token: number;
  name: string;
  type: string;
  flags: number;
}

export interface ClrMethod {
  rid: number;
  token: number;
  name: string;
  signature: string;
  flags: number;
  hasBody: boolean;
  isPInvoke: boolean;
}

export interface ClrType {
  rid: number;
  token: number;
  ns: string;
  name: string;
  fullName: string;
  baseType: string;
  flags: number;
  fields: ClrField[];
  methods: ClrMethod[];
}

export interface ClrView {
  ok: boolean;
  text: string;
  stats: string;
  error: string;
}

export interface ClrString { token: number; value: string }
export interface ClrResource { rid: number; name: string; size: number; embedded: boolean }
export interface ClrPInvoke {
  methodRid: number;
  methodToken: number;
  method: string;
  module: string;
  importName: string;
}
export interface ClrXref {
  methodRid: number;
  methodToken: number;
  method: string;
  ilOffset: number;
  kind: string;
}

async function call<T>(url: string, init?: RequestInit): Promise<T> {
  const r = await fetch(url, init);
  const data = await r.json();
  if (!r.ok) throw new Error(data?.error ?? r.statusText);
  return data as T;
}

export const clrApi = {
  types: () => call<ClrType[]>('/api/clr/types'),
  view: (methodRid: number, kind: 'csharp' | 'il' | 'clr', deobf: boolean) =>
    call<ClrView>(`/api/clr/view?method=${methodRid}&kind=${kind}&deobf=${deobf ? 1 : 0}`),
  strings: () => call<ClrString[]>('/api/clr/strings'),
  resources: () => call<ClrResource[]>('/api/clr/resources'),
  pinvokes: () => call<ClrPInvoke[]>('/api/clr/pinvokes'),
  xrefs: (token: number) => call<ClrXref[]>(`/api/clr/xrefs?token=${token}`),
};

//===--- Store --------------------------------------------------------------===//

type ClrTab = 'csharp' | 'il' | 'clr';

interface ClrState {
  types: ClrType[];
  selectedMethod: ClrMethod | null;
  selectedType: ClrType | null;
  tab: ClrTab;
  deobf: boolean;
  view: ClrView | null;
  strings: ClrString[];
  resources: ClrResource[];
  pinvokes: ClrPInvoke[];
  xrefs: ClrXref[];
  xrefLabel: string;
  busy: boolean;
  status: string;
}

let cs: ClrState = {
  types: [],
  selectedMethod: null,
  selectedType: null,
  tab: 'csharp',
  deobf: true,
  view: null,
  strings: [],
  resources: [],
  pinvokes: [],
  xrefs: [],
  xrefLabel: '',
  busy: false,
  status: '',
};

const listeners = new Set<() => void>();
function setCs(p: Partial<ClrState>) {
  cs = { ...cs, ...p };
  listeners.forEach((l) => l());
}
function useCs<T>(sel: (s: ClrState) => T): T {
  return useSyncExternalStore(
    (cb) => { listeners.add(cb); return () => listeners.delete(cb); },
    () => sel(cs),
  );
}

export function useClrStatus(): string {
  return useCs((s) => s.status);
}

let nextReqId = 0;

async function loadMethodView(m: ClrMethod, tab = cs.tab, deobf = cs.deobf) {
  const myReq = ++nextReqId;
  setCs({ selectedMethod: m, tab, deobf, busy: true, status: `Loading ${m.name}…` });
  try {
    const view = await clrApi.view(m.rid, tab, deobf);
    if (myReq !== nextReqId) return;
    setCs({
      view,
      busy: false,
      status: view.ok ? (view.stats || `${m.name} (${tab})`) : view.error,
    });
  } catch (e: any) {
    if (myReq !== nextReqId) return;
    setCs({
      view: { ok: false, text: '', stats: '', error: String(e.message ?? e) },
      busy: false,
      status: String(e.message ?? e),
    });
  }
}

async function loadXrefs(token: number, label: string) {
  setCs({ xrefLabel: label, status: `Finding xrefs to ${label}…` });
  try {
    const xrefs = await clrApi.xrefs(token);
    setCs({ xrefs, status: `${xrefs.length} xref(s) to ${label}` });
  } catch (e: any) {
    setCs({ status: String(e.message ?? e) });
  }
}

async function initClrSession() {
  setCs({
    types: [], selectedMethod: null, selectedType: null, view: null,
    strings: [], resources: [], pinvokes: [], xrefs: [], xrefLabel: '',
    busy: true, status: 'Loading .NET assembly…',
  });
  try {
    const [types, strings, resources, pinvokes] = await Promise.all([
      clrApi.types(),
      clrApi.strings(),
      clrApi.resources(),
      clrApi.pinvokes(),
    ]);
    let firstMethod: ClrMethod | null = null;
    let firstType: ClrType | null = null;
    for (const t of types) {
      for (const m of t.methods) {
        if (m.hasBody) {
          firstMethod = m;
          firstType = t;
          break;
        }
      }
      if (firstMethod) break;
    }
    setCs({
      types, strings, resources, pinvokes,
      selectedType: firstType,
      busy: false,
      status: `${types.length} types · ${strings.length} strings · ${pinvokes.length} P/Invokes`,
    });
    if (firstMethod) await loadMethodView(firstMethod, 'csharp', cs.deobf);
  } catch (e: any) {
    setCs({ busy: false, status: String(e.message ?? e) });
  }
}

//===--- Panes --------------------------------------------------------------===//

type TreeRow =
  | { kind: 'type'; type: ClrType; open: boolean }
  | { kind: 'method'; type: ClrType; method: ClrMethod };

function TypesPane() {
  const types = useCs((s) => s.types);
  const selected = useCs((s) => s.selectedMethod);
  const [filter, setFilter] = useState('');
  const [openTypes, setOpenTypes] = useState<Record<number, boolean>>({});

  const rows = useMemo<TreeRow[]>(() => {
    const q = filter.trim().toLowerCase();
    const out: TreeRow[] = [];
    for (const t of types) {
      const typeMatches = !q || t.fullName.toLowerCase().includes(q);
      const matchingMethods = typeMatches
        ? t.methods
        : t.methods.filter((m) => m.name.toLowerCase().includes(q));
      if (!typeMatches && matchingMethods.length === 0) continue;
      const isOpen = openTypes[t.rid] ?? (types.length <= 25 || !!q);
      out.push({ kind: 'type', type: t, open: isOpen });
      if (isOpen) {
        for (const m of matchingMethods) {
          out.push({ kind: 'method', type: t, method: m });
        }
      }
    }
    return out;
  }, [types, filter, openTypes]);

  return (
    <div className="pane">
      <div className="pane-header">
        <input type="text" placeholder="Filter types / methods…"
               value={filter} onChange={(e) => setFilter(e.target.value)} />
        <span className="dim" style={{ fontSize: 12 }}>{types.length}</span>
      </div>
      <div className="pane-body">
        <VirtualList count={rows.length} render={(i, style) => {
          const r = rows[i];
          if (r.kind === 'type') {
            return (
              <div key={`t-${r.type.rid}`} style={{ ...style, fontWeight: 600 }}
                   className="vrow frow link mono"
                   title={r.type.fullName}
                   onClick={() => setOpenTypes((o) => ({ ...o, [r.type.rid]: !r.open }))}>
                <span className="dim" style={{ width: 14, flex: 'none' }}>{r.open ? '▾' : '▸'}</span>
                <span className="fname">{r.type.fullName}</span>
                <span className="dim" style={{ fontSize: 11 }}>{r.type.methods.length}</span>
              </div>
            );
          }
          const active = selected?.rid === r.method.rid;
          return (
            <div key={`m-${r.method.rid}`}
                 style={{ ...style, paddingLeft: 22, opacity: r.method.hasBody ? 1 : 0.55 }}
                 className={'vrow frow link mono' + (active ? ' cursor' : '')}
                 title={`${r.type.fullName}.${r.method.name} ${r.method.signature}`}
                 onClick={() => {
                   setCs({ selectedType: r.type });
                   loadMethodView(r.method);
                   revealPane('clrcode');
                 }}
                 onContextMenu={(e) => {
                   e.preventDefault();
                   loadXrefs(r.method.token, `${r.type.name}.${r.method.name}`);
                 }}>
              <span className="fname">
                {r.method.isPInvoke ? '[DllImport] ' : ''}{r.method.name}
              </span>
            </div>
          );
        }} />
      </div>
    </div>
  );
}

function CodePane() {
  const m = useCs((s) => s.selectedMethod);
  const t = useCs((s) => s.selectedType);
  const tab = useCs((s) => s.tab);
  const deobf = useCs((s) => s.deobf);
  const view = useCs((s) => s.view);
  const busy = useCs((s) => s.busy);

  const lang = useMemo(() => (tab === 'clr' ? mlirLanguage : cLanguage), [tab]);
  const text = view ? (view.ok ? view.text : `// Error: ${view.error}`) : '';

  return (
    <div className="pane">
      <div className="pane-header tabs">
        <button className={'tab' + (tab === 'csharp' ? ' active' : '')}
                onClick={() => m && loadMethodView(m, 'csharp', deobf)}>Pseudo-C#</button>
        <button className={'tab' + (tab === 'il' ? ' active' : '')}
                onClick={() => m && loadMethodView(m, 'il', deobf)}>IL</button>
        <button className={'tab' + (tab === 'clr' ? ' active' : '')}
                onClick={() => m && loadMethodView(m, 'clr', deobf)}>CLR IR</button>
        <span style={{ flex: 1 }} />
        <label style={{ display: 'flex', alignItems: 'center', gap: 4, fontSize: 11 }}>
          <input type="checkbox" checked={deobf} disabled={busy}
                 onChange={(e) => m && loadMethodView(m, tab, e.target.checked)} />
          deobf
        </label>
        {m && (
          <button className="btn ghost" style={{ fontSize: 11 }}
                  onClick={() => loadXrefs(m.token, `${t?.name ?? ''}.${m.name}`)}>
            Xrefs
          </button>
        )}
      </div>
      <div className="pane-body">
        {text
          ? <CodeView text={text} language={lang} />
          : <div className="empty">{busy ? 'Loading…' : 'Select a method'}</div>}
      </div>
      <div className="pane-header"
           style={{ borderTop: '1px solid var(--border)', borderBottom: 'none', color: 'var(--fg-dim)', fontSize: 12 }}>
        {busy ? 'lifting…' : view?.stats || (m ? `${t?.fullName ?? ''}.${m.name} (0x${m.token.toString(16)})` : 'ready')}
      </div>
    </div>
  );
}

function DetailsPane() {
  const strings = useCs((s) => s.strings);
  const pinvokes = useCs((s) => s.pinvokes);
  const resources = useCs((s) => s.resources);
  const xrefs = useCs((s) => s.xrefs);
  const xrefLabel = useCs((s) => s.xrefLabel);
  const types = useCs((s) => s.types);
  const [subTab, setSubTab] = useState<'strings' | 'pinvokes' | 'resources' | 'xrefs'>('strings');
  const [filter, setFilter] = useState('');

  const jumpToMethod = (rid: number) => {
    for (const t of types) {
      const found = t.methods.find((m) => m.rid === rid);
      if (found) {
        setCs({ selectedType: t });
        loadMethodView(found);
        revealPane('clrcode');
        return;
      }
    }
  };

  useEffect(() => {
    if (xrefLabel) setSubTab('xrefs');
  }, [xrefLabel, xrefs]);

  const q = filter.trim().toLowerCase();

  const filtStrings = useMemo(
    () => (q ? strings.filter((s) => s.value.toLowerCase().includes(q)) : strings),
    [strings, q],
  );
  const filtPInvokes = useMemo(
    () => (q ? pinvokes.filter((p) => p.method.toLowerCase().includes(q) || p.module.toLowerCase().includes(q) || p.importName.toLowerCase().includes(q)) : pinvokes),
    [pinvokes, q],
  );
  const filtResources = useMemo(
    () => (q ? resources.filter((r) => r.name.toLowerCase().includes(q)) : resources),
    [resources, q],
  );

  return (
    <div className="pane">
      <div className="pane-header tabs">
        <button className={'tab' + (subTab === 'strings' ? ' active' : '')}
                onClick={() => setSubTab('strings')}>Strings ({strings.length})</button>
        <button className={'tab' + (subTab === 'pinvokes' ? ' active' : '')}
                onClick={() => setSubTab('pinvokes')}>P/Invoke ({pinvokes.length})</button>
        <button className={'tab' + (subTab === 'resources' ? ' active' : '')}
                onClick={() => setSubTab('resources')}>Resources ({resources.length})</button>
        <button className={'tab' + (subTab === 'xrefs' ? ' active' : '')}
                onClick={() => setSubTab('xrefs')}>Xrefs ({xrefs.length})</button>
        <span style={{ flex: 1 }} />
        <input type="text" style={{ maxWidth: 200 }} placeholder="Filter…"
               value={filter} onChange={(e) => setFilter(e.target.value)} />
      </div>
      <div className="pane-body mono">
        {subTab === 'strings' && (
          <VirtualList count={filtStrings.length} render={(i, style) => {
            const s = filtStrings[i];
            return (
              <div key={s.token} style={style} className="vrow frow link mono"
                   title={s.value}
                   onClick={() => loadXrefs(s.token, JSON.stringify(s.value))}>
                <span className="faddr" style={{ width: 78 }}>0x{s.token.toString(16)}</span>
                <span className="fname">{JSON.stringify(s.value)}</span>
              </div>
            );
          }} />
        )}
        {subTab === 'pinvokes' && (
          <VirtualList count={filtPInvokes.length} render={(i, style) => {
            const p = filtPInvokes[i];
            return (
              <div key={p.methodToken} style={style} className="vrow frow link mono"
                   onClick={() => jumpToMethod(p.methodRid)}>
                <span className="fname">{p.module}!{p.importName}</span>
                <span className="dim" style={{ fontSize: 11 }}>{p.method}</span>
              </div>
            );
          }} />
        )}
        {subTab === 'resources' && (
          <VirtualList count={filtResources.length} render={(i, style) => {
            const r = filtResources[i];
            return (
              <div key={r.rid} style={style} className="vrow frow mono">
                <span className="fname">{r.name}</span>
                <span className="dim" style={{ fontSize: 11 }}>
                  {r.embedded ? `${r.size} B` : 'external'}
                </span>
              </div>
            );
          }} />
        )}
        {subTab === 'xrefs' && (
          xrefs.length === 0
            ? <div className="empty">{xrefLabel ? `No references to ${xrefLabel}` : 'Click a string or right-click a method for xrefs'}</div>
            : <VirtualList count={xrefs.length} render={(i, style) => {
                const x = xrefs[i];
                return (
                  <div key={`${x.methodToken}-${x.ilOffset}-${i}`} style={style}
                       className="vrow frow link mono"
                       onClick={() => jumpToMethod(x.methodRid)}>
                    <span className="faddr" style={{ width: 64 }}>
                      IL_{x.ilOffset.toString(16).padStart(4, '0')}
                    </span>
                    <span className="fname">{x.method}</span>
                    <span className="dim" style={{ fontSize: 11 }}>{x.kind}</span>
                  </div>
                );
              }} />
        )}
      </div>
    </div>
  );
}

const clrComponents = {
  clrtypes: () => <TypesPane />,
  clrcode: () => <CodePane />,
  clrdetails: () => <DetailsPane />,
};

function defaultLayout(a: DockviewApi) {
  a.clear();
  a.addPanel({ id: 'clrcode', component: 'clrcode', title: 'Pseudo-C# / IL' });
  a.addPanel({
    id: 'clrtypes',
    component: 'clrtypes',
    title: 'Types & Methods',
    position: { referencePanel: 'clrcode', direction: 'left' },
  });
  a.addPanel({
    id: 'clrdetails',
    component: 'clrdetails',
    title: 'Strings · P/Invoke · Resources · Xrefs',
    position: { referencePanel: 'clrcode', direction: 'below' },
    initialHeight: 240,
  });
  const w = a.width || window.innerWidth;
  a.getPanel('clrtypes')?.group.api.setSize({ width: Math.round(w * 0.26) });
  a.getPanel('clrcode')?.api.setActive();
}

export function ClrDock() {
  useEffect(() => {
    initClrSession();
  }, []);

  const onReady = (e: DockviewReadyEvent) => {
    defaultLayout(e.api);
  };

  return <Dock components={clrComponents} onReady={onReady} />;
}
