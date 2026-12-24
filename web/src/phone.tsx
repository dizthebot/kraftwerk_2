// The phone layout. Every file format describes its panes to a dock
// (addPanel, getPanel, setActive): dockview on the desktop, PhoneDock here,
// which shows one pane (or two side by side) with tabs at the bottom and the
// pane's actions as buttons above them. The buttons send the keys the
// desktop uses (n, ;, x, ...) to the pane, so there is one set of actions.

import { useEffect, useMemo, useReducer, useRef, useState } from 'react';
import { DockviewReact, type DockviewApi, type DockviewReadyEvent, type IDockviewPanelProps } from 'dockview';
import { useLayout } from './layout';
import { Toolbar } from './components/Toolbar';
import { big, hex } from './api';
import { cancelLift, displayName, getState, goBack, liftCurrent, setPaneReveal, setState, shownName, useStore } from './store';

type Components = Record<string, React.FunctionComponent<IDockviewPanelProps>>;
interface Extra { id: string; title: string; open: () => void }

/** The panes of a file: dockview, or the phone layout on a small screen. */
export function Dock({ components, onReady, extra }: {
  components: Components; onReady: (e: DockviewReadyEvent) => void;
  /** Panes that are not in the default layout, offered under More. */
  extra?: Extra[];
}) {
  const phone = useLayout() !== 'desktop';
  return phone
    ? <PhoneDock components={components} onReady={onReady} extra={extra ?? []} />
    : <DockviewReact components={components} onReady={onReady} theme={{ name: 'kw', className: 'dockview-theme-kw' }} />;
}

/** At most this many tabs besides More. */
const TABS = 4;
/** Which panes get a tab when there are too many (first come first). */
const PRIMARY = ['functions', 'disasm', 'output', 'code', 'modeloverview', 'modeltemplate', 'modelpickle', 'modelcode',
  'dexxrefs', 'agent', 'graph', 'classes', 'xrefs', 'modeltensors'];
/** The order of the tabs: lists, code, results (others follow). */
const ORDER = ['functions', 'classes', 'jsfunctions', 'wasmfunctions', 'clrtypes', 'modeloverview',
  'disasm', 'graph', 'wasmwat', 'jscode', 'clrcode', 'output', 'wasmlift', 'code', 'dexxrefs', 'xrefs'];
/** With two columns, the panes on the right; the others are on the left. */
const RIGHT = new Set(['output', 'agent', 'xrefs', 'types', 'jobs', 'patch', 'cve', 'code', 'dexxrefs', 'jscode',
  'wasmlift', 'clrcode', 'clrdetails', 'modeltemplate', 'modelpickle', 'modelcode', 'modelgraph', 'modelkeras',
  'modeltensors', 'modelmeta', 'modelggufinfo', 'modelhex']);
const SHORT: Record<string, string> = {
  disasm: 'Code', output: 'Lifted', hex: 'Hex', wasmwat: 'WAT', clrtypes: 'Types', clrcode: 'Code',
  clrdetails: 'Details', modeltemplate: 'Template',
};

interface Action { key: string; label: string }
const RENAME = { key: 'n', label: 'Rename' }, COMMENT = { key: ';', label: 'Comment' };
const XREFS = { key: 'x', label: 'Xrefs' }, TYPE = { key: 'y', label: 'Type' };
const ACTIONS: Record<string, Action[]> = {
  functions: [RENAME, XREFS],
  disasm: [{ key: ' ', label: 'Graph' }, { key: 'Enter', label: 'Follow' }, RENAME, COMMENT, XREFS, TYPE,
    { key: 'p', label: 'Function' }, { key: 'c', label: 'Make code' }, { key: 'd', label: 'Data' },
    { key: 'a', label: 'String' }, { key: 'u', label: 'Undefine' }],
  graph: [{ key: ' ', label: 'Listing' }, RENAME, COMMENT, XREFS],
  output: [RENAME, TYPE, COMMENT, XREFS],
  code: [RENAME, COMMENT],
  jscode: [RENAME, COMMENT],
  wasmfunctions: [RENAME], wasmwat: [RENAME], wasmlift: [RENAME],
};

interface Panel { id: string; component: string; title: string }

/** What the formats' docks use of dockview's API. */
class PhonePanes {
  panels: Panel[] = [];
  /** Shown panes, newest last, each once, with the depth of the cursor's
   *  history when it was shown (what back undoes before leaving it). */
  visits: { id: string; depth: number }[] = [];
  two = false;
  ready = false;
  constructor(readonly changed: () => void) {}

  ordered(): Panel[] {
    const at = (p: Panel) => { const i = ORDER.indexOf(p.id); return i < 0 ? ORDER.length : p.id === 'agent' ? 99 : i; };
    return [...this.panels].sort((a, b) => at(a) - at(b) || Number(a.id === 'agent') - Number(b.id === 'agent'));
  }
  /** The panes of each column. */
  columns(): Panel[][] {
    const all = this.ordered();
    if (!this.two) return [all];
    return [all.filter((p) => !RIGHT.has(p.id)), all.filter((p) => RIGHT.has(p.id))].filter((c) => c.length);
  }
  active(column: Panel[]): string {
    const seen = [...this.visits].reverse().find((v) => column.some((p) => p.id === v.id));
    return seen?.id ?? column[0]?.id ?? '';
  }
  isVisible(id: string) { return this.columns().some((c) => this.active(c) === id); }
  current(): string { return this.visits[this.visits.length - 1]?.id ?? ''; }

  show(id: string) {
    if (!this.ready || !this.panels.some((p) => p.id === id)) return;
    ++revealing;
    const depth = getState().history.length;
    const seen = this.visits.findIndex((v) => v.id === id);
    if (seen >= 0 && !this.two) this.visits.length = seen; // a way back, not a circle
    else this.visits = this.visits.filter((v) => v.id !== id);
    this.visits.push({ id, depth });
    this.changed();
  }
  reset() {
    this.ready = true;
    ++revealing;
    this.visits = this.panels.length ? [{ id: this.ordered()[0].id, depth: getState().history.length }] : [];
    this.changed();
  }
  back(): boolean {
    const v = this.visits[this.visits.length - 1];
    const depth = getState().history.length;
    if (v && depth > v.depth) { goBack(); return true; }
    if (this.two || this.visits.length < 2) return false;
    this.visits.pop();
    this.visits[this.visits.length - 1].depth = depth;
    this.changed();
    return true;
  }

  api(): DockviewApi {
    const panes = this;
    const panel = (p: Panel) => ({
      id: p.id,
      api: {
        get isActive() { return panes.isVisible(p.id); },
        setActive: () => panes.show(p.id),
        setTitle: (t: string) => { p.title = t; panes.changed(); },
      },
      group: { api: { setSize: () => {} } },
    });
    return {
      width: window.innerWidth,
      get panels() { return panes.panels.map(panel); },
      get activePanel() { return panes.panels.filter((p) => p.id === panes.current()).map(panel)[0]; },
      getPanel: (id: string) => panes.panels.filter((p) => p.id === id).map(panel)[0],
      addPanel: (p: Panel) => { panes.panels.push({ id: p.id, component: p.component, title: p.title }); panes.show(p.id); },
      clear: () => { panes.panels = []; },
      // The desktop's saved layout is neither used nor overwritten.
      fromJSON: () => { throw new Error('no saved layouts on phones'); },
      toJSON: () => ({}),
      onDidLayoutChange: () => ({ dispose: () => {} }),
    } as unknown as DockviewApi;
  }
}

let shown: PhonePanes | null = null;

/** revealPane of store.ts: something the user should see now is in pane
 *  `id`. It stays with the panes in `unless`. Only the last of several in a
 *  row counts, and a pane shown explicitly wins. */
let revealing = 0;
function reveal(id: string, unless?: string[]) {
  const n = ++revealing;
  queueMicrotask(() => {
    if (n !== revealing || !shown || shown.isVisible(id)) return;
    if (!unless?.includes(shown.current())) shown.show(id);
  });
}

function sendKey(to: Element | null | undefined, key: string) {
  to?.dispatchEvent(new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true }));
}

/** The system's back button or gesture (the Android app calls it): closes
 *  what is open, or goes back. False: nothing left to go back from. */
function back(): boolean {
  const modals = document.querySelectorAll('.modal-back');
  if (modals.length) { sendKey(modals[modals.length - 1].firstElementChild, 'Escape'); return true; }
  const s = getState();
  if (s.cveDiff || s.typeHover) { setState({ cveDiff: null, typeHover: null }); return true; }
  const sheet = document.querySelector<HTMLElement>('.phone-sheet-back');
  if (sheet) { sheet.click(); return true; }
  return !!shown && shown.back();
}
(window as unknown as { kraftwerkBack: () => boolean }).kraftwerkBack = back;

function PhoneDock({ components, onReady, extra }: { components: Components; onReady: (e: DockviewReadyEvent) => void; extra: Extra[] }) {
  const [, changed] = useReducer((n: number) => n + 1, 0);
  const panes = useMemo(() => new PhonePanes(changed), []);
  const two = useLayout() === 'phone2';
  panes.two = two;
  const file = useStore((s) => s.session?.path);
  useEffect(() => {
    onReady({ api: panes.api() } as DockviewReadyEvent);
    shown = panes;
    setPaneReveal(reveal);
    return () => { if (shown === panes) shown = null; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  // A new file starts at its first pane.
  useEffect(() => { panes.reset(); }, [panes, file]);
  return (
    <div className="phone-dock">
      {panes.columns().map((c, i) => <Column key={i} panes={panes} column={c} components={components}
                                             extra={!two || i === 1 ? extra : []} />)}
    </div>
  );
}

function Column({ panes, column, components, extra }: { panes: PhonePanes; column: Panel[]; components: Components; extra: Extra[] }) {
  const [more, setMore] = useState(false);
  const body = useRef<HTMLDivElement>(null);
  // Panes with a tab stay mounted once shown (scroll position, graph view).
  const visited = useRef(new Set<string>());
  const active = panes.active(column);
  let tabs = column;
  if (column.length > TABS + 1) {
    const first = PRIMARY.filter((id) => column.some((p) => p.id === id)).slice(0, TABS);
    tabs = column.filter((p) => first.includes(p.id));
  }
  const rest = [...column.filter((p) => !tabs.includes(p) && !extra.some((x) => x.id === p.id))];
  if (tabs.some((p) => p.id === active)) visited.current.add(active);
  const others = rest.length + extra.length > 0;
  const hidden = !tabs.some((p) => p.id === active);
  const activePanel = column.find((p) => p.id === active);
  const label = (p: Panel) => SHORT[p.id] ?? p.title;
  const actions = ACTIONS[active] ?? [];
  return (
    <div className="phone-column">
      <div className="phone-body" ref={body}>
        {column.filter((p) => p.id === active || visited.current.has(p.id)).map((p) => {
          const C = components[p.component] as React.FunctionComponent;
          return <div key={p.id} data-pane={p.id} className={'phone-pane' + (p.id === active ? ' active' : '')}><C /></div>;
        })}
      </div>
      {actions.length > 0 && (
        <div className="phone-actions">
          {actions.map((a) => (
            <button key={a.label} className="btn"
                    onClick={() => {
                      const pane = body.current?.querySelector('.phone-pane.active');
                      sendKey(pane?.querySelector('.cm-content, .vlist') ?? pane, a.key);
                    }}>{a.label}</button>
          ))}
        </div>
      )}
      <div className="phone-tabs" role="tablist">
        {tabs.map((p) => (
          <button key={p.id} role="tab" aria-selected={p.id === active} data-tab={p.id} onClick={() => panes.show(p.id)}>{label(p)}</button>
        ))}
        {others && <button role="tab" aria-selected={hidden} data-tab="more" onClick={() => setMore(true)}>
          {hidden && activePanel ? label(activePanel) : 'More'} ▴</button>}
      </div>
      {more && (
        <div className="phone-sheet-back" onClick={() => setMore(false)}>
          <div className="phone-more">
            {rest.map((p) => <button key={p.id} className="btn" data-tab={p.id} onClick={() => panes.show(p.id)}>{label(p)}</button>)}
            {extra.map((x) => <button key={x.id} className="btn" data-tab={x.id} onClick={x.open}>{x.title}</button>)}
          </div>
        </div>
      )}
    </div>
  );
}

/** The bar at the top: the menu (all of the desktop's toolbar), what is
 *  open, back, go to and lift. */
export function PhoneBar() {
  const session = useStore((s) => s.session);
  const func = useStore((s) => s.func);
  const cursor = useStore((s) => s.cursor);
  const running = useStore((s) => !!s.lift?.running);
  const dialog = useStore((s) => s.dialog);
  const loading = useStore((s) => s.loading);
  const history = useStore((s) => s.history.length);
  useStore((s) => s.demangle);
  useStore((s) => s.names);
  const [menu, setMenu] = useState(false);
  // What the menu opens replaces it.
  useEffect(() => { if (dialog || loading) setMenu(false); }, [dialog, loading]);
  const native = !!session && !session.kind;
  const place = !native ? '' : func ? shownName(displayName(big(func.addr))) : cursor !== null ? hex(cursor) : '';
  return (
    <div className="phone-bar">
      <button className="btn ghost" aria-label="Menu" onClick={() => setMenu(true)}>☰</button>
      <div className="phone-title">
        <div>{place || session?.name || 'Kraftwerk Studio'}</div>
        {place && <small>{session?.name}</small>}
      </div>
      {native && <button className="btn ghost" aria-label="Back" disabled={!history} onClick={goBack}>◀</button>}
      {native && <button className="btn" onClick={() => setState({ dialog: { kind: 'goto' } })}>Go to</button>}
      {native && (running
        ? <button className="btn" onClick={cancelLift}>Cancel</button>
        : <button className="btn primary" onClick={() => { void liftCurrent(true); shown?.show('output'); }}>Lift</button>)}
      {!session && <button className="btn primary" onClick={() => setState({ dialog: { kind: 'open' } })}>Open…</button>}
      {menu && (
        <div className="phone-sheet-back" onClick={(e) => { if (e.target === e.currentTarget) setMenu(false); }}>
          <div className="phone-menu"><Toolbar /></div>
        </div>
      )}
    </div>
  );
}
