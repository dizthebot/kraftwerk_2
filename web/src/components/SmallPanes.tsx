import { useEffect, useState } from 'react';
import { api, big, hex, type Xref } from '../api';
import { navigate, useStore, displayName, shownName } from '../store';
import { VirtualList } from './VirtualList';

export function StringsPane() {
  const session = useStore((s) => s.session);
  const [filter, setFilter] = useState('');
  const [rows, setRows] = useState<[string, string, boolean][]>([]);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (!session) { setRows([]); return; }
    setLoading(true);
    const t = setTimeout(() => {
      api.strings(filter).then(setRows).catch(() => setRows([])).finally(() => setLoading(false));
    }, 250);
    return () => clearTimeout(t);
  }, [filter, session]);

  return (
    <div className="pane">
      <div className="pane-header">
        <input type="text" placeholder="Filter strings…" value={filter} onChange={(e) => setFilter(e.target.value)} />
        {loading && <div className="spinner" />}
      </div>
      <div className="pane-body mono">
        <VirtualList count={rows.length} render={(i, style) => {
          const [a, s, w] = rows[i];
          return (
            <div key={a} style={style} className="vrow frow" onClick={() => navigate(big(a))} title={s}>
              <span className="faddr">{a.replace(/^0x/, '')}</span>
              <span style={{ color: 'var(--fg-dim)', width: '2ch' }}>{w ? 'W' : ''}</span>
              <span style={{ color: 'var(--str)', overflow: 'hidden', textOverflow: 'ellipsis' }}>{JSON.stringify(s)}</span>
            </div>
          );
        }} />
      </div>
      <div className="pane-header" style={{ borderTop: '1px solid var(--border)', borderBottom: 'none', color: 'var(--fg-dim)', fontSize: 12 }}>
        {rows.length}{rows.length >= 200000 ? '+' : ''} strings
      </div>
    </div>
  );
}

export function XrefsPane() {
  const target = useStore((s) => s.xrefsFor);
  const func = useStore((s) => s.func);
  useStore((s) => s.demangle); // names shown demangled
  const [rows, setRows] = useState<Xref[]>([]);
  // the first request after opening waits for the cross-reference index
  const [state, setLoad] = useState<'idle' | 'loading' | 'error'>('idle');
  const [err, setErr] = useState('');
  const addr = target ?? (func ? big(func.addr) : null);

  useEffect(() => {
    if (addr === null) { setRows([]); setLoad('idle'); return; }
    let live = true;
    setRows([]);
    setLoad('loading');
    api.xrefs(addr)
      .then((r) => { if (live) { setRows(r); setLoad('idle'); } })
      .catch((e: any) => { if (live) { setRows([]); setErr(String(e.message ?? e)); setLoad('error'); } });
    return () => { live = false; };
  }, [addr]);

  return (
    <div className="pane">
      <div className="pane-header" style={{ color: 'var(--fg-dim)' }}>
        {addr !== null ? <>References to <b style={{ color: 'var(--func)' }}>{shownName(displayName(addr))}</b> ({hex(addr)}) · {state === 'loading' ? 'looking… (the first time indexes the binary)' : state === 'error' ? err : rows.length}</> : 'Press x in the disassembly'}
      </div>
      <div className="pane-body mono">
        <VirtualList count={rows.length} render={(i, style) => {
          const x = rows[i];
          return (
            <div key={x.from} style={style} className="vrow frow" onClick={() => navigate(big(x.from))}>
              <span className="faddr">{x.from.replace(/^0x/, '')}</span>
              <span style={{ color: x.kind === 'call' ? 'var(--call)' : x.kind === 'jump' ? 'var(--jump)' : 'var(--str)', width: '5ch' }}>{x.kind}</span>
              <span className="fname">{x.functionName}</span>
            </div>
          );
        }} />
      </div>
    </div>
  );
}
