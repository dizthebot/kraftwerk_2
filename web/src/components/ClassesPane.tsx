// C++ classes from the binary's RTTI: bases, vtables and the virtual
// function in each slot. Click a class to open it, a vtable to go there,
// a method to open it (disassembly and its lift, like the function list).

import { useEffect, useMemo, useState } from 'react';
import { api, big, type RttiClass } from '../api';
import { navigate, openFunction, useStore, shownName } from '../store';
import { VirtualList } from './VirtualList';

type Row =
  | { k: 'class'; c: RttiClass; open: boolean }
  | { k: 'base'; text: string }
  | { k: 'vtable'; addr: string; text: string }
  | { k: 'slot'; addr: string; i: number; name: string }
  | { k: 'info'; addr: string; text: string };

export function ClassesPane() {
  const session = useStore((s) => s.session);
  useStore((s) => s.demangle);
  const [classes, setClasses] = useState<RttiClass[]>([]);
  const [loading, setLoading] = useState(false);
  const [filter, setFilter] = useState('');
  const [open, setOpen] = useState<Set<string>>(new Set());

  useEffect(() => {
    if (!session) { setClasses([]); return; }
    setLoading(true);
    api.rtti().then(setClasses).catch(() => setClasses([])).finally(() => setLoading(false));
  }, [session]);

  const rows = useMemo(() => {
    const f = filter.toLowerCase();
    const out: Row[] = [];
    for (const c of classes) {
      if (f && !c.name.toLowerCase().includes(f)) continue;
      const key = c.typeInfo ?? c.name;
      const isOpen = open.has(key);
      out.push({ k: 'class', c, open: isOpen });
      if (!isOpen) continue;
      if (c.typeInfo) out.push({ k: 'info', addr: c.typeInfo, text: `type info ${c.decorated}` });
      for (const b of c.bases)
        out.push({ k: 'base', text: `${b.virtual ? 'virtual ' : ''}${b.name}${b.offset ? ` @+${b.offset}` : ''}` });
      for (const v of c.vtables) {
        out.push({ k: 'vtable', addr: v.addr, text: `vtable${v.offset ? ` at +${v.offset}` : ''}${v.forBase ? ` for ${v.forBase}` : ''} · ${v.slots.length} slots` });
        v.slots.forEach(([a, n], i) => out.push({ k: 'slot', addr: a, i, name: n }));
      }
    }
    return out;
  }, [classes, filter, open]);

  const toggle = (c: RttiClass) => {
    const key = c.typeInfo ?? c.name;
    const n = new Set(open);
    if (n.has(key)) n.delete(key); else n.add(key);
    setOpen(n);
  };
  const shown = rows.filter((r) => r.k === 'class').length;

  return (
    <div className="pane">
      <div className="pane-header">
        <input type="text" placeholder="Filter classes…" value={filter} onChange={(e) => setFilter(e.target.value)} />
        {loading && <div className="spinner" />}
      </div>
      <div className="pane-body mono">
        <VirtualList count={rows.length} render={(i, style) => {
          const r = rows[i];
          if (r.k === 'class')
            return (
              <div key={i} style={style} className="vrow frow" onClick={() => toggle(r.c)} title={r.c.decorated}>
                <span style={{ color: 'var(--fg-dim)', width: '2ch' }}>{r.open ? '▾' : '▸'}</span>
                <span className="fname" style={{ color: 'var(--func)' }}>{r.c.name}</span>
                <span style={{ color: 'var(--fg-dim)', marginLeft: 8 }}>
                  {r.c.bases.length ? `: ${r.c.bases[0].name}${r.c.bases.length > 1 ? ` +${r.c.bases.length - 1}` : ''}` : ''}
                </span>
              </div>
            );
          if (r.k === 'base')
            return <div key={i} style={style} className="vrow"><span style={{ paddingLeft: '3ch', color: 'var(--fg-dim)' }}>base </span><span>{r.text}</span></div>;
          if (r.k === 'slot')
            return (
              <div key={i} style={style} className="vrow frow" onClick={() => void openFunction(big(r.addr))}
                   title="Open (disassembly and pseudo C)">
                <span style={{ paddingLeft: '5ch', color: 'var(--fg-dim)', width: '10ch' }}>[{r.i}]</span>
                <span className="faddr">{r.addr.replace(/^0x/, '')}</span>
                <span className="fname">{shownName(r.name)}</span>
              </div>
            );
          return (
            <div key={i} style={style} className="vrow frow" onClick={() => navigate(big(r.addr))}>
              <span style={{ paddingLeft: '3ch', color: r.k === 'vtable' ? 'var(--str)' : 'var(--fg-dim)' }}>{r.text}</span>
              <span className="faddr" style={{ marginLeft: 8 }}>{r.addr.replace(/^0x/, '')}</span>
            </div>
          );
        }} />
      </div>
      <div className="pane-header" style={{ borderTop: '1px solid var(--border)', borderBottom: 'none', color: 'var(--fg-dim)', fontSize: 12 }}>
        {loading ? 'reading RTTI…' : classes.length ? `${shown} of ${classes.length} classes` : 'no RTTI in this binary'}
      </div>
    </div>
  );
}
