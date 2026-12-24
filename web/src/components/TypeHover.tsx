// A box with a function's type library entry (its declaration, header, DLL,
// notes and parameters, as in the Types pane) while the mouse rests on its
// name: imports and library functions in the disassembly, the pseudo C and
// the Imports pane. Mounted once (App); panes call hoverName / hoverEnd.

import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { api, type TypeEntry } from '../api';
import { getState, setState, useStore } from '../store';
import { showPane } from '../App';

/** The library name of a shown name: "libc.so.6!dlopen", "__imp_CreateFileW",
 *  "dlopen@plt", "KERNEL32.dll!CreateFileW" -> the function's name. */
export function libraryName(shown: string): string {
  let n = shown.trim();
  const bang = n.lastIndexOf('!');
  if (bang >= 0) n = n.slice(bang + 1);
  if (n.startsWith('__imp_')) n = n.slice(6);
  n = n.replace(/@plt$/, '').replace(/@@?[A-Za-z0-9_.]+$/, '');
  return n;
}

// Entries by name (null: not a library function); a session's library.
const cache = new Map<string, TypeEntry | null>();
let cacheSession: unknown = null;
const pending = new Map<string, Promise<TypeEntry | null>>();
function entryFor(name: string): Promise<TypeEntry | null> {
  const s = getState();
  if (cacheSession !== s.session || (cache as any).version !== s.typesVersion) {
    cache.clear();
    pending.clear();
    cacheSession = s.session;
    (cache as any).version = s.typesVersion;
  }
  if (cache.has(name)) return Promise.resolve(cache.get(name)!);
  let p = pending.get(name);
  if (!p) {
    p = api.typeEntry('func', name)
      .then((e) => (e && e.kind === 'func' ? e : null))
      .catch(() => null)
      .then((e) => { cache.set(name, e); pending.delete(name); return e; });
    pending.set(name, p);
  }
  return p;
}

let showTimer: ReturnType<typeof setTimeout> | undefined;
let hideTimer: ReturnType<typeof setTimeout> | undefined;

/** The mouse rests on `shown` at (x, y): after a moment, its entry if the
 *  library has one. */
export function hoverName(shown: string, x: number, y: number) {
  // A tap also "enters" the name, and nothing would leave it.
  if (window.matchMedia('(hover: none)').matches) return;
  const name = libraryName(shown);
  if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) return;
  clearTimeout(hideTimer);
  const cur = getState().typeHover;
  if (cur && cur.name === name) return;
  clearTimeout(showTimer);
  showTimer = setTimeout(() => {
    void entryFor(name).then((e) => {
      if (e) setState({ typeHover: { name, x, y } });
    });
  }, 350);
}

/** The mouse left the name: the box goes (unless it moves onto the box). */
export function hoverEnd() {
  clearTimeout(showTimer);
  clearTimeout(hideTimer);
  hideTimer = setTimeout(() => setState({ typeHover: null }), 200);
}

export function TypeHover() {
  const hover = useStore((s) => s.typeHover);
  const [entry, setEntry] = useState<TypeEntry | null>(null);
  const box = useRef<HTMLDivElement>(null);
  const [pos, setPos] = useState({ left: 0, top: 0 });

  useEffect(() => {
    setEntry(null);
    if (hover) void entryFor(hover.name).then((e) => setEntry(e));
  }, [hover?.name]); // eslint-disable-line react-hooks/exhaustive-deps

  // Below the name, kept inside the window.
  useLayoutEffect(() => {
    if (!hover || !box.current) return;
    const r = box.current.getBoundingClientRect();
    let left = hover.x + 8, top = hover.y + 16;
    if (left + r.width > window.innerWidth - 8) left = Math.max(8, window.innerWidth - r.width - 8);
    if (top + r.height > window.innerHeight - 8) top = Math.max(8, hover.y - r.height - 8);
    setPos({ left, top });
  }, [hover, entry]);

  useEffect(() => {
    const close = (e: KeyboardEvent) => { if (e.key === 'Escape' && getState().typeHover) setState({ typeHover: null }); };
    window.addEventListener('keydown', close, true);
    return () => window.removeEventListener('keydown', close, true);
  }, []);

  if (!hover || !entry) return null;
  const notes: string[] = [];
  if (entry.lib) notes.push(`exported by ${entry.lib}`);
  if (entry.noreturn) notes.push('does not return');
  if (entry.lasterror) notes.push('sets the last error');
  if (entry.variadic) notes.push('variadic');
  if (entry.cc) notes.push(entry.cc);
  const annotated = entry.params?.some((p) => p.dir || p.opt || p.consts);
  const openTypes = (kind: 'func' | 'consts', name: string) => {
    setState({ typeFocus: { kind, name }, typeHover: null });
    showPane('types');
  };
  return (
    <div ref={box} className="type-hover" style={{ left: pos.left, top: pos.top }}
         onMouseEnter={() => clearTimeout(hideTimer)} onMouseLeave={hoverEnd}>
      <div className="types-head">
        {entry.include && <span className="types-include">#include &lt;{entry.include}&gt;</span>}
        {notes.map((n) => <span key={n} className="types-note">{n}</span>)}
      </div>
      <pre className="types-text">{entry.text}</pre>
      {entry.ret_consts && (
        <div className="types-section">Returns values from{' '}
          <span className="types-link types-consts" onClick={() => openTypes('consts', entry.ret_consts!)}>{entry.ret_consts}</span>
        </div>)}
      {annotated && (
        <table className="types-table">
          <tbody>
            {entry.params!.map((p, i) => (
              <tr key={i}>
                <td title={p.type}>{p.name}</td>
                <td>{[p.dir, p.opt ? 'optional' : ''].filter(Boolean).join(', ')}</td>
                <td>{p.consts && <span className="types-link types-consts" onClick={() => openTypes('consts', p.consts!)}>{p.consts}</span>}</td>
              </tr>))}
          </tbody>
        </table>)}
      <div className="type-hover-foot">
        <span className="types-link" onClick={() => openTypes('func', entry.name)}>open in Types</span>
        <span className="types-dim">{entry.library}</span>
      </div>
    </div>
  );
}
