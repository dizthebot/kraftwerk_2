import { useMemo, useRef, useState } from 'react';
import { big } from '../api';
import { argText, openFunction, setDemangle, setState, useStore, walkToFunction } from '../store';
import { VirtualList, type VirtualListHandle } from './VirtualList';

type Sort = 'addr' | 'name' | 'size' | 'args';

const CRYPTO_TAGS = new Set([
  'aes', 'sha256', 'sha512', 'sha1', 'sha3', 'md5', 'chacha', 'rc4', 'tea', 'crc32', 'crypto',
]);

const TAG_META: Record<string, { label?: string; cls: string; desc: string }> = {
  aes:      { cls: 'crypto', desc: 'AES cipher (AES-NI / ARMv8 AES instructions, S-box/T-tables, or AES API)' },
  sha256:   { cls: 'crypto', desc: 'SHA-256 hash (SHA instructions, IV/K constants, or SHA-256 API)' },
  sha512:   { cls: 'crypto', desc: 'SHA-512 hash (SHA-512 instructions, IV/K constants, or SHA-512 API)' },
  sha1:     { cls: 'crypto', desc: 'SHA-1 hash (SHA-1 instructions, constants, or SHA-1 API)' },
  sha3:     { cls: 'crypto', desc: 'SHA-3 / Keccak (ARMv8.2 SHA3 instructions or Keccak round constants)' },
  md5:      { cls: 'crypto', desc: 'MD5 hash (MD5 IV/T-table constants or MD5 API)' },
  chacha:   { cls: 'crypto', desc: 'ChaCha20 / Salsa20 stream cipher constants or API' },
  rc4:      { cls: 'crypto', desc: 'RC4 stream cipher (S-box KSA/PRGA loop or RC4 API)' },
  tea:      { cls: 'crypto', desc: 'TEA / XTEA cipher constants' },
  crc32:    { cls: 'crypto', desc: 'CRC32 checksum (CRC32 instructions, polynomial, or lookup table)' },
  crypto:   { cls: 'crypto', desc: 'Cryptographic primitive or crypto API call (GHASH/PMULL/RNG/SM3/SM4/CommonCrypto/OpenSSL)' },
  vm:       { label: 'VM', cls: 'vm', desc: 'Virtual machine interpreter or bytecode dispatch loop' },
  obf:      { cls: 'obf', desc: 'Obfuscated control flow or encrypted indirect thunk' },
  mba:      { label: 'MBA', cls: 'mba', desc: 'Mixed Boolean-arithmetic (MBA) expressions: dense bitwise/arithmetic code, or a lift found MBA slices' },
  deobf:    { label: 'deobf', cls: 'deobf', desc: 'Deobfuscated: a stored lift simplified MBA expressions or proved opaque predicates' },
  simd:     { cls: 'simd', desc: 'Vectorized SIMD arithmetic (AVX/SSE/NEON)' },
  syscall:  { cls: 'sys', desc: 'Direct system call instruction (syscall / svc / int 0x80)' },
  'anti-dbg': { cls: 'obf', desc: 'Timing or anti-debugging check (rdtsc / cntvct / ptrace / IsDebuggerPresent)' },
  lifted:   { cls: 'lifted', desc: 'Already lifted: a stored lift opens without lifting again' },
};

/** Tags from the analysis (not the "lifted" state). */
const isAnalysisTag = (t: string) => t !== 'lifted' && t !== 'deobf';

function tagMatches(tags: string[] | undefined, query: string): boolean {
  if (!tags || tags.length === 0) return false;
  for (const t of tags) {
    if (t.includes(query)) return true;
    if (query === 'crypto' && CRYPTO_TAGS.has(t)) return true;
  }
  return false;
}

export function FunctionsPane() {
  const functions = useStore((s) => s.functions);
  const func = useStore((s) => s.func);
  const summaries = useStore((s) => s.summaries);
  const selected = useStore((s) => s.selectedFunctions);
  // Shift+click marks from here (the last function clicked).
  const anchor = useRef<string | null>(null);
  const [filter, setFilter] = useState('');
  const [sort, setSort] = useState<Sort>('addr');
  // Show C++ names demangled, here and in every other view.
  const demangle = useStore((s) => s.demangle);
  const toggleDemangle = setDemangle;
  const shown = (f: { name: string; demangled?: string }) => (demangle && f.demangled) || f.name;

  const taggedCount = useMemo(
    () => functions.reduce((acc, x) => acc + (x.tags?.some(isAnalysisTag) ? 1 : 0), 0),
    [functions],
  );
  const liftedCount = useMemo(
    () => functions.reduce((acc, x) => acc + (x.tags?.includes('lifted') ? 1 : 0), 0),
    [functions],
  );

  const rows = useMemo(() => {
    const f = filter.trim().toLowerCase();
    let r = f ? functions.filter((x) => x.name.toLowerCase().includes(f) || x.addr.includes(f) ||
                                       (x.demangled ?? '').toLowerCase().includes(f) ||
                                       tagMatches(x.tags, f)) : functions.slice();
    if (sort === 'name') r.sort((a, b) => shown(a).localeCompare(shown(b)));
    else if (sort === 'size') r.sort((a, b) => b.size - a.size);
    else if (sort === 'args') {
      const n = (a: string) => { const s = summaries.get(a); return s ? s.intArgs + s.fpArgs + s.stackArgs : -1; };
      r.sort((a, b) => n(b.addr) - n(a.addr));
    }
    return r;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [functions, filter, sort, summaries, demangle]);

  const rename = (addr: string) => setState({ dialog: { kind: 'rename', addr: big(addr) } });

  // Arrow keys walk the list (PageUp/PageDown by a page, Home/End), Enter
  // opens the function at once.
  const list = useRef<VirtualListHandle>(null);
  const onKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'Escape' && selected.size) { setState({ selectedFunctions: new Set() }); e.preventDefault(); e.stopPropagation(); return; }
    if (e.key === 'a' && (e.ctrlKey || e.metaKey) && rows.length) {
      // Ctrl+A marks every function shown (the filter applies).
      setState({ selectedFunctions: new Set(rows.map((r) => r.addr)) });
      e.preventDefault();
      e.stopPropagation();
      return;
    }
    if (!rows.length || e.altKey || e.ctrlKey || e.metaKey) return;
    const cur = func ? rows.findIndex((r) => r.addr === func.addr) : -1;
    const el = list.current?.element();
    const page = Math.max(1, Math.floor((el?.clientHeight ?? 400) / (list.current?.rowHeight ?? 20)) - 1);
    let i: number;
    switch (e.key) {
      case 'ArrowDown': i = cur < 0 ? 0 : cur + 1; break;
      case 'ArrowUp': i = cur < 0 ? 0 : cur - 1; break;
      case 'PageDown': i = cur < 0 ? 0 : cur + page; break;
      case 'PageUp': i = cur < 0 ? 0 : cur - page; break;
      case 'Home': i = 0; break;
      case 'End': i = rows.length - 1; break;
      case 'Enter':
        if (cur >= 0) { e.preventDefault(); openFunction(big(rows[cur].addr)); }
        return;
      default: return;
    }
    e.preventDefault();
    e.stopPropagation();
    i = Math.max(0, Math.min(rows.length - 1, i));
    if (i === cur) return;
    list.current?.reveal(i);
    walkToFunction(big(rows[i].addr));
  };
  const toggleTagFilter = (tag: string) => setFilter((cur) => cur.trim().toLowerCase() === tag ? '' : tag);

  return (
    <div className="pane">
      <div className="pane-header">
        <input type="text" placeholder="Filter functions or tags…" value={filter} onChange={(e) => setFilter(e.target.value)}
               onKeyDown={(e) => {
                 // down/up from the filter: into the (filtered) list
                 if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
                   onKeyDown(e);
                   list.current?.element()?.focus();
                 }
               }} />
        <select value={sort} onChange={(e) => setSort(e.target.value as Sort)} title="Sort">
          <option value="addr">by address</option>
          <option value="name">by name</option>
          <option value="size">by size</option>
          <option value="args">by arguments</option>
        </select>
        <label style={{ color: 'var(--fg-dim)' }} title="Show C++ names demangled in all views">
          <input type="checkbox" checked={demangle} onChange={(e) => toggleDemangle(e.target.checked)} /> demangle
        </label>
      </div>
      <div className="frow fhead mono">
        <span className="faddr">address</span>
        <span className="fname">name</span>
        <span className="fargs" title="Arguments the function reads (registers + stack slots); ? = not reliable. Run Analyze all, or lift with callee arity.">args</span>
        <span className="fret">ret</span>
        <span className="fsize">size</span>
      </div>
      <div className="pane-body mono">
        {functions.length === 0 ? <div className="empty">No functions</div> : (
          <VirtualList
            ref={list}
            onKeyDown={onKeyDown}
            count={rows.length}
            render={(i, style) => {
              const f = rows[i];
              const current = func?.addr === f.addr;
              const s = summaries.get(f.addr);
              const tagsLine = f.tags && f.tags.length
                ? '\nTags: ' + f.tags.map((t) => TAG_META[t]?.label ?? t).join(', ')
                : '';
              const tip = `${f.name}${f.demangled ? `\n${f.demangled}` : ''}\n${f.addr}, ${f.size} bytes, ${f.insns} instructions` +
                tagsLine +
                (s ? `\n${s.proto}${s.complete ? '' : `\nnot reliable: ${s.source}`}` : '') +
                '\nDouble-click or right-click to rename; Ctrl/Shift+click to mark (Name functions)';
              return (
                <div key={f.addr} style={style} className={'vrow frow' + (current ? ' cursor current' : '') + (selected.has(f.addr) ? ' selected' : '')}
                     onMouseDown={(e) => { if (e.shiftKey) e.preventDefault(); /* no text selection */ }}
                     onClick={(e) => {
                       // the list keeps the keyboard focus for the arrow keys
                       (e.currentTarget.closest('[tabindex]') as HTMLElement | null)?.focus();
                       if (e.ctrlKey || e.metaKey) {
                         // Ctrl/Cmd+click marks or unmarks (e.g. for Name functions)
                         const next = new Set(selected);
                         if (next.has(f.addr)) next.delete(f.addr); else next.add(f.addr);
                         // the open function is the start of a selection
                         if (!selected.size && func && func.addr !== f.addr && !next.has(func.addr) && rows.some((r) => r.addr === func.addr)) next.add(func.addr);
                         setState({ selectedFunctions: next });
                         anchor.current = f.addr;
                         return;
                       }
                       if (e.shiftKey) {
                         const from = rows.findIndex((r) => r.addr === (anchor.current ?? func?.addr));
                         const lo = Math.min(from < 0 ? i : from, i), hi = Math.max(from < 0 ? i : from, i);
                         const next = new Set(selected);
                         for (let k = lo; k <= hi; ++k) next.add(rows[k].addr);
                         setState({ selectedFunctions: next });
                         return;
                       }
                       if (selected.size) setState({ selectedFunctions: new Set() });
                       anchor.current = f.addr;
                       openFunction(big(f.addr));
                     }}
                     onDoubleClick={() => rename(f.addr)}
                     onContextMenu={(e) => { e.preventDefault(); rename(f.addr); }}
                     title={tip}>
                  <span className="faddr">{f.addr.replace(/^0x/, '')}</span>
                  <span className="fname-wrap">
                    <span className="fname">{shown(f)}</span>
                    {f.tags && f.tags.length > 0 && (
                      <span className="ftags">
                        {f.tags.map((t) => {
                          const m = TAG_META[t];
                          return (
                            <span
                              key={t}
                              className={'ftag ftag-' + (m?.cls ?? 'crypto')}
                              title={(m?.desc ?? t) + '\nClick to filter by ' + t}
                              onClick={(e) => { e.stopPropagation(); toggleTagFilter(t); }}
                            >
                              {m?.label ?? t}
                            </span>
                          );
                        })}
                      </span>
                    )}
                  </span>
                  <span className={'fargs' + (s && !s.complete ? ' unsure' : '')}>{argText(s)}</span>
                  <span className="fret">{s ? (s.returnsRax ? 'i64' : s.returnsFP === 64 ? 'f64' : s.returnsFP === 32 ? 'f32' : 'void') : ''}</span>
                  <span className="fsize">{f.size}</span>
                </div>
              );
            }}
          />
        )}
      </div>
      <div className="pane-header" style={{ borderTop: '1px solid var(--border)', borderBottom: 'none', color: 'var(--fg-dim)', fontSize: 12 }}>
        {rows.length} of {functions.length}
        {selected.size > 0 && <> · <span style={{ color: 'var(--fg)' }}>{selected.size} marked</span>{' '}
          <a className="addr-link" style={{ fontFamily: 'inherit' }} title="Unmark (Esc)" onClick={() => setState({ selectedFunctions: new Set() })}>clear</a></>}
        {taggedCount ? ` · ${taggedCount} tagged` : ''}
        {liftedCount ? ` · ${liftedCount} lifted` : ''}
        {summaries.size ? ` · ${summaries.size} signatures` : ''}
      </div>
    </div>
  );
}
