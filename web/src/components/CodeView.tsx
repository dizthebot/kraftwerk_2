// Read-only CodeMirror view for lifted code: an address gutter from the
// server's line map, highlighting of the lines that belong to the cursor's
// instruction, and click-to-navigate.

import { hoverEnd, hoverName } from './TypeHover';
import { useEffect, useRef } from 'react';
import { EditorState, RangeSetBuilder, StateEffect, StateField, type Extension } from '@codemirror/state';
import {
  Decoration, type DecorationSet, EditorView, GutterMarker, gutter, keymap,
  lineNumbers, drawSelection, highlightActiveLine, WidgetType,
} from '@codemirror/view';
import { syntaxHighlighting, foldGutter } from '@codemirror/language';
import { search, searchKeymap, highlightSelectionMatches } from '@codemirror/search';
import { defaultKeymap } from '@codemirror/commands';
import { highlightStyle } from '../lang/languages';

class AddrMarker extends GutterMarker {
  constructor(readonly text: string) { super(); }
  eq(o: AddrMarker) { return o.text === this.text; }
  toDOM() { const s = document.createElement('span'); s.textContent = this.text; return s; }
}

const setHighlight = StateEffect.define<string | null>();

function highlightField(addrs: string[]) {
  return StateField.define<DecorationSet>({
    create: () => Decoration.none,
    update(deco, tr) {
      for (const e of tr.effects)
        if (e.is(setHighlight)) {
          const b = new RangeSetBuilder<Decoration>();
          if (e.value) {
            for (let i = 0; i < addrs.length && i < tr.state.doc.lines; ++i)
              if (addrs[i] === e.value) {
                const line = tr.state.doc.line(i + 1);
                b.add(line.from, line.from, Decoration.line({ class: 'cm-addr-line' }));
              }
          }
          return b.finish();
        }
      return deco.map(tr.changes);
    },
    provide: (f) => EditorView.decorations.from(f),
  });
}

/** A range to mark: 1-based line, byte column and length (UTF-8, as the
 *  server counts), with a tooltip. */
export interface TextMark { line: number; col: number; len: number; title: string; className?: string }

/** UTF-16 offset in `s` of UTF-8 byte offset `bytes`. */
function charOffset(s: string, bytes: number): number {
  let b = 0, i = 0;
  while (i < s.length && b < bytes) {
    const cp = s.codePointAt(i)!;
    b += cp < 0x80 ? 1 : cp < 0x800 ? 2 : cp < 0x10000 ? 3 : 4;
    i += cp >= 0x10000 ? 2 : 1;
  }
  return i;
}

function markDecorations(marks: TextMark[]): Extension {
  return EditorView.decorations.compute([], (state) => {
    const b = new RangeSetBuilder<Decoration>();
    const sorted = [...marks].sort((x, y) => x.line - y.line || x.col - y.col);
    for (const m of sorted) {
      if (m.line < 1 || m.line > state.doc.lines) continue;
      const line = state.doc.line(m.line);
      const from = line.from + charOffset(line.text, m.col);
      const to = line.from + charOffset(line.text, m.col + m.len);
      if (to <= from) continue;
      b.add(from, to, Decoration.mark({ class: m.className ?? 'cm-text-mark', attributes: { title: m.title } }));
    }
    return b.finish();
  });
}

/** A bubble in the gutter at the lines of one address (CVE evidence). */
export interface LineBadge { label: string; className: string; title: string; onClick: (x: number, y: number) => void }

class BadgeMarker extends GutterMarker {
  constructor(readonly badge: LineBadge) { super(); }
  eq(o: GutterMarker) { return o instanceof BadgeMarker && o.badge === this.badge; }
  toDOM() {
    const el = document.createElement('span');
    el.className = this.badge.className;
    el.textContent = this.badge.label;
    el.title = this.badge.title;
    el.onmousedown = (e) => { e.stopPropagation(); e.preventDefault(); };
    el.onclick = (e) => { e.stopPropagation(); this.badge.onClick(e.clientX, e.clientY); };
    return el;
  }
}

/** Normalized hex for matching line addresses ("0x0201230" -> "0x201230"). */
const normHex = (a: string) => { try { return '0x' + BigInt(a).toString(16); } catch { return a; } };

/** A gutter column with the bubbles (always visible, unlike line ends of
 *  wide code): on the first line of each address that has one. */
function badgeGutter(lineAddrs: string[], badges: Map<string, LineBadge>): Extension {
  const firstLine = new Map<number, LineBadge>();
  const seen = new Set<string>();
  lineAddrs.forEach((a, i) => {
    if (!a) return;
    const key = normHex(a);
    const badge = badges.get(key);
    if (!badge || seen.has(key)) return;
    seen.add(key);
    firstLine.set(i + 1, badge);
  });
  return gutter({
    class: 'cm-cve-gutter',
    lineMarker(v, line) {
      const b = firstLine.get(v.state.doc.lineAt(line.from).number);
      return b ? new BadgeMarker(b) : null;
    },
  });
}

/** A mangled C++ name shown demangled (the document keeps the mangled
 *  name: copy, search and renames see that). A link if `addr` is set. */
class DemangledName extends WidgetType {
  constructor(readonly text: string, readonly mangled: string, readonly addr?: string) { super(); }
  eq(o: DemangledName) { return o.text === this.text && o.mangled === this.mangled && o.addr === this.addr; }
  toDOM() {
    const el = document.createElement('span');
    el.textContent = this.text;
    el.className = this.addr ? 'cm-demangled cm-func-link' : 'cm-demangled';
    el.title = this.addr ? `${this.mangled} (${this.addr}) — click to jump` : this.mangled;
    if (this.addr) el.setAttribute('data-func-addr', this.addr);
    return el;
  }
  // Clicks reach the editor's handlers (function links, address clicks).
  ignoreEvent() { return false; }
}

const isIdStart = (c: string) => (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c === '_';
const isIdChar = (c: string) => isIdStart(c) || (c >= '0' && c <= '9');

/** Function links (`funcLinks`, the C view) and demangled names
 *  (`demangled`, any view) on identifiers. Without links every identifier
 *  is a candidate; with links the C rules apply (no strings or preprocessor
 *  lines; comments get demangled names but no links). */
function nameDecorations(
  funcLinks: Map<string, bigint> | undefined,
  demangled: ReadonlyMap<string, string> | undefined,
  currentFuncAddr?: bigint,
  localVars?: Set<string>,
  dataLinks?: DataLinks,
): Extension {
  return EditorView.decorations.compute([], (state) => {
    const b = new RangeSetBuilder<Decoration>();
    for (let ln = 1; ln <= state.doc.lines; ++ln) {
      const line = state.doc.line(ln);
      const t = line.text;
      if (funcLinks && t.startsWith('#')) continue;
      let i = 0;
      const n = t.length;
      // In a // comment: names are still demangled, but not linked.
      let comment = false;
      while (i < n) {
        const ch = t[i];
        if (funcLinks && !comment) {
          // Code: skip string/char literals; a // comment ends the links.
          if (ch === '/' && t[i + 1] === '/') {
            comment = true;
            i += 2;
            continue;
          }
          if (ch === '"' || ch === "'") {
            const q = ch;
            ++i;
            while (i < n && t[i] !== q) {
              if (t[i] === '\\') ++i;
              ++i;
            }
            ++i;
            continue;
          }
        }
        if (!isIdStart(ch)) {
          // Digits that start a number are not an identifier's start, except
          // hex literals that fall inside a mapped segment of the binary
          // (e.g. `*(uint64_t *)0x1425f1dc0`), which link to the disassembly.
          if (ch >= '0' && ch <= '9') {
            const numStart = i;
            while (i < n && isIdChar(t[i])) ++i;
            if (!comment && dataLinks?.segments?.length) {
              const tok = t.slice(numStart, i);
              if (/^0[xX][0-9a-fA-F]{4,16}[uUlL]*$/.test(tok)) {
                try {
                  const val = BigInt(tok.replace(/[uUlL]+$/, ''));
                  const seg = dataLinks.segments.find((s) => val >= s.start && val < s.end);
                  if (seg) {
                    const h = '0x' + val.toString(16);
                    b.add(line.from + numStart, line.from + i, Decoration.mark({
                      class: 'cm-func-link cm-data-link',
                      attributes: { 'data-data-addr': h, title: `${tok} (${seg.name}) — click to show in the disassembly` },
                    }));
                  }
                } catch { /* ignore */ }
              }
            }
          } else {
            ++i;
          }
          continue;
        }
        const start = i;
        while (i < n && isIdChar(t[i])) ++i;
        const id = t.slice(start, i);
        const dem = demangled?.get(id);
        // Data: this->vftable[i] -> slot i of the class's vtable (C++
        // RTTI), named data (vftables, type descriptors, renamed globals),
        // g_<address>.
        if (!comment && !localVars?.has(id) && (dataLinks || funcLinks)) {
          let data: bigint | undefined;
          let end = i;
          const g = funcLinks ? /^g_([0-9a-fA-F]+)$/.exec(id) : null;
          if (g) {
            data = BigInt('0x' + g[1]);
          } else if (id === 'vftable' && dataLinks?.vftable && t.slice(Math.max(0, start - 6), start) === 'this->') {
            data = dataLinks.vftable.addr;
            const m = /^\[(\d+)\]/.exec(t.slice(i));
            if (m) {
              data += BigInt(m[1]) * BigInt(dataLinks.vftable.ptr);
              end = i + m[0].length;
            }
          } else if (dataLinks && t.slice(Math.max(0, start - 2), start) !== '->' && t[start - 1] !== '.') {
            data = dataLinks.names.get(id);
          }
          if (data !== undefined) {
            const h = '0x' + data.toString(16);
            b.add(line.from + start, line.from + end, Decoration.mark({
              class: 'cm-func-link cm-data-link',
              attributes: { 'data-data-addr': h, title: `${t.slice(start, end)} (${h}) — click to show in the disassembly` },
            }));
            i = end;
            continue;
          }
        }
        let hexAddr: string | undefined;
        if (funcLinks && !comment && !localVars?.has(id)) {
          let addr = funcLinks.get(id);
          if (addr === undefined) {
            const sub = /^sub_([0-9a-fA-F]+)$/.exec(id);
            if (sub) {
              try { addr = BigInt('0x' + sub[1]); } catch { /* ignore */ }
            }
          }
          // Skip the function's own top-level definition header (unindented line).
          if (addr !== undefined && !(currentFuncAddr !== undefined && addr === currentFuncAddr && !/^\s/.test(t))) {
            // Require call syntax `id(` or an unambiguous symbol (`sub_...`, `__imp_...`).
            let j = i;
            while (j < n && (t[j] === ' ' || t[j] === '\t')) ++j;
            const isCall = t[j] === '(';
            const isExplicitFunc = /^sub_[0-9a-fA-F]+$/.test(id) || id.startsWith('__imp_');
            const isAddressOf = t[start - 1] === '&'; // a function pointer: &name
            if (isCall || isExplicitFunc || isAddressOf) hexAddr = '0x' + addr.toString(16);
          }
        }
        if (dem) {
          b.add(line.from + start, line.from + i,
                Decoration.replace({ widget: new DemangledName(dem, id, hexAddr) }));
        } else if (hexAddr) {
          b.add(line.from + start, line.from + i, Decoration.mark({
            class: 'cm-func-link',
            attributes: { 'data-func-addr': hexAddr, title: `${id} (${hexAddr}) — click to jump` },
          }));
        }
      }
    }
    return b.finish();
  });
}

/** C++ (RTTI) data links in the C view: named data, the vtable of the
 *  class `this` points to (this->vftable[i]: its slot i), and mapped segments
 *  so raw hex addresses like `0x1425f1dc0` are clickable. */
export interface DataLinks {
  names: Map<string, bigint>;
  vftable?: { addr: bigint; ptr: number };
  segments?: { start: bigint; end: bigint; name: string }[];
}

export interface CodeViewProps {
  text: string;
  addrs?: string[];
  /** Debug info: the source line of each line ("file.c:12"), shown in a
   *  gutter where it changes. */
  srcLines?: string[];
  language: Extension;
  highlight?: string | null;     // hex address
  onAddrClick?: (hex: string) => void;
  /** Map of function identifier -> address; matching calls become clickable links. */
  funcLinks?: Map<string, bigint>;
  /** Address of the currently displayed function (skips its own header line). */
  currentFuncAddr?: bigint;
  /** Parameter / local variable names of the current function (never linked). */
  localVars?: string[];
  /** Mangled -> demangled names to show instead (with "demangle" on). */
  demangled?: ReadonlyMap<string, string>;
  /** Jump to a clicked function link. */
  onFuncClick?: (addr: bigint) => void;
  /** Links to data (C++ RTTI vtables) and where a click on one goes. */
  dataLinks?: DataLinks;
  onDataClick?: (addr: bigint) => void;
  showLineNumbers?: boolean;
  marks?: TextMark[];
  /** Bubbles in a gutter next to the lines, by normalized hex address. */
  lineBadges?: Map<string, LineBadge>;
  /** N on an identifier (the word at the cursor): rename it. `line` and
   *  `col` (1-based, UTF-16 units) are where the cursor is. */
  onRenameWord?: (word: string, line: number, col: number) => void;
  /** y on a word (the C view: set a variable's type); false: not handled. */
  onTypeWord?: (word: string) => boolean;
  /** Scroll to this 1-based line (and select it) when it changes. */
  scrollToLine?: { line: number; seq: number };
  /** The cursor moved to this 1-based line. */
  onCursorLine?: (line: number) => void;
}

export function CodeView({ text, addrs, srcLines, language, highlight, onAddrClick, funcLinks, currentFuncAddr, localVars, demangled, onFuncClick, dataLinks, onDataClick, showLineNumbers = true, marks, lineBadges, onRenameWord, onTypeWord, scrollToLine, onCursorLine }: CodeViewProps) {
  const host = useRef<HTMLDivElement>(null);
  const view = useRef<EditorView | null>(null);
  const clickRef = useRef(onAddrClick);
  clickRef.current = onAddrClick;
  const funcClickRef = useRef(onFuncClick);
  funcClickRef.current = onFuncClick;
  const dataClickRef = useRef(onDataClick);
  dataClickRef.current = onDataClick;
  const renameRef = useRef(onRenameWord);
  renameRef.current = onRenameWord;
  const typeRef = useRef(onTypeWord);
  typeRef.current = onTypeWord;
  const cursorRef = useRef(onCursorLine);
  cursorRef.current = onCursorLine;
  const addrRef = useRef<string[]>(addrs ?? []);

  useEffect(() => {
    if (!host.current) return;
    const lineAddrs = addrs ?? [];
    addrRef.current = lineAddrs;
    const exts: Extension[] = [
      EditorState.readOnly.of(true),
      EditorView.editable.of(false),
      // Read-only content takes no keyboard focus by itself: without it a
      // key (n on a variable, Ctrl+F) goes to the page's shortcuts.
      EditorView.contentAttributes.of({ tabindex: '0' }),
      drawSelection(),
      highlightActiveLine(),
      language,
      syntaxHighlighting(highlightStyle),
      search({ top: true }),
      highlightSelectionMatches(),
      keymap.of([{
        key: 'y',
        run: (v) => {
          if (!typeRef.current) return false;
          const w = v.state.wordAt(v.state.selection.main.head);
          if (!w) return false;
          return typeRef.current(v.state.sliceDoc(w.from, w.to));
        },
      }, {
        key: 'n',
        run: (v) => {
          if (!renameRef.current) return false;
          const w = v.state.wordAt(v.state.selection.main.head);
          if (!w) return false;
          const word = v.state.sliceDoc(w.from, w.to);
          if (!/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(word)) return false;
          const head = v.state.selection.main.head;
          const line = v.state.doc.lineAt(head);
          renameRef.current(word, line.number, head - line.from + 1);
          return true;
        },
      }, ...searchKeymap, ...defaultKeymap]),
      highlightField(lineAddrs),
      EditorView.updateListener.of((u) => {
        if (u.selectionSet && cursorRef.current)
          cursorRef.current(u.state.doc.lineAt(u.state.selection.main.head).number);
      }),
      EditorView.domEventHandlers({
        // A called name under the mouse: its type library entry (TypeHover).
        mousemove(e, v) {
          const pos = v.posAtCoords({ x: e.clientX, y: e.clientY }, false);
          const w = pos == null ? null : v.state.wordAt(pos);
          if (!w) { hoverEnd(); return false; }
          const word = v.state.sliceDoc(w.from, w.to);
          const after = v.state.sliceDoc(w.to, Math.min(w.to + 2, v.state.doc.length)).trimStart();
          if (after.startsWith('(') && /^[A-Za-z_][A-Za-z0-9_]*$/.test(word)) hoverName(word, e.clientX, e.clientY);
          else hoverEnd();
          return false;
        },
        mouseleave() { hoverEnd(); return false; },
        mousedown(e, v) {
          if (e.button !== 0 || e.detail < 1) return false;
          if ((e.target as HTMLElement | null)?.closest('.cm-func-link') && e.detail === 1 && !e.altKey)
            return false;
          const pos = v.posAtCoords({ x: e.clientX, y: e.clientY });
          if (pos == null) return false;
          const line = v.state.doc.lineAt(pos).number;
          const a = addrRef.current[line - 1];
          if (a && clickRef.current && (e.detail >= 2 || e.altKey)) clickRef.current(a);
          return false;
        },
        click(e, v) {
          if (e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return false;
          // The editor leaves taps to the browser, which has no caret in
          // read-only text. A tap selects the word (what the buttons for n
          // and y act on; its other uses are highlighted) and syncs the
          // line's address, as a double click does.
          if ((e as PointerEvent).pointerType === 'touch' && !(e.target as HTMLElement | null)?.closest('.cm-func-link')) {
            const pos = v.posAtCoords({ x: e.clientX, y: e.clientY });
            if (pos == null) return false;
            const w = v.state.wordAt(pos);
            v.dispatch({ selection: w ? { anchor: w.from, head: w.to } : { anchor: pos } });
            const a = addrRef.current[v.state.doc.lineAt(pos).number - 1];
            if (a && clickRef.current) clickRef.current(a);
            return false;
          }
          if ((e as PointerEvent).pointerType !== 'touch' && v.state.selection.main.from !== v.state.selection.main.to) return false;
          const el = (e.target as HTMLElement | null)?.closest('.cm-func-link') as HTMLElement | null;
          const d = el?.getAttribute('data-data-addr');
          if (d && dataClickRef.current) {
            e.preventDefault();
            e.stopPropagation();
            try { dataClickRef.current(BigInt(d)); } catch { /* ignore */ }
            return true;
          }
          const a = el?.getAttribute('data-func-addr');
          if (!a || !funcClickRef.current) return false;
          e.preventDefault();
          e.stopPropagation();
          try { funcClickRef.current(BigInt(a)); } catch { /* ignore */ }
          return true;
        },
      }),
    ];
    // Line numbers first (leftmost), then the instruction addresses.
    if (showLineNumbers) exts.push(lineNumbers());
    if (lineAddrs.some((a) => a)) {
      exts.push(gutter({
        class: 'cm-addr-gutter',
        lineMarker(v, line) {
          const n = v.state.doc.lineAt(line.from).number;
          const a = lineAddrs[n - 1];
          return a ? new AddrMarker(a.replace(/^0x/, '')) : null;
        },
        initialSpacer: () => new AddrMarker('000000000'),
        domEventHandlers: {
          mousedown(v, line) {
            const n = v.state.doc.lineAt(line.from).number;
            const a = lineAddrs[n - 1];
            if (a && clickRef.current) clickRef.current(a);
            return true;
          },
        },
      }));
    }
    if (srcLines?.some((x) => x)) {
      // Only where the source line changes from the line above.
      const shown = srcLines.map((x, i) => (x && x !== srcLines[i - 1] ? x : ''));
      const widest = shown.reduce((a, b) => (b.length > a.length ? b : a), '');
      exts.push(gutter({
        class: 'cm-src-gutter',
        lineMarker(v, line) {
          const n = v.state.doc.lineAt(line.from).number;
          const t = shown[n - 1];
          return t ? new AddrMarker(t) : null;
        },
        initialSpacer: () => new AddrMarker(widest),
      }));
    }
    if (marks?.length) exts.push(markDecorations(marks));
    if (funcLinks?.size || demangled?.size || dataLinks)
      exts.push(nameDecorations(funcLinks?.size ? funcLinks : undefined, demangled?.size ? demangled : undefined,
                                currentFuncAddr, localVars ? new Set(localVars) : undefined, dataLinks));
    if (lineBadges?.size && lineAddrs.length) exts.push(badgeGutter(lineAddrs, lineBadges));
    exts.push(foldGutter());
    const v = new EditorView({ state: EditorState.create({ doc: text, extensions: exts }), parent: host.current });
    view.current = v;
    if (highlight) v.dispatch({ effects: setHighlight.of(highlight) });
    return () => { v.destroy(); view.current = null; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [text, addrs, srcLines, language, showLineNumbers, marks, lineBadges, funcLinks, currentFuncAddr, localVars, demangled, dataLinks]);

  useEffect(() => {
    const v = view.current;
    if (!v) return;
    v.dispatch({ effects: setHighlight.of(highlight ?? null) });
    if (!highlight) return;
    const idx = addrRef.current.indexOf(highlight);
    if (idx < 0 || idx >= v.state.doc.lines) return;
    const line = v.state.doc.line(idx + 1);
    // Scroll only if the line is not visible.
    const rect = v.scrollDOM.getBoundingClientRect();
    const c = v.coordsAtPos(line.from);
    const inView = !!c && c.top >= rect.top && c.bottom <= rect.bottom;
    if (!inView) v.dispatch({ effects: EditorView.scrollIntoView(line.from, { y: 'center' }) });
  }, [highlight, text]);

  useEffect(() => {
    const v = view.current;
    if (!v || !scrollToLine || scrollToLine.line < 1 || scrollToLine.line > v.state.doc.lines) return;
    const line = v.state.doc.line(scrollToLine.line);
    v.dispatch({ selection: { anchor: line.from }, effects: EditorView.scrollIntoView(line.from, { y: 'start', yMargin: 40 }) });
    v.focus();
  }, [scrollToLine, text]);

  return <div className="cm-host" ref={host} />;
}
