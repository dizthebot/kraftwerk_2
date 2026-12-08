// Syntax highlighting for the output views: MLIR (mach and friends), LLVM
// IR and x86-64 Intel assembly, as CodeMirror stream languages. Colors come
// from the theme variables through `highlightStyle`.

import { HighlightStyle, StreamLanguage, type StreamParser } from '@codemirror/language';
import { tags as t } from '@lezer/highlight';

const ident = /^[A-Za-z_$.][\w$.-]*/;

const mlirKeywords = new Set([
  'module', 'func', 'return', 'to', 'loc', 'attributes', 'dense', 'true', 'false',
  'unit', 'eq', 'ne', 'slt', 'sle', 'sgt', 'sge', 'ult', 'ule', 'ugt', 'uge',
  'default', 'private', 'public', 'nested', 'overflow', 'nsw', 'nuw',
]);

const mlirParser: StreamParser<unknown> = {
  name: 'mlir',
  token(stream) {
    if (stream.eatSpace()) return null;
    if (stream.match('//')) { stream.skipToEnd(); return 'comment'; }
    if (stream.match(/^"(?:[^"\\]|\\.)*"/)) return 'string';
    if (stream.match(/^%[\w$.#-]+(?::\d+)?/)) return 'variableName';
    if (stream.match(/^\^[\w$.-]+/)) return 'labelName';
    if (stream.match(/^@[\w$.-]+|^@"(?:[^"\\]|\\.)*"/)) return 'className';
    if (stream.match(/^#[\w$.-]+/)) return 'meta';
    if (stream.match(/^![\w$.-]+/)) return 'typeName';
    if (stream.match(/^(?:i|si|ui)\d+\b|^f(?:16|32|64|80|128)\b|^bf16\b|^index\b|^none\b/)) return 'typeName';
    if (stream.match(/^(?:vector|tensor|memref|tuple|complex)\b/)) return 'typeName';
    if (stream.match(/^-?0x[0-9a-fA-F]+\b|^-?\d+(?:\.\d+)?(?:e[+-]?\d+)?\b/)) return 'number';
    if (stream.match(/^->|^[=:,()[\]{}<>*]/)) return 'punctuation';
    const m = stream.match(ident) as RegExpMatchArray | null;
    if (m) {
      const w = m[0];
      if (w.includes('.')) return 'keyword'; // op names: arith.addi, mach.load
      if (mlirKeywords.has(w)) return 'keyword';
      return 'name';
    }
    stream.next();
    return null;
  },
  languageData: { commentTokens: { line: '//' } },
};

const llvmKeywords = new Set([
  'define', 'declare', 'global', 'constant', 'private', 'internal', 'external', 'linkonce_odr',
  'weak', 'common', 'dso_local', 'local_unnamed_addr', 'unnamed_addr', 'align', 'target',
  'datalayout', 'triple', 'source_filename', 'attributes', 'nounwind', 'readnone', 'readonly',
  'nsw', 'nuw', 'exact', 'disjoint', 'inbounds', 'nusw', 'nneg', 'samesign', 'to', 'tail', 'musttail', 'notail',
  'x', 'type', 'opaque', 'zeroinitializer', 'undef', 'poison', 'null', 'true', 'false',
  'eq', 'ne', 'ugt', 'uge', 'ult', 'ule', 'sgt', 'sge', 'slt', 'sle', 'oeq', 'one', 'olt', 'ole', 'ogt', 'oge', 'ord', 'uno', 'ueq', 'une',
  'volatile', 'atomic', 'unordered', 'monotonic', 'acquire', 'release', 'seq_cst', 'noundef',
  'nonnull', 'noalias', 'nocapture', 'writeonly', 'memory', 'argmem', 'inaccessiblemem', 'none', 'read', 'write', 'readwrite',
  'fast', 'nnan', 'ninf', 'nsz', 'arcp', 'contract', 'afn', 'reassoc', 'mustprogress', 'willreturn', 'nofree', 'nosync', 'norecurse',
  'label', 'section', 'comdat', 'personality', 'cleanup', 'catch', 'filter', 'range',
]);
const llvmInstructions = new Set([
  'ret', 'br', 'switch', 'indirectbr', 'invoke', 'resume', 'unreachable', 'callbr',
  'fneg', 'add', 'fadd', 'sub', 'fsub', 'mul', 'fmul', 'udiv', 'sdiv', 'fdiv', 'urem', 'srem', 'frem',
  'shl', 'lshr', 'ashr', 'and', 'or', 'xor', 'extractelement', 'insertelement', 'shufflevector',
  'extractvalue', 'insertvalue', 'alloca', 'load', 'store', 'fence', 'cmpxchg', 'atomicrmw', 'getelementptr',
  'trunc', 'zext', 'sext', 'fptrunc', 'fpext', 'fptoui', 'fptosi', 'uitofp', 'sitofp', 'ptrtoint',
  'inttoptr', 'bitcast', 'addrspacecast', 'icmp', 'fcmp', 'phi', 'select', 'freeze', 'call', 'va_arg',
  'landingpad', 'catchpad', 'cleanuppad',
]);

const llvmParser: StreamParser<unknown> = {
  name: 'llvm',
  token(stream) {
    if (stream.eatSpace()) return null;
    if (stream.peek() === ';') { stream.skipToEnd(); return 'comment'; }
    if (stream.sol() && stream.match(/^[\w$.-]+:/)) return 'labelName';
    if (stream.match(/^c?"(?:[^"\\]|\\.)*"/)) return 'string';
    if (stream.match(/^%[\w$.-]+|^%"(?:[^"\\]|\\.)*"/)) return 'variableName';
    if (stream.match(/^@[\w$.-]+|^@"(?:[^"\\]|\\.)*"/)) return 'className';
    if (stream.match(/^![\w$.-]*/)) return 'meta';
    if (stream.match(/^#\d+/)) return 'meta';
    if (stream.match(/^i\d+\b|^(?:void|half|bfloat|float|double|x86_fp80|fp128|ptr|metadata|token)\b/)) return 'typeName';
    if (stream.match(/^-?0x[0-9a-fA-F]+\b|^-?\d+(?:\.\d+)?(?:e[+-]?\d+)?\b/)) return 'number';
    if (stream.match(/^[=,()[\]{}<>*]/)) return 'punctuation';
    const m = stream.match(/^[A-Za-z_][\w.]*/) as RegExpMatchArray | null;
    if (m) {
      const w = m[0];
      if (llvmInstructions.has(w)) return 'keyword';
      if (llvmKeywords.has(w)) return 'modifier';
      if (w.startsWith('llvm.')) return 'className';
      return 'name';
    }
    stream.next();
    return null;
  },
  languageData: { commentTokens: { line: ';' } },
};

const x86Regs = new RegExp(
  '^(?:[re]?(?:ax|bx|cx|dx|si|di|sp|bp|ip)|[abcd][lh]|(?:si|di|sp|bp)l|r(?:[89]|1[0-5])[dwb]?|' +
  '[xyz]mm\\d+|k[0-7]|[c-gs]s|cr\\d|dr\\d|st\\(?\\d?\\)?|mm\\d)\\b');

const asmParser: StreamParser<{ seenMnemonic: boolean }> = {
  name: 'asm',
  startState: () => ({ seenMnemonic: false }),
  token(stream, state) {
    if (stream.sol()) state.seenMnemonic = false;
    if (stream.eatSpace()) return null;
    const ch = stream.peek();
    if (ch === '#' || ch === ';') { stream.skipToEnd(); return 'comment'; }
    if (stream.match(/^"(?:[^"\\]|\\.)*"/)) return 'string';
    if (!state.seenMnemonic && stream.match(/^[\w$.@]+:/)) return 'labelName';
    if (!state.seenMnemonic && stream.match(/^\.[\w.]+/)) { state.seenMnemonic = true; return 'meta'; }
    if (!state.seenMnemonic && stream.match(/^[a-z][\w.]*/i)) { state.seenMnemonic = true; return 'keyword'; }
    if (stream.match(/^(?:byte|word|dword|qword|xmmword|ymmword|zmmword|tbyte|ptr|offset|rel)\b/i)) return 'modifier';
    if (stream.match(x86Regs)) return 'variableName';
    if (stream.match(/^-?0x[0-9a-fA-F]+\b|^-?\d+\b/)) return 'number';
    if (stream.match(/^\.?L[\w$.]+|^[A-Za-z_][\w$.@]*/)) return 'labelName';
    if (stream.match(/^[[\]+\-*,:]/)) return 'punctuation';
    stream.next();
    return null;
  },
};

const jsKeywords = new Set([
  'break', 'case', 'catch', 'class', 'const', 'continue', 'debugger', 'default', 'delete', 'do', 'else', 'export',
  'extends', 'finally', 'for', 'function', 'if', 'import', 'in', 'instanceof', 'new', 'return', 'super', 'switch',
  'this', 'throw', 'try', 'typeof', 'var', 'void', 'while', 'with', 'yield', 'let', 'static', 'async', 'await', 'of',
  'get', 'set',
]);
const jsAtoms = new Set(['true', 'false', 'null', 'undefined', 'NaN', 'Infinity']);

// JavaScript: enough for formatted output (the Kraftwerk printer's), not a
// full lexer (a `/` after a value is division, elsewhere a regex).
const jsParser: StreamParser<{ template: number; lastValue: boolean }> = {
  name: 'javascript',
  startState: () => ({ template: 0, lastValue: false }),
  token(stream, state) {
    if (state.template > 0 && !stream.match(/^\$\{/, false)) {
      // inside a template literal
      while (!stream.eol()) {
        if (stream.match('${', false)) break;
        const ch = stream.next();
        if (ch === '\\') stream.next();
        else if (ch === '`') { state.template--; state.lastValue = true; return 'string'; }
      }
      return 'string';
    }
    if (stream.eatSpace()) return null;
    if (stream.match('//')) { stream.skipToEnd(); return 'comment'; }
    if (stream.match('/*')) { while (!stream.eol() && !stream.match('*/')) stream.next(); return 'comment'; }
    if (stream.match(/^'(?:[^'\\]|\\.)*'?|^"(?:[^"\\]|\\.)*"?/)) { state.lastValue = true; return 'string'; }
    if (stream.match('`')) { state.template++; return 'string'; }
    if (stream.match('${')) { state.lastValue = false; return 'punctuation'; }
    if (!state.lastValue && stream.match(/^\/(?:[^/\\[\n]|\\.|\[(?:[^\]\\]|\\.)*\])+\/[a-z]*/)) { state.lastValue = true; return 'regexp'; }
    if (stream.match(/^(?:0[xX][0-9a-fA-F_]+|0[oO][0-7_]+|0[bB][01_]+|(?:\d[\d_]*\.?[\d_]*|\.\d[\d_]*)(?:[eE][+-]?\d+)?)n?/)) {
      state.lastValue = true; return 'number';
    }
    const m = stream.match(/^#?[A-Za-z_$\u0080-\uffff][\w$\u0080-\uffff]*/) as RegExpMatchArray | null;
    if (m) {
      const w = m[0];
      state.lastValue = !jsKeywords.has(w) || w === 'this' || w === 'super';
      if (jsKeywords.has(w)) return 'keyword';
      if (jsAtoms.has(w)) return 'atom';
      if (stream.match(/^\s*\(/, false)) return 'function(variableName)';
      return 'variableName';
    }
    const ch = stream.next();
    if (ch === '}' && state.template > 0) return 'punctuation';
    state.lastValue = ch === ')' || ch === ']' || ch === '}';
    return /[{}()[\];,.]/.test(ch ?? '') ? 'punctuation' : 'operator';
  },
  languageData: { commentTokens: { line: '//' } },
};
export const jsLanguage = StreamLanguage.define(jsParser);

export const mlirLanguage = StreamLanguage.define(mlirParser);
const cKeywords = new Set([
  'if', 'else', 'for', 'while', 'do', 'return', 'goto', 'switch', 'case', 'default', 'break',
  'continue', 'sizeof', 'static', 'inline', 'const', 'volatile', 'struct', 'union', 'enum', 'typedef',
  'extern', 'true', 'false',
]);
const cTypes = /^(?:void|bool|char|short|int|long|signed|unsigned|float|double|__int128|u?int(?:8|16|32|64)_t|uintptr_t|size_t)\b/;

// Pseudo C (the printer from remill-ir2c): labels, calls, struct fields.
const cParser: StreamParser<unknown> = {
  name: 'c',
  token(stream) {
    if (stream.eatSpace()) return null;
    if (stream.match('//')) { stream.skipToEnd(); return 'comment'; }
    if (stream.match(/^\/\*.*?\*\//)) return 'comment';
    if (stream.match(/^#\w+.*/)) return 'meta';
    if (stream.sol() && stream.match(/^\w+:(?!:)/)) return 'labelName';
    if (stream.match(/^(?:L|u8?|U)?"(?:[^"\\]|\\.)*"/)) return 'string';
    if (stream.match(cTypes)) return 'typeName';
    // A tagged type ("struct stat").
    if (stream.match(/^(?:struct|union|enum)\s+[A-Za-z_]\w*/)) return 'typeName';
    if (stream.match(/^-?0x[0-9a-fA-F]+\b|^-?\d+(?:\.\d+)?(?:e[+-]?\d+)?\b/)) return 'number';
    if (stream.match(/^->|^[=,;()[\]{}<>*&|^!~+\-/%?:.]/)) return 'punctuation';
    const m = stream.match(/^[A-Za-z_$?@][\w$?@]*(?:::[A-Za-z_~$][\w$]*)*/) as RegExpMatchArray | null;
    if (m) {
      if (cKeywords.has(m[0])) return 'keyword';
      if (stream.match(/^\s*\(/, false)) return 'callee'; // a call
      // A typedef name in a declaration: followed by a name ("HANDLE h",
      // "DWORD a, b") or a pointer declarator ("void *p"; the printer
      // spaces a multiplication: "a * b").
      if (stream.match(/^\s+(?:const\s+)?\**[A-Za-z_]\w*\s*(?:[=;,)\[]|$)/, false)) return 'typeName';
      // The name a typedef declares ("typedef void *HANDLE;").
      if (/^\s*typedef\b/.test(stream.string) && stream.match(/^\s*[;,[]/, false)) return 'typeName';
      // A named constant (GENERIC_READ, NULL, TRUE): all capitals, not a
      // field ("p->X", "s.Y") or an object with fields ("_STARTUPINFOW.cb").
      const before = stream.string.slice(Math.max(0, stream.start - 2), stream.start);
      if (/^[A-Z][A-Z0-9_]+$/.test(m[0]) && !/(?:\.|->)$/.test(before) && !stream.match(/^\s*(?:\.|->)/, false))
        return 'constant';
      return 'variableName';
    }
    stream.next();
    return null;
  },
  languageData: { commentTokens: { line: '//' } },
  // Called functions: their own tag, styled apart from @symbols elsewhere.
  tokenTable: { callee: t.function(t.variableName), constant: t.constant(t.variableName) },
};

const watKeywords = new Set([
  'module', 'type', 'func', 'param', 'result', 'local', 'global', 'mut', 'memory',
  'table', 'elem', 'data', 'import', 'export', 'start', 'block', 'loop', 'if', 'else',
  'end', 'br', 'br_if', 'br_table', 'return', 'call', 'call_indirect', 'return_call',
  'return_call_indirect', 'drop', 'select', 'unreachable', 'nop', 'offset', 'align',
]);

const watParser: StreamParser<unknown> = {
  name: 'wat',
  token(stream) {
    if (stream.eatSpace()) return null;
    if (stream.match(';;')) { stream.skipToEnd(); return 'comment'; }
    if (stream.match(/^\(;.*?;?\)/)) return 'comment';
    if (stream.match(/^"(?:[^"\\]|\\.)*"/)) return 'string';
    if (stream.match(/^\$[\w.!#$%&'*+\-/:<=>?@\\^`|~]+/)) return 'variableName';
    if (stream.match(/^(?:i32|i64|f32|f64|v128|funcref|externref)\b(?![.])/)) return 'typeName';
    if (stream.match(/^-?0x[0-9a-fA-F_]+\b|^-?\d+(?:\.\d+)?(?:e[+-]?\d+)?\b/)) return 'number';
    if (stream.match(/^[()=]/)) return 'punctuation';
    const m = stream.match(/^[a-zA-Z_][\w.]*/) as RegExpMatchArray | null;
    if (m) {
      const w = m[0];
      if (w.includes('.') || watKeywords.has(w)) return 'keyword';
      return 'name';
    }
    stream.next();
    return null;
  },
  languageData: { commentTokens: { line: ';;' } },
};

export const llvmLanguage = StreamLanguage.define(llvmParser);
export const cLanguage = StreamLanguage.define(cParser);
export const asmLanguage = StreamLanguage.define(asmParser);
export const watLanguage = StreamLanguage.define(watParser);

// Pseudo-Python of a statically evaluated pickle (kraftwerk/ML).
const pyKeywords = new Set([
  'import', 'from', 'as', 'def', 'return', 'if', 'else', 'elif', 'for', 'in', 'not', 'and', 'or',
  'is', 'None', 'True', 'False', 'lambda', 'class', 'pass', 'del', 'global',
]);
const pythonParser: StreamParser<unknown> = {
  name: 'python',
  token(stream) {
    if (stream.eatSpace()) return null;
    if (stream.match('#')) { stream.skipToEnd(); return 'comment'; }
    if (stream.match(/^[rbuf]*'(?:[^'\\]|\\.)*'|^[rbuf]*"(?:[^"\\]|\\.)*"/i)) return 'string';
    if (stream.match(/^-?0x[0-9a-fA-F]+\b|^-?\d+(?:\.\d+)?(?:e[+-]?\d+)?j?\b/)) return 'number';
    if (stream.match(/^[=,:;()[\]{}<>*&|^!~+\-/%@.]/)) return 'punctuation';
    const m = stream.match(/^[A-Za-z_]\w*/) as RegExpMatchArray | null;
    if (m) {
      if (pyKeywords.has(m[0])) return 'keyword';
      if (stream.match(/^\s*\(/, false)) return 'callee';
      return 'variableName';
    }
    stream.next();
    return null;
  },
  languageData: { commentTokens: { line: '#' } },
  tokenTable: { callee: t.function(t.variableName) },
};

// Pickle disassembly: offset, stack depth, '!' marker, opcode, argument.
const pickleParser: StreamParser<unknown> = {
  name: 'pickle',
  token(stream) {
    if (stream.sol() && stream.match(/^[0-9a-f]{8}/)) return 'meta';
    if (stream.eatSpace()) return null;
    if (stream.match('#')) { stream.skipToEnd(); return 'comment'; }
    if (stream.match('!')) return 'keyword';
    if (stream.match(/^[A-Z][A-Z0-9_]+\b/)) return 'typeName';
    if (stream.match(/^[rbu]*'(?:[^'\\]|\\.)*'|^[rbu]*"(?:[^"\\]|\\.)*"/)) return 'string';
    if (stream.match(/^-?0x[0-9a-fA-F]+\b|^-?\d+(?:\.\d+)?\b/)) return 'number';
    if (stream.match(/^[A-Za-z_][\w.]*/)) return 'variableName';
    stream.next();
    return null;
  },
};

// Jinja chat templates: text outside tags plain, tags highlighted.
interface JinjaState { tag: '' | '{{' | '{%' | '{#' }
const jinjaKeywords = new Set([
  'if', 'elif', 'else', 'endif', 'for', 'endfor', 'in', 'not', 'and', 'or', 'is', 'set', 'endset',
  'macro', 'endmacro', 'call', 'endcall', 'filter', 'endfilter', 'raw', 'endraw', 'include', 'import',
  'from', 'extends', 'block', 'endblock', 'with', 'endwith', 'recursive', 'true', 'false', 'none',
  'True', 'False', 'None', 'break', 'continue', 'do', 'generation', 'endgeneration',
]);
const jinjaParser: StreamParser<JinjaState> = {
  name: 'jinja',
  startState: () => ({ tag: '' }),
  token(stream, st) {
    if (st.tag === '') {
      if (stream.match(/^\{[{%#][-+]?/)) { st.tag = stream.current().slice(0, 2) as JinjaState['tag']; return 'meta'; }
      if (!stream.skipTo('{')) stream.skipToEnd(); else if (stream.pos === stream.start) stream.next();
      return null;
    }
    if (st.tag === '{#') {
      if (stream.skipTo('#}')) { stream.match('#}'); st.tag = ''; } else stream.skipToEnd();
      return 'comment';
    }
    if (stream.eatSpace()) return null;
    if (stream.match(/^[-+]?[}%]\}/)) { st.tag = ''; return 'meta'; }
    if (stream.match(/^'(?:[^'\\]|\\.)*'|^"(?:[^"\\]|\\.)*"/)) return 'string';
    if (stream.match(/^\d+(?:\.\d+)?/)) return 'number';
    if (stream.match(/^\|\s*[A-Za-z_]\w*/)) return 'callee';
    const m = stream.match(/^[A-Za-z_]\w*/) as RegExpMatchArray | null;
    if (m) {
      if (jinjaKeywords.has(m[0])) return 'keyword';
      if (/^__\w+__$/.test(m[0])) return 'labelName';
      return 'variableName';
    }
    stream.next();
    return 'punctuation';
  },
  tokenTable: { callee: t.function(t.variableName) },
};

export const pythonLanguage = StreamLanguage.define(pythonParser);
export const pickleLanguage = StreamLanguage.define(pickleParser);
export const jinjaLanguage = StreamLanguage.define(jinjaParser);

export const highlightStyle = HighlightStyle.define([
  { tag: t.comment, color: 'var(--comment)', fontStyle: 'italic' },
  { tag: t.string, color: 'var(--str)' },
  { tag: t.number, color: 'var(--num)' },
  { tag: t.keyword, color: 'var(--op)' },
  { tag: t.modifier, color: 'var(--keyword)' },
  { tag: t.typeName, color: 'var(--type)' },
  { tag: t.variableName, color: 'var(--value)' },
  { tag: t.className, color: 'var(--func)' },
  { tag: t.function(t.variableName), color: 'var(--call)', fontWeight: '600' },
  { tag: t.constant(t.variableName), color: 'var(--num)' },
  { tag: t.labelName, color: 'var(--label)' },
  { tag: t.meta, color: 'var(--fg-dim)' },
  { tag: t.punctuation, color: 'var(--punct)' },
  { tag: t.name, color: 'var(--fg)' },
]);
