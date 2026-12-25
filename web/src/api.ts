// Client for kraftwerk-server's JSON API (docs/webui.md). Addresses are hex
// strings ("0x401000") on the wire and BigInt in the UI.

import { noteDemangled, noteDemangledMap } from './demangle';

export type Hex = string;

/** What the server's build can do. */
export interface Features {
  /** It has a CPU emulator (the release builds have none). */
  emulation: boolean;
  /** It runs inside the Android app: files come through the system's picker,
   *  and there are no other programs to start (Lean, curl, llama-server). */
  app: boolean;
}

export interface Segment {
  addr: Hex; name: string; size: number; exec: boolean; write: boolean; read?: boolean;
  /** Where the bytes are in the file (fileSize 0: none). */
  fileOffset?: Hex; fileSize?: number;
}
export interface SessionInfo {
  /** 'dex' for a DEX/APK (then only path, name, format, dexFiles, classes, methods);
   *  'js' for a JavaScript file (path, name, format, module, functions, lines);
   *  'wasm' for a WebAssembly module;
   *  'model' for an ML model file (path, name, format, verdict, pickles,
   *  templates, tensors). */
  kind?: 'dex' | 'js' | 'wasm' | 'clr' | 'model';
  verdict?: string; pickles?: number; templates?: number; tensors?: number;
  module?: boolean; lines?: number;
  dexFiles?: number; classes?: number; methods?: number;
  path: string; name: string; format: 'PE' | 'ELF' | 'Mach-O' | 'DEX' | 'APK' | 'JAR' | 'CLASS' | 'JavaScript' | 'WebAssembly' | string; abi: string;
  /** What the loader wants the user to know (fat slice taken, encrypted text). */
  notes?: string[];
  entry: Hex; base: Hex; functions: number; imports: number;
  snapshot?: boolean;
  segments: Segment[];
  loader: null | { stopReason: string; stoppedAt: Hex; apiCalls: number; calls: number; slots: number };
  /** The image's state (as loaded, after this loader run, with this dump). */
  state?: string;
  /** A Windows minidump behind the image: attached to the binary, or the
   *  opened .dmp itself (opened). */
  memoryDump?: null | MemoryDumpInfo;
  /** Debug info (docs/debuginfo-design.md): the PDB a PE names, or DWARF. */
  debugInfo?: DebugInfo;
}
/** A run of the loader emulation (kept in the project as extra 'loader'). */
export interface LoaderSettings {
  args: string; stopAt: string;
  /** "FUNCTION[:ARG,...]": called where the program was stopped. */
  calls: string[];
  /** Instruction limit, of the program and of each call (0: the default). */
  maxInsns: number;
  anyway: boolean;
}
export interface MemoryDumpInfo {
  path: string; opened: boolean; ranges: number; bytes: number; threads: number;
  modules: { name: string; path: string; base: Hex; size: number }[];
}
export interface DebugCandidate { path: string; exists: boolean; matches: boolean; note?: string }
export interface DebugInfo {
  kind: 'pdb' | 'dwarf' | 'none';
  state: 'available' | 'missing' | 'loaded' | 'declined' | 'none' | 'off';
  /** Every file looked at, in order. */
  found: DebugCandidate[];
  /** The first matching file. */
  source?: string;
  name?: string; path?: string; guid?: string; age?: number;
  inBinary?: boolean; buildId?: string; debugLink?: string; uuid?: string;
  identity: string;
  /** Why the last load failed. */
  error?: string;
  /** Where the missing file can be downloaded from (only when the user asks). */
  downloads?: string[];
  /** The servers of `downloads` by name ("Microsoft symbol server", a host). */
  downloadServers?: string[];
  /** Where downloaded debug files are kept (searched on every open). */
  cacheDir?: string;
  /** What is loaded. */
  loaded?: { source: string; path: string; functions: number; globals: number; cached?: boolean; warnings: string[] };
}
/** A debug info load running on the server. */
export interface DebugLoadProgress { phase: string; current: number; total: number; elapsed: number }
interface DebugLoadJob extends Partial<DebugLoadProgress> { done: boolean; error?: string; debugInfo?: DebugInfo }
export interface AgentConfig {
  endpoint: string; model: string; temperature: number; maxSteps: number;
  maxToolChars: number; hasApiKey: boolean;
}
export interface JobInfo {
  id: string; addr: Hex; name: string; done: boolean; cancelled: boolean;
  stored: boolean; elapsed: number; ok?: boolean; phase?: string;
}
export interface FunctionRow { addr: Hex; name: string; size: number; insns: number; demangled?: string; tags?: string[] }
export interface Insn {
  addr: Hex; len: number; bytes: string; text: string; mnemonic: string;
  kind: 'other' | 'jump' | 'cjump' | 'call' | 'ret' | 'ijump' | 'icall' | 'invalid' | 'trap' | 'data';
  target?: Hex; targetName?: string; ref?: Hex; refName?: string;
  label?: string; comment?: string;
  /** The call argument this instruction sets ("dwShareMode = FILE_SHARE_READ"). */
  argNote?: string;
  /** Debug info: the source line starting here ("file.c:12"; srcPath in full). */
  src?: string; srcPath?: string;
  /** Debug info: variables that start living in a register here ("i in edi"). */
  regVars?: string;
  /** Demangled forms of targetName, refName and label (C++ names only). */
  targetDemangled?: string; refDemangled?: string; labelDemangled?: string;
}
export interface TextView { text: string; addrs: string[] }
export interface Diagnostic { addr: Hex; kind: string; message: string }
export type LeanStatus = 'proven' | 'failed' | 'timeout' | 'error' | 'pending';
export interface LeanTheorem {
  name: string; kind: string; addr: Hex; claim: string; status: LeanStatus; message: string;
  inputs: number; inputBits: number; text: string;
}
/** Lean verification of a lift (LiftRequest::lean). */
export interface LeanResult {
  ran: boolean; error: string; lean: string; version: string; dir: string; file: string; seconds: number;
  proven: number; failed: number; timeout: number; errors: number; dropped: number;
  theorems: LeanTheorem[]; skipped: string[];
}
export interface LiftResult {
  done: true; ok: boolean; error: string; addr: Hex;
  mach: TextView; llvm: TextView; llvmOpt: TextView; asm: TextView;
  /** Pseudo C of the C view (empty without an ABI). */
  /** `variables`: its parameters and locals as shown (the ones n renames). */
  pseudoC?: TextView & { variables?: string[]; /** debug info: "file.c:12" per line */ src?: string[] };
  diagnostics: Diagnostic[];
  stats: { iterations: number; tables: number; constantTargets: number; foldedBranches: number; revoked: number; provenBranches?: number; unresolved?: number };
  resolution?: Resolution | null;
  /** MBA simplification in this lift (see LiftPipeline.h, MBAStats). */
  mba?: { ran: boolean; candidates: number; simplified: number; rejected: number; llvmSimplified: number; llvmOpaque: number; small: number };
  /** Lean verification (only when the lift asked for it). */
  lean?: LeanResult | null;
  instructions: number; ops: number; seconds: number;
  /** Mangled C++ names in the views -> demangled. */
  demangled?: Record<string, string>;
  /** C++ (RTTI): pseudo C identifiers of data (vftables, type descriptors). */
  dataLinks?: Record<string, Hex>;
  /** The vtable of the class `this` points to (this->vftable[i]). */
  thisVftable?: { addr: Hex; ptr: number };
}
export interface ImportInfo { slot: Hex; dll: string; name: string; refs: number; demangled?: string; prototype?: string; source?: string }
export type TypeKind = 'func' | 'type' | 'consts';
export interface TypeSearch {
  library: string; available: string[]; sources?: string[]; error?: string; more?: boolean;
  counts?: Record<TypeKind, number>; items: { name: string; kind: TypeKind; imported?: boolean; user?: boolean; debug?: boolean }[];
}
export interface AppliedType { key: string; decl: string; var: string }
export interface UserTypes { text: string; applied: AppliedType[]; library: string }
export interface TypeParam { name: string; type?: string; dir?: 'in' | 'out' | 'inout'; opt?: boolean; consts?: string }
export interface TypeEntry {
  name: string; kind: TypeKind; library: string; text: string; header?: string; include?: string;
  lib?: string; noreturn?: boolean; lasterror?: boolean; variadic?: boolean; ret_consts?: string; cc?: string;
  params?: TypeParam[]; flags?: boolean; type?: string; values?: { name: string; value: number }[];
  links: { text: string; name: string; kind: TypeKind }[];
  used: { name: string; slot: Hex; refs: number; why?: string }[];
}
export interface ExportInfo { name: string; addr: Hex; ordinal: number; forwarder?: string; demangled?: string; prototype?: string; source?: string }

/** Decisions of a resolved lift: decided branches and indirect targets. */
export interface Resolution {
  branches: { at: Hex; taken: Hex; proven: boolean }[];
  indirect: { at: Hex; targets: Hex[] }[];
}
export interface LiftOptions {
  abi: string; resolve: boolean; mba: boolean; optimize: boolean; optLevel: number;
  returns?: 'state' | 'rax';
  calleeArity?: boolean;
  /** Evaluate the function through an interpreter it runs over constant
   *  bytecode (VM devirtualization). */
  devirtualize?: boolean;
  /** Treat the binary as a memory snapshot: fold loads from writable data
   *  sections when unwritten by the function. */
  snapshot?: boolean;
  /** Run loops whose state is known (anti-tamper checksums, decryption
   *  over constant data) and keep only their result; false shows them.
   *  Default true. */
  evalLoops?: boolean;
  /** Check every deobfuscation step of the lift as a Lean 4 theorem
   *  (bv_decide) after it; needs Lean on the server's machine. */
  lean?: boolean;
  /** Lift again instead of using the result stored in the project database. */
  fresh?: boolean;
}
export interface Summary { addr: Hex; intArgs: number; fpArgs: number; stackArgs: number; returnsRax: boolean; complete: boolean; source: string; proto: string; returnsFP?: number }
/** Lifting every function (Analyze all > Lift all functions). */
export interface LiftAllStatus {
  running: boolean; phase?: string; total?: number; done?: number; failed?: number; already?: number;
  signaturesTotal?: number; signaturesDone?: number; seconds?: number;
  /** Seconds in the current phase (for the rate and the estimate). */
  phaseSeconds?: number;
}
export interface DiscoveryOptions { pointers: boolean; gaps: boolean; eh_frame: boolean; threads?: number }
export interface DiscoveryStatus {
  running: boolean; phase?: string; functions?: number; walked?: number; seconds?: number;
  /** When done: the functions found, by where their start came from. */
  found?: number; noReturn?: number; bySource?: Record<string, number>; cancelled?: boolean;
}
export interface AnalysisStatus { running: boolean; phase?: string; total?: number; done?: number; incomplete?: number; failed?: number; seconds?: number }
export interface NamingStatus {
  running: boolean; phase?: string; current?: string; error?: string;
  total?: number; done?: number; renamed?: number; skipped?: number; failed?: number; seconds?: number;
  /** Parameters and locals named (native). */
  variables?: number;
  /** Native sessions log `addr`, DEX sessions `sym` (class or method). */
  log?: { addr?: Hex; sym?: string; name?: string; comment?: string; confidence?: number; error?: string; skipped?: boolean;
          variables?: number; kept?: boolean; line?: number }[];
}
export interface NamingOptions {
  onlyUnnamed: boolean; comments: boolean; maxFunctions: number; parallel: number; minConfidence: number;
  /** Also name parameters and local variables in the pseudo C. */
  variables?: boolean;
  /** DEX and JavaScript: only names that look obfuscated; DEX: which kinds to name. */
  onlyObfuscated?: boolean; classes?: boolean; methods?: boolean;
  /** Native: name only these functions (the current one). */
  functions?: Hex[];
}
export interface PatchFunction { addr: Hex; name: string; status: string; patched: boolean; wiped: boolean; trampoline: string; verification: string; verified: boolean }
export interface PatchResult { ok: boolean; error: string; output: string; section: string; sectionSize: number; functions: PatchFunction[]; notes: string[]; seconds: number }
export interface PatchRequest { functions: Hex[]; wipe: boolean; verify: boolean; gapKB: number }
export interface CveCandidate {
  addr: Hex; name: string; found: string; verdict: string; fix: string[]; vulnerable: string[];
  /** Where the evidence is: instructions with a fingerprint, the function entry. */
  marks?: { addr: Hex; side: string; what: string }[];
}
export interface CveResult {
  id: string; summary: string; verdict: string; text: string;
  oss_index_active?: boolean;
  embedding_active?: boolean;
  versions: { addr?: Hex; text?: string; source?: string; project?: string; version_range?: string; confidence?: number; matched_functions?: number; verdict: string }[];
  /** The binary's package from the local package database (or given). */
  package?: { manager?: string; package?: string; source?: string; version?: string; distro?: string; verdict?: string };
  hunks: {
    file: string; function: string; verdict: string; candidates: CveCandidate[];
    added: string[]; removed: string[]; context: string[];
    /** The hunk as in the diff: lines starting with '+', '-' or ' '. */
    lines: string[];
  }[];
}
export interface ModelsConfig {
  llamaServerBin: string;
  modelsDir: string;
  gpuDevice: string;
  llmModel: string;
  llmDraft: string;
  llmSpecType: string;
  llmPort: number;
  llmCtxSize: number;
  llmParallel: number;
  llmReasoningBudget: number;
  embedModel: string;
  embedPort: number;
  embedEndpoint: string;
  ossIndexPath: string;
}
export interface ManagedSlotStatus {
  slot: 'llm' | 'embed';
  managed: boolean;
  pid: number;
  port: number;
  endpoint: string;
  reachable: boolean;
  loading: boolean;
  model: string;
  draft: string;
  lastError: string;
  logTail: string;
}
export interface ModelDownloadStatus {
  running: boolean;
  done: boolean;
  cancelled: boolean;
  presetId: string;
  currentFile: string;
  fileIndex: number;
  fileTotal: number;
  bytesDownloaded: number;
  bytesExpected: number;
  error: string;
}
export interface ModelPresetInfo {
  id: string;
  label: string;
  description: string;
  slot: 'llm' | 'embed';
  installed: boolean;
  approxBytes: number;
  files: { repo: string; filename: string; role: string; dest: string; present: boolean; approxBytes: number }[];
}
export interface OssIndexInfo {
  path: string;
  exists: boolean;
  sizeBytes?: number;
  projects?: number;
  signatures?: number;
  embeddingDim?: number;
  embeddingModel?: string;
  error?: string;
}
export interface ModelsStatus {
  offline: boolean;
  llamaServerFound: boolean;
  llamaServerBinResolved: string;
  config: ModelsConfig;
  gpus: { id: string; backend?: string; label: string; totalMiB?: number; freeMiB?: number }[];
  localFiles: { path: string; name: string; sizeBytes: number }[];
  ossIndex: OssIndexInfo;
  llm: ManagedSlotStatus;
  embed: ManagedSlotStatus;
  presets: ModelPresetInfo[];
  download: ModelDownloadStatus;
}
export interface FsEntry {
  name: string;
  path: string;
  isDir: boolean;
  size: number;
  isExec: boolean;
}
export interface FsListResult {
  path: string;
  parent: string;
  home: string;
  cache: string;
  truncated: boolean;
  entries: FsEntry[];
}
export interface OssLibraryMatch {
  project: string;
  best_version: string;
  version_range: string;
  top_versions: string[];
  matched_functions: number;
  discriminating_functions: number;
  confidence: number;
}
export interface OssFunctionMatch {
  addr: Hex;
  project: string;
  name: string;
  versions: string[];
  discriminating: boolean;
  score: number;
  method: string;
}
export interface OssIdentifyResult {
  scanned_functions: number;
  libraries: OssLibraryMatch[];
  functions: OssFunctionMatch[];
  text: string;
  renamed: number;
  index_path: string;
  used_embeddings: boolean;
}
export interface RecentFile { path: string; name: string; format: string; opened: number; exists: boolean }
/** A C++ class from RTTI (/api/rtti). */
export interface RttiClass {
  name: string;
  decorated: string;
  struct: boolean;
  typeInfo?: Hex;
  bases: { name: string; offset: number; virtual: boolean }[];
  vtables: { addr: Hex; offset: number; locator?: Hex; forBase?: string; slots: [Hex, string][] }[];
}

export interface Xref { from: Hex; function: Hex; functionName: string; kind: string }
export interface FunctionExtent { addr: Hex; end: Hex; name: string; instructions: Hex[] }

export const hex = (a: bigint) => '0x' + a.toString(16);
export const big = (h: string) => BigInt(h.startsWith('0x') ? h : '0x' + h);

/** Remembers the demangled names of disassembled instructions. */
function noteInsns(insns: Insn[]): Insn[] {
  for (const x of insns) {
    noteDemangled(x.targetName, x.targetDemangled);
    noteDemangled(x.refName, x.refDemangled);
    noteDemangled(x.label, x.labelDemangled);
  }
  return insns;
}

async function req<T>(method: string, url: string, body?: unknown): Promise<T> {
  const r = await fetch(url, {
    method,
    headers: body !== undefined ? { 'Content-Type': 'application/json' } : undefined,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await r.text();
  let data: any = null;
  try { data = text ? JSON.parse(text) : null; } catch { throw new Error(text || r.statusText); }
  if (!r.ok) throw new Error(data?.error ?? r.statusText);
  return data as T;
}

export const api = {
  state: () => req<{ session: SessionInfo | null; agent: AgentConfig; version?: string; features?: Features }>('GET', '/api/state'),
  summaries: async (abi: string) => {
    const rows = await req<[Hex, number, number, number, boolean, boolean, string, string, number?][]>('GET', `/api/summaries?abi=${abi}`);
    return rows.map(([addr, intArgs, fpArgs, stackArgs, returnsRax, complete, source, proto, returnsFP]) =>
      ({ addr, intArgs, fpArgs, stackArgs, returnsRax, complete, source, proto, returnsFP }) as Summary);
  },
  analyze: (abi: string, redo = false, snapshot = false) => req<{ ok: boolean }>('POST', '/api/analyze', { abi, redo, snapshot }),
  analysis: () => req<AnalysisStatus>('GET', '/api/analyze'),
  cancelAnalysis: () => req<{ ok: boolean }>('DELETE', '/api/analyze'),
  discover: (o: DiscoveryOptions) => req<{ ok: boolean }>('POST', '/api/discover', o),
  discovery: () => req<DiscoveryStatus>('GET', '/api/discover'),
  cancelDiscovery: () => req<{ ok: boolean }>('DELETE', '/api/discover'),
  liftAll: (o: LiftOptions) => req<{ ok: boolean }>('POST', '/api/liftall', o),
  liftAllStatus: () => req<LiftAllStatus>('GET', '/api/liftall'),
  cancelLiftAll: () => req<{ ok: boolean }>('DELETE', '/api/liftall'),
  recent: () => req<RecentFile[]>('GET', '/api/recent'),
  open: (path: string) => req<SessionInfo>('POST', '/api/open', { path }),
  /** Define or undefine data: 1, 2, 4, 8 bytes (db/dw/dd/dq), 0 undefines. */
  setDataType: (addr: Hex, size: number) => req<{ ok: boolean }>('POST', '/api/data-type', { addr, size }),
  /** Define a function at addr (its end from walking its code). */
  createFunction: (addr: Hex) =>
    req<{ addr: Hex; end: Hex; size: number; instructions: number; name: string }>('POST', '/api/function/create', { addr }),
  /** Define a string (C string, or UTF-16 if it looks like one) at addr. */
  makeString: (addr: Hex) => req<{ ok: boolean }>('POST', '/api/data-type', { addr, type: 'string' }),
  /** c: an instruction starts here (also in a data section). */
  makeCode: (addr: Hex) => req<{ ok: boolean }>('POST', '/api/data-type', { addr, type: 'code' }),
  /** u on an instruction: its bytes become db items. */
  undefineCode: (addr: Hex, length: number) => req<{ ok: boolean }>('POST', '/api/data-type', { addr, type: 'bytes', length }),
  upload: async (file: File) => {
    const fd = new FormData();
    fd.append('file', file);
    const r = await fetch('/api/upload', { method: 'POST', body: fd });
    // Errors may come without a JSON body (413 from the HTTP layer).
    const data = await r.json().catch(() => null);
    if (!r.ok)
      throw new Error(data?.error ?? (r.status === 413 ? `${file.name} is too large to upload (HTTP 413); open it by path instead`
                                                       : `upload failed: HTTP ${r.status} ${r.statusText}`));
    if (!data) throw new Error('upload failed: no answer from the server');
    return data as SessionInfo;
  },
  /** CVE matching: {id} fetched (OSV and the fix commit), or local files. */
  cve: (body: { id?: string; advisory_file?: string; patch_file?: string; advisory_text?: string; patch_text?: string }) =>
    req<CveResult>('POST', '/api/cve', body),
  loader: (run: LoaderSettings) => req<any>('POST', '/api/loader', run),
  /** Attach a Windows minidump as the memory state; '' detaches. */
  memoryDump: (path: string) => req<{ session: SessionInfo }>('POST', '/api/memorydump', { path }),
  functions: async () => {
    const rows = await req<[Hex, string, number, number, string?, string[]?][]>('GET', '/api/functions');
    return rows.map(([addr, name, size, insns, demangled, tags]) => {
      noteDemangled(name, demangled);
      return {
        addr, name, size, insns,
        demangled: demangled || undefined,
        tags: tags && tags.length ? tags : undefined,
      };
    });
  },
  bytes: (addr: bigint, len: number) =>
    req<{ addr: Hex; hex: string }>('GET', `/api/bytes?addr=${hex(addr)}&len=${len}`),
  disasm: (addr: bigint, count: number) =>
    req<Insn[]>('GET', `/api/disasm?addr=${hex(addr)}&count=${count}`).then(noteInsns),
  /** Up to `count` items that end at `addr` (scrolling up; at a segment
   *  start, the end of the previous segment). */
  disasmBefore: (addr: bigint, count: number) =>
    req<Insn[]>('GET', `/api/disasm?addr=${hex(addr)}&count=${count}&before=1`).then(noteInsns),
  /** A pseudo C view without the library's #includes: the definitions,
   *  constants and declarations it uses instead. */
  selfContained: (text: string, addrs: string[]) =>
    req<{ text: string; addrs: string[] }>('POST', '/api/pseudo/self-contained', { text, addrs }),
  types: (filter: string, kind = '', library = '') =>
    req<TypeSearch>('GET', `/api/types?filter=${encodeURIComponent(filter)}&kind=${kind}&library=${encodeURIComponent(library)}`),
  /** The project's user types: its C declarations and applied types. */
  userTypes: () => req<UserTypes>('GET', '/api/types/user'),
  debugInfo: () => req<DebugInfo>('GET', '/api/debuginfo'),
  checkDebugFile: (path: string) => req<DebugCandidate>('GET', '/api/debuginfo?path=' + encodeURIComponent(path)),
  uploadDebugFile: async (file: File) => {
    const fd = new FormData();
    fd.append('file', file);
    const r = await fetch('/api/debug-info/upload', { method: 'POST', body: fd });
    const data = await r.json().catch(() => null);
    if (!r.ok)
      throw new Error(data?.error ?? `upload failed: HTTP ${r.status} ${r.statusText}`);
    if (!data) throw new Error('upload failed: no answer from the server');
    return data as DebugCandidate;
  },
  declineDebugInfo: () => req<DebugInfo>('POST', '/api/debuginfo/decline'),
  /** Loads in a server job; `onProgress` sees its phase until it is done. */
  loadDebugInfo: async (path?: string, force?: boolean,
                        onProgress?: (p: DebugLoadProgress) => void): Promise<DebugInfo> => {
    await req<{ job: boolean }>('POST', '/api/debuginfo/load', { path, force });
    return api.debugLoadDone(onProgress);
  },
  /** Downloads the missing debug file from the configured servers, then loads it. */
  downloadDebugInfo: async (onProgress?: (p: DebugLoadProgress) => void): Promise<DebugInfo> => {
    await req<{ job: boolean }>('POST', '/api/debuginfo/download', {});
    return api.debugLoadDone(onProgress);
  },
  /** Follows the debug info job to its end. */
  debugLoadDone: async (onProgress?: (p: DebugLoadProgress) => void): Promise<DebugInfo> => {
    for (;;) {
      const j = await req<DebugLoadJob>('GET', '/api/debuginfo/job');
      if (j.done) {
        if (j.error) throw new Error(j.error);
        return j.debugInfo!;
      }
      onProgress?.({ phase: j.phase ?? '', current: j.current ?? 0, total: j.total ?? 0, elapsed: j.elapsed ?? 0 });
      await new Promise((r) => setTimeout(r, 250));
    }
  },
  cancelDebugLoad: () => req<{ ok: boolean }>('DELETE', '/api/debuginfo/job'),
  unloadDebugInfo: () => req<DebugInfo>('POST', '/api/debuginfo/unload'),
  setUserTypes: (text: string) =>
    req<{ declared: string[]; errors: { line: number; message: string }[]; library: string }>('POST', '/api/types/user', { text }),
  /** key: func:ADDR | global:ADDR | local:FUNC:OFFSET; an empty decl removes. */
  applyType: (key: string, decl: string, v = '') => req<{ key: string }>('POST', '/api/types/apply', { key, decl, var: v }),
  typeEntry: (kind: TypeKind, name: string, library = '') =>
    req<TypeEntry>('GET', `/api/types/entry?kind=${kind}&name=${encodeURIComponent(name)}&library=${encodeURIComponent(library)}`),
  imports: () => req<{ imports: ImportInfo[] }>('GET', '/api/imports').then((r) => {
    r.imports.forEach((x) => noteDemangled(x.name, x.demangled));
    return r.imports;
  }),
  exports: () => req<{ exports: ExportInfo[] }>('GET', '/api/exports').then((r) => {
    r.exports.forEach((x) => noteDemangled(x.name, x.demangled));
    return r.exports;
  }),
  cfg: (addr: Hex, resolution?: Resolution) =>
    (resolution ? req<any>('POST', '/api/cfg', { addr, resolution }) : req<any>('GET', `/api/cfg?addr=${addr}`))
      .then((g) => { (g?.blocks ?? []).forEach((b: any) => noteInsns(b?.insns ?? [])); return g; }),
  functionAt: (addr: bigint) => req<FunctionExtent | null>('GET', `/api/function?addr=${hex(addr)}`),
  xrefs: (addr: bigint) => req<Xref[]>('GET', `/api/xrefs?addr=${hex(addr)}`),
  rtti: () => req<RttiClass[]>('GET', '/api/rtti'),
  strings: (filter: string) =>
    req<[Hex, string, boolean][]>('GET', `/api/strings?filter=${encodeURIComponent(filter)}`),
  guids: (filter: string) =>
    req<{
      addr: Hex;
      guid: string;
      label: string;
      knownName: string;
      kind: 'binary' | 'string';
      xrefs: { from: Hex; funcAddr: Hex | null; funcName: string; kind: string }[];
    }[]>('GET', `/api/guids?filter=${encodeURIComponent(filter)}`),
  crypto: (filter: string) =>
    req<[Hex, string][]>('GET', `/api/crypto?filter=${encodeURIComponent(filter)}`),
  cryptoLibraries: () =>
    req<{ library: string; evidence: string[]; structs: string[] }[]>('GET', '/api/crypto/libraries'),
  cryptoFunctions: () =>
    req<{ addr: Hex; name: string; tables: string[] }[]>('GET', '/api/crypto/functions'),
  applyCryptoTypes: () =>
    req<{ ok: boolean; added: number }>('POST', '/api/crypto/apply-types', {}),
  annotations: () => req<{ names: Record<Hex, string>; comments: Record<Hex, string> }>('GET', '/api/annotations'),
  annotate: (addr: bigint, a: { name?: string; comment?: string }) =>
    req<{ ok: boolean }>('POST', '/api/annotate', { addr: hex(addr), ...a }),
  /** Runs one agent tool directly; its text output. */
  tool: (name: string, args: Record<string, unknown>) =>
    req<{ output: string }>('POST', '/api/agent/tool', { name, arguments: args }).then((r) => r.output),
  lift: (addr: bigint, o: LiftOptions) => req<{ job: string }>('POST', '/api/lift', { addr: hex(addr), ...o }),
  job: (id: string) => req<LiftResult | { done: false; elapsed: number; phase?: string }>('GET', `/api/jobs/${id}`)
    .then((r) => { if (r.done) noteDemangledMap(r.demangled); return r; }),
  cancelJob: (id: string) => req<{ ok: boolean }>('DELETE', `/api/jobs/${id}`),
  /** Lift jobs that ran or run in the background (newest last). */
  jobs: () => req<JobInfo[]>('GET', '/api/jobs'),
  getExtra: (key: string) => req<any>('GET', `/api/extra?key=${encodeURIComponent(key)}`),
  setExtra: (key: string, value: unknown) => req<any>('POST', `/api/extra?key=${encodeURIComponent(key)}`, value),
  agentConfig: () => req<AgentConfig>('GET', '/api/agent/config'),
  setAgentConfig: (c: Partial<AgentConfig> & { apiKey?: string }) => req<AgentConfig>('POST', '/api/agent/config', c),
  agentModels: () => req<{ reachable: boolean; local: boolean; models?: string[]; error?: string }>('GET', '/api/agent/models'),
  modelsStatus: (refresh = false) => req<ModelsStatus>('GET', refresh ? '/api/models/status?refresh=1' : '/api/models/status'),
  setModelsConfig: (c: Partial<ModelsConfig>) => req<ModelsStatus>('POST', '/api/models/config', c),
  startModel: (slot: 'llm' | 'embed', overrides?: Partial<ModelsConfig>) => req<ModelsStatus>('POST', '/api/models/start', { slot, ...(overrides ?? {}) }),
  stopModel: (slot: 'llm' | 'embed') => req<ModelsStatus>('POST', '/api/models/stop', { slot }),
  downloadModel: (preset: string) => req<ModelDownloadStatus>('POST', '/api/models/download', { preset }),
  downloadStatus: () => req<ModelDownloadStatus>('GET', '/api/models/download'),
  cancelDownload: () => req<ModelDownloadStatus>('DELETE', '/api/models/download'),
  fsList: (path?: string, opts?: { dirsOnly?: boolean; ext?: string; showHidden?: boolean }) => {
    const q = new URLSearchParams();
    if (path) q.set('path', path);
    if (opts?.dirsOnly) q.set('dirsOnly', '1');
    if (opts?.ext) q.set('ext', opts.ext);
    if (opts?.showHidden) q.set('showHidden', '1');
    const qs = q.toString();
    return req<FsListResult>('GET', qs ? `/api/fs/list?${qs}` : '/api/fs/list');
  },
  ossIdentify: (opts: { index_path?: string; projects?: string; min_score?: number; max_functions?: number; apply_names?: boolean; use_embeddings?: boolean }) =>
    req<OssIdentifyResult>('POST', '/api/oss/identify', opts),
  nameAll: (o: NamingOptions) => req<{ ok: boolean }>('POST', '/api/agent/name-all', o),
  naming: () => req<NamingStatus>('GET', '/api/agent/name-all'),
  stopNaming: () => req<{ ok: boolean }>('DELETE', '/api/agent/name-all'),
  patchBuild: (r: PatchRequest) => req<{ ok: boolean }>('POST', '/api/patch', r),
  patchStatus: () => req<{ running: boolean; elapsed?: number; result?: PatchResult }>('GET', '/api/patch'),
  patchCancel: () => req<{ ok: boolean }>('DELETE', '/api/patch'),
  patchIR: async (r: PatchRequest) => {
    const res = await fetch('/api/patch/ir', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(r) });
    const text = await res.text();
    if (!res.ok) { let m = text; try { m = JSON.parse(text).error; } catch { /* raw */ } throw new Error(m); }
    return text;
  },
  agentStop: () => req<{ ok: boolean }>('POST', '/api/agent/stop', {}),
};

export interface AgentEvent { type: string; data: any }

/** POSTs one agent turn and calls `onEvent` for each server-sent event. */
export async function streamAgent(body: unknown, onEvent: (e: AgentEvent) => void,
                                  signal: AbortSignal) {
  const r = await fetch('/api/agent', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body), signal,
  });
  if (!r.ok || !r.body) throw new Error(`agent request failed: ${r.status}`);
  const reader = r.body.getReader();
  const dec = new TextDecoder();
  let buf = '';
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    buf += dec.decode(value, { stream: true });
    let i;
    while ((i = buf.indexOf('\n\n')) >= 0) {
      const chunk = buf.slice(0, i);
      buf = buf.slice(i + 2);
      let type = 'message', data = '';
      for (const line of chunk.split('\n')) {
        if (line.startsWith('event: ')) type = line.slice(7);
        else if (line.startsWith('data: ')) data += line.slice(6);
      }
      try { onEvent({ type, data: data ? JSON.parse(data) : null }); } catch { /* ignore */ }
    }
  }
}
