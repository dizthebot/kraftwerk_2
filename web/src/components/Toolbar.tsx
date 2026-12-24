import { useEffect, useRef, useState } from 'react';
import { COPYRIGHT, Logo } from './Logo';
import { api, type RecentFile } from '../api';
import { useLayout } from '../layout';
import { PANES, showPane, resetLayout } from '../App';
import { cancelAnalysis, cancelLiftAll, clearLiftCache, liftAllPercent, liftAllPhase, loadSession, refreshModelsStatus, setStatus, startAnalysis, startLiftAll } from '../store';
import { THEMES, applyTheme, cancelLift, goBack, goForward, liftCurrent, setLiftOptions, setState, useStore } from '../store';

export function Toolbar() {
  const session = useStore((s) => s.session);
  const o = useStore((s) => s.liftOptions);
  // AArch64 binaries come with aapcs64 (x0), eBPF with ebpf (r0), RISC-V
  // with lp64d or lp64 (RV64) and ilp32d or ilp32 (RV32) (a0).
  const a64 = session?.abi === 'aapcs64';
  const ebpf = session?.abi === 'ebpf';
  const rv64 = session?.abi === 'lp64d' || session?.abi === 'lp64';
  const rv32 = session?.abi === 'ilp32d' || session?.abi === 'ilp32';
  const rv = rv64 || rv32;
  const curAbi = o.abi || session?.abi;
  const retReg = curAbi === 'aapcs64' ? 'x0' : curAbi === 'ebpf' ? 'r0'
    : curAbi === 'lp64d' || curAbi === 'lp64' || curAbi === 'ilp32d' || curAbi === 'ilp32' ? 'a0' : 'rax';
  const theme = useStore((s) => s.theme);
  const features = useStore((s) => s.features);
  // On phones this is the menu (phone.tsx): only what applies to the file,
  // and the panes are at the bottom.
  const phone = useLayout() !== 'desktop';
  const native = !phone || (!!session && !session.kind);
  const version = useStore((s) => s.version);
  const lift = useStore((s) => s.lift);
  const history = useStore((s) => s.history.length);
  const future = useStore((s) => s.future.length);
  const analysis = useStore((s) => s.analysis);
  const [recent, setRecent] = useState<RecentFile[]>([]);
  const [deobfOpen, setDeobfOpen] = useState(false);
  const deobfRef = useRef<HTMLDivElement>(null);
  const liftAll = useStore((s) => s.liftAll);
  const modelsStatus = useStore((s) => s.modelsStatus);
  const [analyzeOpen, setAnalyzeOpen] = useState(false);
  const analyzeRef = useRef<HTMLDivElement>(null);
  useEffect(() => { void refreshModelsStatus(); }, []);
  useEffect(() => {
    if (!analyzeOpen) return;
    const onDown = (e: MouseEvent) => {
      if (analyzeRef.current && !analyzeRef.current.contains(e.target as Node)) setAnalyzeOpen(false);
    };
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') setAnalyzeOpen(false); };
    document.addEventListener('mousedown', onDown);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onDown);
      document.removeEventListener('keydown', onKey);
    };
  }, [analyzeOpen]);
  useEffect(() => { api.recent().then(setRecent).catch(() => {}); }, [session?.path]);
  useEffect(() => {
    if (!deobfOpen) return;
    const onDown = (e: MouseEvent) => {
      if (deobfRef.current && !deobfRef.current.contains(e.target as Node))
        setDeobfOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setDeobfOpen(false);
    };
    document.addEventListener('mousedown', onDown);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onDown);
      document.removeEventListener('keydown', onKey);
    };
  }, [deobfOpen]);

  const activeDeobf: string[] = [];
  if (o.resolve) activeDeobf.push('resolve');
  if (o.mba) activeDeobf.push('MBA');
  if (o.snapshot) activeDeobf.push('snapshot');
  if (o.evalLoops !== false) activeDeobf.push('loops');
  if (o.devirtualize) activeDeobf.push('devirt');
  if (o.optimize) activeDeobf.push('simplify');
  if (o.lean) activeDeobf.push('Lean');

  return (
    <div className="toolbar">
      <span className="brand" title={`Kraftwerk ${version} · ${COPYRIGHT}`}><Logo size={18} />Kraftwerk <span className="brand-sub">Studio</span><sup>™</sup>{version && <span className="brand-version">{version}</span>}</span>
      <button className="btn" onClick={() => setState({ dialog: { kind: 'open' } })}>Open…</button>
      <select value="" title="Recently opened binaries" disabled={!recent.length}
              onChange={async (e) => {
                const p = e.target.value;
                if (!p) return;
                setState({ loading: `Opening ${p.split(/[\\/]/).pop()}…` });
                try { const s = await api.open(p); clearLiftCache(); await loadSession(s); }
                catch (err: any) { setStatus(String(err.message ?? err)); setState({ loading: null }); }
              }}>
        <option value="">Recent…</option>
        {recent.map((r) => (
          <option key={r.path} value={r.path} disabled={!r.exists} title={r.path}>
            {r.name} ({r.format}){r.exists ? '' : ' — missing'}
          </option>
        ))}
      </select>
      {features.emulation && (!phone || session?.format === 'PE') && <button className="btn" disabled={!session || session.format !== 'PE'} title="Run the PE loader stub in the emulator and lift from its state"
              onClick={() => setState({ dialog: { kind: 'loader' } })}>Emulate loader…</button>}
      {!features.app && (!phone || session?.format === 'PE') && <button className={'btn' + (session?.memoryDump ? ' active' : '')} disabled={!session || session.format !== 'PE'}
              title={session?.memoryDump ? 'Memory state from ' + session.memoryDump.path : 'Lift with the memory of the running program from a Windows minidump (.dmp)'}
              onClick={() => setState({ dialog: { kind: 'memoryDump' } })}>Memory dump{session?.memoryDump ? ' ✓' : '…'}</button>}
      {native && <>
      <div className="sep" />
      <button className="btn ghost" disabled={!history} onClick={goBack} title="Back (Esc)">◀</button>
      <button className="btn ghost" disabled={!future} onClick={goForward} title="Forward (Alt+→)">▶</button>
      {!phone && <button className="btn" disabled={!session} onClick={() => setState({ dialog: { kind: 'goto' } })} title="Go to address or name (g)">Go to…</button>}
      <div className="sep" />
      <label title="Calling convention: prunes dead state and promotes the stack">
        ABI
        <select value={o.abi} onChange={(e) => setLiftOptions({ abi: e.target.value })}>
          <option value="">none</option>
          {!a64 && !ebpf && !rv && <option value="win64">win64</option>}
          {!a64 && !ebpf && !rv && <option value="sysv">sysv</option>}
          {(a64 || !session) && <option value="aapcs64">aapcs64</option>}
          {(ebpf || !session) && <option value="ebpf">ebpf</option>}
          {(rv64 || !session) && <option value="lp64d">lp64d</option>}
          {(rv64 || !session) && <option value="lp64">lp64</option>}
          {(rv32 || !session) && <option value="ilp32d">ilp32d</option>}
          {(rv32 || !session) && <option value="ilp32">ilp32</option>}
        </select>
      </label>
      <label title={`Signature of the LLVM views: the full machine state, or a C function taking the convention's argument registers and returning ${retReg} (void if no return path sets ${retReg}). Needs an ABI.`}>
        returns
        <select value={o.returns ?? 'state'} onChange={(e) => setLiftOptions({ returns: e.target.value as 'state' | 'rax' })}>
          <option value="rax">{retReg} (C)</option>
          <option value="state">state</option>
        </select>
      </label>
      <label title="Lift called functions (2 levels) to give calls their real argument count (with returns: rax)"><input type="checkbox" checked={o.calleeArity ?? true} disabled={o.returns !== 'rax'} onChange={(e) => setLiftOptions({ calleeArity: e.target.checked })} />callee arity</label>
      <div className="menu-wrap" ref={deobfRef}>
        <button
          className={`btn${deobfOpen ? ' active' : ''}`}
          aria-expanded={deobfOpen}
          title={activeDeobf.length ? `Deobfuscation options (active: ${activeDeobf.join(', ')})` : 'Deobfuscation options (none active)'}
          onClick={() => setDeobfOpen((v) => !v)}
        >
          Deobfuscation{activeDeobf.length > 0 && <span className="menu-badge">{activeDeobf.length}</span>} ▾
        </button>
        {deobfOpen && (
          <div className="menu-panel" role="menu">
            <div className="menu-title">Deobfuscation</div>
            <label className="menu-item" title="Iteratively resolve indirect jumps, jump tables, constant targets, and opaque or constant conditional branches">
              <input type="checkbox" checked={o.resolve} onChange={(e) => setLiftOptions({ resolve: e.target.checked })} />
              <span>Resolve control flow</span>
            </label>
            <label className="menu-item" title="Simplify mixed boolean-arithmetic (MBA) expressions with SiMBA, prove opaque predicates, and fold constant-returning MBA helper functions with Z3">
              <input type="checkbox" checked={o.mba} onChange={(e) => setLiftOptions({ mba: e.target.checked })} />
              <span>Simplify MBA</span>
            </label>
            <label className="menu-item" title="Treat the binary as a memory snapshot: fold loads from writable data sections (.data) using their initial image bytes when the function does not overwrite them (useful for obfuscated keys, jump bases, and decoy tables)">
              <input type="checkbox" checked={!!o.snapshot} onChange={(e) => setLiftOptions({ snapshot: e.target.checked })} />
              <span>Memory snapshot</span>
            </label>
            <label className="menu-item" title="Run loops whose state is known at lift time (anti-tamper checksums over the code, decryption over constant data) and keep only their result. Turn off to see such checks as loops.">
              <input type="checkbox" checked={o.evalLoops !== false} onChange={(e) => setLiftOptions({ evalLoops: e.target.checked })} />
              <span>Evaluate constant loops</span>
            </label>
            <label className="menu-item" title="Devirtualize: evaluate the function through an interpreter it calls with constant bytecode; recovered virtual instructions show as vm.insn in the mach view">
              <input type="checkbox" checked={!!o.devirtualize} onChange={(e) => setLiftOptions({ devirtualize: e.target.checked })} />
              <span>Devirtualize VM</span>
            </label>
            <div className="menu-sep" />
            <label className="menu-item" title="Run MLIR canonicalization, CSE, read-only image constant folding, and SIMD vectorization passes">
              <input type="checkbox" checked={o.optimize} onChange={(e) => setLiftOptions({ optimize: e.target.checked })} />
              <span>Simplify IR</span>
            </label>
            {!features.app && <><div className="menu-sep" />
            <label className="menu-item" title="After the lift, check every deobfuscation step it took (opaque predicates, constant values, stack offsets, path conditions, MBA rewrites) as a Lean 4 theorem proven with bv_decide, independently of Z3. Results in the Proofs tab. Needs Lean 4 (elan) on the server's machine; can take minutes.">
              <input type="checkbox" checked={!!o.lean} onChange={(e) => setLiftOptions({ lean: e.target.checked })} />
              <span>Verify with Lean</span>
            </label></>}
          </div>
        )}
      </div>
      <label title="LLVM optimization level for the -O tab and the assembly">
        LLVM
        <select value={o.optLevel} onChange={(e) => setLiftOptions({ optLevel: Number(e.target.value) })}>
          <option value={0}>-O0</option><option value={1}>-O1</option><option value={2}>-O2</option><option value={3}>-O3</option>
        </select>
      </label>
      {phone ? null : lift?.running
        ? <button className="btn" onClick={cancelLift}>Cancel lift</button>
        : <button className="btn primary" disabled={!session} onClick={() => liftCurrent(true)} title="Lift the current function (F5)">Lift (F5)</button>}
      {liftAll?.running
        ? <button className="btn" onClick={cancelLiftAll} title="Cancel lifting all functions (the lifts done so far stay stored)">
            Lift all {liftAllPercent(liftAll)}% ({liftAllPhase(liftAll)})…
          </button>
        : analysis?.running
        ? <button className="btn" onClick={cancelAnalysis} title="Cancel the analysis">Analyzing {analysis.done}/{analysis.total}…</button>
        : <div className="menu-wrap" ref={analyzeRef}>
            <button className={`btn${analyzeOpen ? ' active' : ''}`} disabled={!session} aria-expanded={analyzeOpen}
                    onClick={(e) => { if (e.shiftKey) startAnalysis(true); else setAnalyzeOpen((v) => !v); }}
                    title="Analyze every function: signatures, or full lifts (Shift: redo the signatures)">Analyze all ▾</button>
            {analyzeOpen && (
              <div className="menu-panel" role="menu">
                <div className="menu-title">Analyze all</div>
                <div className="menu-item" role="menuitem" onClick={() => { setAnalyzeOpen(false); setState({ dialog: { kind: 'discover' } }); }}
                     title="Find function starts and extents in the code: calls, tail calls, jump tables, unwind info, code pointers and prologues, in parallel">
                  Find functions <span className="menu-hint">starts and extents</span>
                </div>
                <div className="menu-sep" />
                <div className="menu-item" role="menuitem" onClick={() => { setAnalyzeOpen(false); startAnalysis(false); }}
                     title="Lift every function bottom-up over the call graph, in parallel, and record argument counts and return values">
                  Signatures <span className="menu-hint">args and returns</span>
                </div>
                <div className="menu-item" role="menuitem" onClick={() => { setAnalyzeOpen(false); startAnalysis(true); }}
                     title="The same, computing every signature again instead of reusing the stored ones">
                  Signatures, redo all
                </div>
                <div className="menu-sep" />
                <div className="menu-item" role="menuitem" onClick={() => { setAnalyzeOpen(false); startLiftAll(); }}
                     title="Signatures first, then a full lift (pseudo C and the other views) of every function with the current lift options, stored in the project database: they open without lifting again. Progress in the Jobs window.">
                  Lift all functions <span className="menu-hint">pseudo C, current options</span>
                </div>
              </div>
            )}
          </div>}
      {session && !session.kind &&
        <button className="btn" onClick={() => setState({ dialog: { kind: 'debugInfo' } })}
                title="PDB or DWARF: where it is, load or unload it">Debug info…</button>}
      </>}
      <span style={{ flex: 1 }} />
      {!phone && <select value="" title="Show a window (reopens closed ones)"
              onChange={(e) => { const v = e.target.value; if (v === '__reset') resetLayout(); else if (v) showPane(v); }}>
        <option value="">Windows…</option>
        {PANES.map((p) => <option key={p.id} value={p.id}>{p.title}</option>)}
        <option value="__reset">Reset layout</option>
      </select>}
      <label>
        Theme
        <select value={theme} onChange={(e) => applyTheme(e.target.value as any)}>
          {THEMES.map((t) => <option key={t.id} value={t.id}>{t.label}</option>)}
        </select>
      </label>
      <button className="btn" onClick={() => setState({ dialog: features.app ? { kind: 'models', tab: 'agent' } : { kind: 'models' } })}
              title={modelsStatus
                ? `Local AI & Models — Model A: ${modelsStatus.llm.reachable ? 'ready' : 'stopped'} · Model B: ${modelsStatus.embed.reachable ? 'ready' : 'stopped'} · OSS index: ${modelsStatus.ossIndex.exists ? `${modelsStatus.ossIndex.projects ?? 0} libs` : 'not found'}`
                : 'Configure, download and launch local Model A / Model B servers and OSS index'}>
        <span style={{ color: modelsStatus?.llm.reachable ? 'var(--ok)' : modelsStatus?.llm.loading ? 'var(--warn)' : 'var(--fg-dim)' }}>●</span>{' '}
        Models…
      </button>
      <button className="btn" onClick={() => setState({ dialog: { kind: 'settings' } })}
              title="Appearance, fonts and Studio settings">Settings…</button>
    </div>
  );
}
