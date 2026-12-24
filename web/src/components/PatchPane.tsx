// Recompiling lifted functions into the binary (exact mode, PE): choose
// functions, export the LLVM IR, build NAME.kraftwerk.EXT and see how each
// function fared in the emulator check.

import { useEffect, useRef, useState } from 'react';
import { api, big, hex, type PatchResult } from '../api';
import { saveFromEngine, saveText } from '../save';
import { displayName, getState, navigate, setStatus, useStore, shownName } from '../store';

interface Saved { functions: string[]; wipe: boolean; verify: boolean; gapKB: number }

export function PatchPane() {
  const session = useStore((s) => s.session);
  const { app, emulation } = useStore((s) => s.features);
  const func = useStore((s) => s.func);
  useStore((s) => s.demangle); // names shown demangled
  const names = useStore((s) => s.names);
  const [cfg, setCfg] = useState<Saved>({ functions: [], wipe: false, verify: true, gapKB: 256 });
  const [running, setRunning] = useState(false);
  const [elapsed, setElapsed] = useState(0);
  const [result, setResult] = useState<PatchResult | null>(null);
  const [err, setErr] = useState('');
  const loaded = useRef(false);

  useEffect(() => {
    loaded.current = false;
    setResult(null);
    if (!session) return;
    api.getExtra('patch').then((v) => {
      if (v && Array.isArray(v.functions)) setCfg({ wipe: false, verify: true, gapKB: 256, ...v });
      loaded.current = true;
    }).catch(() => { loaded.current = true; });
    api.patchStatus().then((s) => { if (s.result) setResult(s.result); if (s.running) poll(); }).catch(() => {});
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [session?.path]);

  const save = (c: Saved) => {
    setCfg(c);
    if (loaded.current) api.setExtra('patch', c).catch(() => {});
  };
  const add = (addrs: string[]) => save({ ...cfg, functions: Array.from(new Set([...cfg.functions, ...addrs])) });
  const remove = (a: string) => save({ ...cfg, functions: cfg.functions.filter((x) => x !== a) });

  const poll = () => {
    setRunning(true);
    const tick = async () => {
      const s = await api.patchStatus();
      if (s.running) { setElapsed(s.elapsed ?? 0); setTimeout(tick, 500); return; }
      setRunning(false);
      if (s.result) {
        setResult(s.result);
        setStatus(s.result.ok ? `patched binary written: ${s.result.output}` : `patch failed: ${s.result.error}`);
      }
    };
    tick();
  };
  const request = () => ({ functions: cfg.functions, wipe: cfg.wipe, verify: cfg.verify, gapKB: cfg.gapKB });
  const build = async () => {
    setErr('');
    try { await api.patchBuild(request()); poll(); } catch (e: any) { setErr(String(e.message ?? e)); }
  };
  const exportIR = async () => {
    setErr('');
    try {
      saveText((session?.name ?? 'patch') + '.kraftwerk.ll', await api.patchIR(request()));
    } catch (e: any) { setErr(String(e.message ?? e)); }
  };
  const addCurrent = () => {
    const s = getState();
    const a = s.func ? s.func.addr : s.cursor !== null ? hex(s.cursor) : null;
    if (a) add([a]);
  };
  const addSigned = () => {
    // Functions whose analysis found no unresolved control flow.
    const s = getState();
    add([...s.summaries.values()].filter((x) => x.complete).map((x) => x.addr));
  };

  if (!session) return <div className="pane"><div className="empty">No binary</div></div>;
  if (session.format !== 'PE') return <div className="pane"><div className="empty">Recompiling into the binary works for PE files so far.</div></div>;

  const byAddr = new Map((result?.functions ?? []).map((f) => [f.addr, f]));
  return (
    <div className="pane">
      <div className="pane-header">
        <button className="btn small" disabled={!func} onClick={addCurrent} title="Add the function at the cursor">+ current</button>
        <button className="btn small" onClick={addSigned} title="Add every function whose analysis is complete (run Analyze all first)">+ all complete</button>
        <button className="btn small" disabled={!cfg.functions.length} onClick={() => save({ ...cfg, functions: [] })}>Clear</button>
        <span style={{ flex: 1 }} />
        <label title="Fill the rest of a replaced function's original code with int3 when nothing outside it jumps in"><input type="checkbox" checked={cfg.wipe} onChange={(e) => save({ ...cfg, wipe: e.target.checked })} />wipe originals</label>
        {emulation && <label title="Run each patched function against the original in the emulator"><input type="checkbox" checked={cfg.verify} onChange={(e) => save({ ...cfg, verify: e.target.checked })} />verify</label>}
        <label title="Distance between the original stack and the native stack of the compiled code">gap
          <select value={cfg.gapKB} onChange={(e) => save({ ...cfg, gapKB: Number(e.target.value) })}>
            {[64, 128, 256, 512, 1024].map((k) => <option key={k} value={k}>{k} KB</option>)}
          </select>
        </label>
      </div>
      <div className="pane-header">
        <button className="btn small" disabled={!cfg.functions.length || running} onClick={exportIR}>Export LLVM IR</button>
        {running
          ? <button className="btn small" onClick={() => api.patchCancel()}>Building… {elapsed.toFixed(1)}s (cancel)</button>
          : <button className="btn small primary" disabled={!cfg.functions.length} onClick={build}>Build patched binary</button>}
        <span style={{ color: 'var(--fg-dim)', fontSize: 12 }}>{cfg.functions.length} functions · exact mode</span>
      </div>
      {err && <div className="error-box">{err}</div>}
      {result && (
        <div className="patch-result">
          {result.ok
            ? <div style={{ color: 'var(--ok)' }}>{app
                ? <button className="btn small primary" onClick={() => saveFromEngine(result.output.split('/').pop()!, '/api/patch/output')}>Save the patched binary…</button>
                : <>written: <span className="mono">{result.output}</span></>} · section {result.section} ({result.sectionSize} bytes) · {result.seconds.toFixed(1)}s</div>
            : <div style={{ color: 'var(--danger)' }}>{result.error}</div>}
          {result.notes.map((n, i) => <div key={i} style={{ color: 'var(--fg-dim)' }}>{n}</div>)}
          <div style={{ color: 'var(--fg-dim)' }}>
            {result.functions.filter((f) => f.patched).length} patched · {result.functions.filter((f) => f.verified).length} verified ·{' '}
            {result.functions.filter((f) => f.verification.startsWith('mismatch')).length} mismatches · {result.functions.filter((f) => !f.patched).length} not patched
          </div>
        </div>
      )}
      <div className="pane-body mono">
        <table className="patch-table">
          <tbody>
            {cfg.functions.map((a) => {
              const r = byAddr.get(a);
              const cls = !r ? '' : r.verification.startsWith('mismatch') || r.status.startsWith('failed') ? 'bad' : r.patched ? 'good' : 'warn';
              return (
                <tr key={a} className={cls}>
                  <td><a className="addr-link" onClick={() => navigate(big(a))}>{a.replace(/^0x/, '')}</a></td>
                  <td className="pname">{shownName(names.get(big(a)) ?? displayName(big(a)))}</td>
                  <td className="pstatus" title={r ? `${r.status}\n${r.verification}` : ''}>{r ? r.status + (r.wiped ? ', wiped' : '') : ''}</td>
                  <td className="pver" title={r?.verification}>{r?.verification}</td>
                  <td><button className="btn small ghost" onClick={() => remove(a)} title="Remove">✕</button></td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {!cfg.functions.length && (
          <div className="empty" style={{ textAlign: 'left' }}>
            Choose functions to replace with their recompiled lift. Each keeps its exact machine semantics: a trampoline carries the full
            register state into the compiled code, calls out run the real callees, and anything that could not be lifted continues in the
            original code. The result is written next to the binary as <code>NAME.kraftwerk.exe</code>; the original stays untouched.
          </div>
        )}
      </div>
    </div>
  );
}
