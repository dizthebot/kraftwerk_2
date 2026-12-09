import { useEffect, useRef, useState } from 'react';
import { api, big, hex, type RecentFile } from '../api';
import { SetTypeDialog, UserTypesDialog } from './TypeDialogs';
import { DebugInfoDialog } from './DebugInfoDialog';
import { DiscoverDialog } from './DiscoverDialog';
import {
  clearLiftCache, comment, getState, loadSession, goTo, refreshFunctions, rename,
  setState, setStatus, useStore, displayName, pollNaming, renameVariable, shownName } from '../store';

export function Modal({ title, children, onClose }: { title: string; children: React.ReactNode; onClose: () => void }) {
  return (
    <div className="modal-back" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose(); }}
         onKeyDown={(e) => { if (e.key === 'Escape') onClose(); e.stopPropagation(); }}>
      <div className="modal"><h3>{title}</h3>{children}</div>
    </div>
  );
}

const close = () => setState({ dialog: null });

/** A name the function has no name of its own behind: sub_ADDR, or an
 *  RTTI placeholder for a virtual method ("ns::Foo::M3", "Foo::Base_M1"). */
function placeholderName(n: string) {
  return n.startsWith('sub_') || /::(?:\w+_)?M\d+$/.test(n);
}

function OpenDialog() {
  const [path, setPath] = useState('');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const [over, setOver] = useState(false);
  const file = useRef<HTMLInputElement>(null);
  const [recent, setRecent] = useState<RecentFile[]>([]);
  useEffect(() => { api.recent().then(setRecent).catch(() => {}); }, []);
  const done = async (p: Promise<any>) => {
    setBusy(true); setErr('');
    try { const s = await p; close(); clearLiftCache(); await loadSession(s); }
    catch (e: any) { setErr(String(e.message ?? e)); setState({ loading: null }); }
    finally { setBusy(false); }
  };
  return (
    <Modal title="Open binary" onClose={close}>
      <div className="row">
        <label>Path on disk</label>
        <input type="text" autoFocus value={path} placeholder="/path/to/binary.dll or process.dmp"
               onChange={(e) => setPath(e.target.value)} onKeyDown={(e) => { if (e.key === 'Enter' && path) done(api.open(path)); }} />
        <button className="btn primary" disabled={!path || busy} onClick={() => done(api.open(path))}>Open</button>
      </div>
      <div className="hint">Names and comments are saved next to the binary as <code>NAME.kraftwerk.json</code>.</div>
      {recent.length > 0 && (
        <div>
          <div className="hint" style={{ marginBottom: 4 }}>Recent</div>
          {recent.map((r) => (
            <div key={r.path} className="recent-row" title={r.path}
                 style={{ opacity: r.exists ? 1 : 0.5, cursor: r.exists ? 'pointer' : 'default' }}
                 onClick={() => r.exists && !busy && done(api.open(r.path))}>
              <span className="addr-link" style={{ fontFamily: 'inherit' }}>{r.name}</span>
              <span className="hint"> {r.format} · {r.path}{r.exists ? '' : ' (missing)'}</span>
            </div>
          ))}
        </div>
      )}
      <div className={'dropzone' + (over ? ' over' : '')}
           onClick={() => file.current?.click()}
           onDragOver={(e) => { e.preventDefault(); setOver(true); }}
           onDragLeave={() => setOver(false)}
           onDrop={(e) => { e.preventDefault(); setOver(false); const f = e.dataTransfer.files[0]; if (f) done(api.upload(f)); }}>
        …or drop a file here / click to upload (stored in ~/.cache/kraftwerk/uploads)
        <input ref={file} type="file" hidden onChange={(e) => { const f = e.target.files?.[0]; if (f) done(api.upload(f)); }} />
      </div>
      {busy && <div className="progress"><div className="spinner" /> Loading…</div>}
      {err && <div className="error-box">{err}</div>}
      <div className="actions"><button className="btn" onClick={close}>Cancel</button></div>
    </Modal>
  );
}

/** Go to (g). The targets that worked are kept in the project database
 *  (extra "gotoHistory", newest first, at most 50): Up/Down in the input
 *  walk them like a shell history, and the latest are listed while the
 *  input is empty. */
const GOTO_HISTORY = 'gotoHistory';
const GOTO_HISTORY_MAX = 50;

function GotoDialog() {
  const functions = useStore((s) => s.functions);
  const [q, setQ] = useState('');
  const [err, setErr] = useState('');
  const [history, setHistory] = useState<string[]>([]);
  // -1: what the user typed (kept in typed); 0..: history entries.
  const [pos, setPos] = useState(-1);
  const typed = useRef('');
  useEffect(() => {
    api.getExtra(GOTO_HISTORY)
      .then((h) => { if (Array.isArray(h)) setHistory(h.filter((x) => typeof x === 'string')); })
      .catch(() => {});
  }, []);
  const matches = q && !/^(0x)?[0-9a-f]+$/i.test(q)
    ? functions.filter((f) => f.name.toLowerCase().includes(q.toLowerCase())).slice(0, 12) : [];
  const remember = (entry: string) => {
    const h = [entry, ...history.filter((x) => x !== entry)].slice(0, GOTO_HISTORY_MAX);
    api.setExtra(GOTO_HISTORY, h).catch(() => {});
  };
  const jump = (addr: bigint, entry: string) => { remember(entry); goTo(addr); close(); };
  const go = (text = q) => {
    const t = text.trim();
    if (/^(0x)?[0-9a-f]+$/i.test(t)) { const a = big(t); jump(a, hex(a)); return; }
    const f = functions.find((x) => x.name === t) ?? matches[0];
    if (f) jump(big(f.addr), f.name); else setErr('not found');
  };
  const step = (d: number) => {
    if (!history.length) return;
    const n = Math.max(-1, Math.min(history.length - 1, pos + d));
    if (n === pos) return;
    if (pos === -1) typed.current = q;
    setPos(n);
    setQ(n === -1 ? typed.current : history[n]);
    setErr('');
  };
  return (
    <Modal title="Go to address or name" onClose={close}>
      <input type="text" autoFocus value={q}
             onChange={(e) => { setQ(e.target.value); setErr(''); setPos(-1); }}
             onKeyDown={(e) => {
               if (e.key === 'Enter') go();
               else if (e.key === 'ArrowUp') { e.preventDefault(); step(1); }
               else if (e.key === 'ArrowDown') { e.preventDefault(); step(-1); }
             }}
             placeholder={history.length ? '0x180001000 or name · ↑↓ earlier targets' : '0x180001000 or name'} />
      {matches.map((f) => (
        <div key={f.addr} className="addr-link" style={{ fontFamily: 'var(--font-mono)' }}
             onClick={() => jump(big(f.addr), f.name)}>{f.addr} {f.name}</div>
      ))}
      {!q && history.length > 0 && (
        <div className="goto-recent">
          <div className="hint">Recent (↑↓)</div>
          {history.slice(0, 8).map((h) => (
            <div key={h} className="addr-link" style={{ fontFamily: 'var(--font-mono)' }} onClick={() => go(h)}>{h}</div>
          ))}
        </div>
      )}
      {err && <div className="warn">{err}</div>}
      <div className="actions"><button className="btn" onClick={close}>Cancel</button><button className="btn primary" onClick={() => go()}>Go</button></div>
    </Modal>
  );
}

function TextDialog({ kind, addr }: { kind: 'rename' | 'comment'; addr: bigint }) {
  const names = useStore((s) => s.names);
  const comments = useStore((s) => s.comments);
  const [v, setV] = useState(kind === 'rename' ? names.get(addr) ?? displayName(addr) : comments.get(addr) ?? '');
  const ok = async () => {
    try {
      if (kind === 'rename') await rename(addr, v.trim());
      else await comment(addr, v);
      close();
    } catch (e: any) { setStatus(String(e.message ?? e)); }
  };
  return (
    <Modal title={kind === 'rename' ? `Rename ${hex(addr)}` : `Comment at ${hex(addr)}`} onClose={close}>
      <input type="text" autoFocus value={v} onChange={(e) => setV(e.target.value)} onKeyDown={(e) => { if (e.key === 'Enter') ok(); }} />
      <div className="hint">Empty removes the {kind === 'rename' ? 'name' : 'comment'}.</div>
      <div className="actions"><button className="btn" onClick={close}>Cancel</button><button className="btn primary" onClick={ok}>OK</button></div>
    </Modal>
  );
}

/** N on a variable in the pseudo C: names a parameter or local. */
function VarDialog({ func, word }: { func: bigint; word: string }) {
  const [v, setV] = useState(word);
  const [err, setErr] = useState('');
  const ok = async () => {
    try {
      const msg = await renameVariable(func, word, v.trim());
      if (msg) setErr(msg);
      else close();
    } catch (e: any) { setErr(String(e.message ?? e)); }
  };
  return (
    <Modal title={`Rename variable ${word}`} onClose={close}>
      <input type="text" autoFocus value={v} onFocus={(e) => e.target.select()} onChange={(e) => setV(e.target.value)} onKeyDown={(e) => { if (e.key === 'Enter') ok(); }} />
      <div className="hint">A parameter or local of {shownName(displayName(func))}; empty restores the lifter's name. Saved in the project.</div>
      {err && <div className="error-box">{err}</div>}
      <div className="actions"><button className="btn" onClick={close}>Cancel</button><button className="btn primary" onClick={ok}>OK</button></div>
    </Modal>
  );
}

function LoaderDialog() {
  const [args, setArgs] = useState('');
  const [stopAt, setStopAt] = useState('');
  const [anyway, setAnyway] = useState(false);
  const [busy, setBusy] = useState(false);
  const [res, setRes] = useState<any>(null);
  const [err, setErr] = useState('');
  const run = async () => {
    setBusy(true); setErr(''); setRes(null);
    try {
      const r = await api.loader(args, stopAt, anyway);
      setRes(r);
      if (r.applied) { clearLiftCache(); setState({ session: r.session, lift: null }); await refreshFunctions(); }
    } catch (e: any) { setErr(String(e.message ?? e)); }
    finally { setBusy(false); }
  };
  return (
    <Modal title="Emulate the loader stub" onClose={close}>
      <div className="hint">Runs the PE from its entry point in Unicorn with a minimal Windows environment until the stub hands over
        (the first new section entered after an API call) or until the stop address, then lifts from that state: decrypted memory,
        resolved import slots, pages made writable.</div>
      <div className="row"><label>Arguments</label><input type="text" value={args} onChange={(e) => setArgs(e.target.value)} placeholder="command-line arguments" /></div>
      <div className="row"><label>Stop at</label><input type="text" value={stopAt} onChange={(e) => setStopAt(e.target.value)} placeholder="automatic" /></div>
      <label><input type="checkbox" checked={anyway} onChange={(e) => setAnyway(e.target.checked)} /> use the state even if the loader did not hand over</label>
      {busy && <div className="progress"><div className="spinner" /> Emulating…</div>}
      {err && <div className="error-box">{err}</div>}
      {res && (
        <div>
          <div style={{ color: res.applied ? 'var(--ok)' : 'var(--warn)' }}>
            {res.stopReason} at {res.stoppedAt} — {res.applied ? 'state applied' : 'state not applied'} · {res.api.length} API calls · {res.slots.length} resolved slots
          </div>
          <pre>{res.api.join('\n')}{'\n'}{res.slots.map((s: any) => `slot ${s.addr}: ${s.name}`).join('\n')}</pre>
        </div>
      )}
      <div className="actions"><button className="btn" onClick={close}>Close</button><button className="btn primary" disabled={busy} onClick={run}>Run</button></div>
    </Modal>
  );
}

/** A Windows minidump (.dmp) of the running program as the memory state:
 *  attach to the opened binary (loaded at the same base in the dump), or
 *  detach. Opening a .dmp itself takes its main module from the dump. */
function MemoryDumpDialog() {
  const session = useStore((s) => s.session);
  const md = session?.memoryDump ?? null;
  const [path, setPath] = useState(md && !md.opened ? md.path : '');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const run = async (p: string) => {
    setBusy(true); setErr('');
    try {
      const r = await api.memoryDump(p);
      clearLiftCache(); setState({ session: r.session, lift: null }); await refreshFunctions();
      if (p) setStatus('memory dump attached'); else setStatus('memory dump detached');
    } catch (e: any) { setErr(String(e.message ?? e)); }
    finally { setBusy(false); }
  };
  const mib = (n: number) => (n / (1 << 20)).toFixed(n < 10 << 20 ? 1 : 0) + ' MiB';
  return (
    <Modal title="Memory dump" onClose={close}>
      <div className="hint">A Windows minidump (.dmp: procdump, Task Manager, WinDbg <code>.dump</code>) of the running program:
        the binary's sections take the bytes the process had, reads elsewhere (heap, stacks, other modules, KUSER_SHARED_DATA)
        come from the dump, and lifts fold loads as from a memory snapshot. The dump must have the binary loaded at its image
        base; otherwise open the .dmp itself (Open…), which lifts its main module at its run-time address.</div>
      {md?.opened ? (
        <div className="hint">This session is the dump itself: {md.path}</div>
      ) : (
        <div className="row">
          <label>Dump file</label>
          <input type="text" autoFocus value={path} placeholder="/path/to/process.dmp"
                 onChange={(e) => setPath(e.target.value)} onKeyDown={(e) => { if (e.key === 'Enter' && path) run(path); }} />
          <button className="btn primary" disabled={!path || busy} onClick={() => run(path)}>Attach</button>
        </div>
      )}
      {md && (
        <div>
          <div style={{ color: 'var(--ok)' }}>{md.ranges} ranges · {mib(md.bytes)} · {md.threads} threads · {md.modules.length} modules</div>
          <div className="md-modules">
            {md.modules.map((m) => (
              <div key={m.base + m.name} className={'md-row' + (m.base === session?.base ? ' current' : '')} title={m.path}>
                <span className="addr">{m.base}</span><span className="hint">+{m.size.toString(16)}</span><span>{m.name}</span>
              </div>
            ))}
          </div>
        </div>
      )}
      {busy && <div className="progress"><div className="spinner" /> Reading the dump…</div>}
      {err && <div className="error-box">{err}</div>}
      <div className="actions">
        {md && !md.opened && <button className="btn" disabled={busy} onClick={() => run('')}>Detach</button>}
        <button className="btn" onClick={close}>Close</button>
      </div>
    </Modal>
  );
}

function AgentSettingsDialog() {
  const agent = useStore((s) => s.agent);
  const [endpoint, setEndpoint] = useState(agent?.endpoint ?? 'http://127.0.0.1:8080/v1');
  const [model, setModel] = useState(agent?.model ?? '');
  const [temperature, setTemperature] = useState(agent?.temperature ?? 0.2);
  const [maxSteps, setMaxSteps] = useState(agent?.maxSteps ?? 60);
  const [maxToolChars, setMaxToolChars] = useState(agent?.maxToolChars ?? 8000);
  const [apiKey, setApiKey] = useState('');
  const [models, setModels] = useState<string[]>([]);
  const [probe, setProbe] = useState('');
  const local = /:\/\/(127\.|localhost|\[::1\])/.test(endpoint);

  const save = async () => {
    const c = await api.setAgentConfig({ endpoint, model, temperature, maxSteps, maxToolChars, ...(apiKey ? { apiKey } : {}) });
    setState({ agent: c });
    return c;
  };
  const test = async () => {
    await save();
    setProbe('…');
    const r = await api.agentModels();
    setModels(r.models ?? []);
    setProbe(r.reachable ? `reachable, ${r.models?.length ?? 0} model(s)` : `not reachable: ${r.error ?? ''}`);
  };
  useEffect(() => { test().catch(() => {}); /* eslint-disable-next-line */ }, []);

  return (
    <Modal title="Agent settings" onClose={close}>
      <div className="row"><label>Endpoint</label><input type="text" value={endpoint} onChange={(e) => setEndpoint(e.target.value)} /></div>
      {!local && <div className="warn">This endpoint is not on this machine: code from the binary will be sent there.</div>}
      <div className="row"><label>Model</label>
        <input type="text" value={model} onChange={(e) => setModel(e.target.value)} list="kw-models" placeholder="server default" />
        <datalist id="kw-models">{models.map((m) => <option key={m} value={m} />)}</datalist>
      </div>
      <div className="row"><label>Temperature</label><input type="number" step="0.05" min="0" max="2" value={temperature} onChange={(e) => setTemperature(Number(e.target.value))} /></div>
      <div className="row"><label>Max steps</label><input type="number" min="1" max="200" value={maxSteps} onChange={(e) => setMaxSteps(Number(e.target.value))} /></div>
      <div className="row"><label>Tool output cap</label><input type="number" min="500" step="500" value={maxToolChars} onChange={(e) => setMaxToolChars(Number(e.target.value))} /></div>
      <div className="row"><label>API key</label><input type="text" value={apiKey} onChange={(e) => setApiKey(e.target.value)} placeholder={agent?.hasApiKey ? '(set)' : 'not needed for llama-server'} /></div>
      <div className="hint">llama.cpp: <code>llama-server -m model.gguf --jinja -c 32768 --port 8080</code> (<code>--jinja</code> enables tool calls). Any OpenAI-compatible server works.</div>
      <div className="hint">{probe}</div>
      <div className="actions">
        <button className="btn" onClick={test}>Test</button>
        <button className="btn" onClick={close}>Cancel</button>
        <button className="btn primary" onClick={async () => { await save(); close(); }}>Save</button>
      </div>
    </Modal>
  );
}

/** "Name functions…" for a JavaScript file (runJsNaming). */
function NameAllJsDialog() {
  const [onlyObfuscated, setOnlyObfuscated] = useState(true);
  const [comments, setComments] = useState(true);
  const [variables, setVariables] = useState(true);
  const [maxFunctions, setMaxFunctions] = useState(0);
  const [minConfidence, setMinConfidence] = useState(0);
  const [err, setErr] = useState('');
  const start = async () => {
    try {
      await api.nameAll({ onlyUnnamed: true, onlyObfuscated, comments, variables, maxFunctions, parallel: 1, minConfidence });
      close();
      pollNaming();
    } catch (e: any) { setErr(String(e.message ?? e)); }
  };
  return (
    <Modal title="Name functions and variables with the agent" onClose={close}>
      <div className="hint">
        Goes through the functions, innermost first (so callers see their helpers' new names), and asks the model for a name,
        a one-line comment and names for the variables from each function's formatted code. Every rename is checked by the
        scope analysis: a name that would change what an identifier refers to is skipped (a taken name gets a number).
        Names are saved in the project database as they come; you can stop at any time.
      </div>
      <label><input type="checkbox" checked={onlyObfuscated} onChange={(e) => setOnlyObfuscated(e.target.checked)} /> only minified or obfuscated names (_0x3a1f, a, t)</label>
      <label><input type="checkbox" checked={variables} onChange={(e) => setVariables(e.target.checked)} /> also name parameters and local variables</label>
      <label><input type="checkbox" checked={comments} onChange={(e) => setComments(e.target.checked)} /> add the model's one-line description as a comment above the function</label>
      <div className="row"><label>At most</label><input type="number" min={0} value={maxFunctions} onChange={(e) => setMaxFunctions(Number(e.target.value))} /><span className="hint">functions (0 = all)</span></div>
      <div className="row"><label>Min. confidence</label><input type="number" min={0} max={1} step={0.05} value={minConfidence} onChange={(e) => setMinConfidence(Number(e.target.value))} /><span className="hint">skip less certain answers</span></div>
      {err && <div className="error-box">{err}</div>}
      <div className="actions"><button className="btn" onClick={close}>Cancel</button><button className="btn primary" onClick={start}>Start</button></div>
    </Modal>
  );
}

function NameAllDialog() {
  const functions = useStore((s) => s.functions);
  const names = useStore((s) => s.names);
  const func = useStore((s) => s.func);
  const selected = useStore((s) => s.selectedFunctions);
  // Functions marked in the functions pane, else the function shown in the
  // pseudo C view, by default the only ones named.
  type Scope = 'selected' | 'current' | 'all';
  const [scope, setScopeRaw] = useState<Scope>(selected.size ? 'selected' : func ? 'current' : 'all');
  // Marked functions are named even if they have a name (that is why they
  // were marked); all functions: only those without a name, by default.
  const [onlyUnnamed, setOnlyUnnamed] = useState(!selected.size);
  const setScope = (sc: Scope) => { setScopeRaw(sc); setOnlyUnnamed(sc === 'all'); };
  const selectedUnnamed = [...selected].filter((a) => {
    const f = functions.find((x) => x.addr === a);
    return f && placeholderName(f.name) && !names.has(big(a));
  }).length;
  const [comments, setComments] = useState(true);
  const [variables, setVariables] = useState(true);
  const [maxFunctions, setMaxFunctions] = useState(0);
  const [parallel, setParallel] = useState(1);
  const [minConfidence, setMinConfidence] = useState(0);
  const [err, setErr] = useState('');
  const unnamed = functions.filter((f) => placeholderName(f.name) && !names.has(big(f.addr))).length;
  const start = async () => {
    try {
      await api.nameAll(scope === 'current' && func
        ? { onlyUnnamed: true, comments, variables, maxFunctions: 1, parallel: 1, minConfidence, functions: [func.addr] }
        : scope === 'selected' && selected.size
        ? { onlyUnnamed, comments, variables, maxFunctions: 0, parallel, minConfidence, functions: [...selected] }
        : { onlyUnnamed, comments, variables, maxFunctions, parallel, minConfidence });
      close();
      pollNaming();
    } catch (e: any) { setErr(String(e.message ?? e)); }
  };
  return (
    <Modal title="Name functions with the agent" onClose={close}>
      <div className="hint">
        Goes through the functions bottom-up (callees first, so callers see the new names) and asks the model for a name and a
        one-line comment from each function's lifted C view, signature, strings and imports. Thunks (<code>jmp name</code>) become
        <code> j_name</code> without asking. Names are saved in the project database as they come; you can stop at any time.
        Signatures are analyzed first if that has not been done.
      </div>
      <>
        <label title="Ctrl+click or Shift+click functions in the functions pane to mark them"><input type="radio" checked={scope === 'selected'} disabled={!selected.size} onChange={() => setScope('selected')} /> the functions marked in the functions pane ({selected.size ? `${selected.size}` : 'none: Ctrl/Shift+click to mark'})</label>
        <label><input type="radio" checked={scope === 'current'} disabled={!func} onChange={() => setScope('current')} /> only the current function{func ? ` (${displayName(big(func.addr))})` : ' (none open)'}</label>
        <label><input type="radio" checked={scope === 'all'} onChange={() => setScope('all')} /> all functions</label>
      </>
      {scope === 'all' && <label><input type="checkbox" checked={onlyUnnamed} onChange={(e) => setOnlyUnnamed(e.target.checked)} /> only functions without a name ({unnamed} of {functions.length})</label>}
      {scope === 'selected' && <label><input type="checkbox" checked={onlyUnnamed} onChange={(e) => setOnlyUnnamed(e.target.checked)} /> only those without a name ({selectedUnnamed} of {selected.size}; the others keep theirs)</label>}
      <label><input type="checkbox" checked={comments} onChange={(e) => setComments(e.target.checked)} /> also add the model's one-line description as a comment</label>
      <label><input type="checkbox" checked={variables} onChange={(e) => setVariables(e.target.checked)} /> also name parameters and local variables (in the pseudo C; your own variable names stay)</label>
      {scope === 'all' &&
      <div className="row"><label>At most</label><input type="number" min={0} value={maxFunctions} onChange={(e) => setMaxFunctions(Number(e.target.value))} /><span className="hint">functions (0 = all)</span></div>}
      {scope !== 'current' && <>
      <div className="row"><label>Parallel requests</label><input type="number" min={1} max={16} value={parallel} onChange={(e) => setParallel(Number(e.target.value))} /><span className="hint">needs llama-server -np N</span></div>
      </>}
      <div className="row"><label>Min. confidence</label><input type="number" min={0} max={1} step={0.05} value={minConfidence} onChange={(e) => setMinConfidence(Number(e.target.value))} /><span className="hint">skip less certain names</span></div>
      {scope === 'all' && onlyUnnamed && unnamed === 0 &&
        <div className="hint">{variables
          ? 'Every function has a name already: they keep it and get names for their parameters and variables.'
          : 'Every function has a name already: there is nothing to name with these options.'}</div>}
      {err && <div className="error-box">{err}</div>}
      <div className="actions"><button className="btn" onClick={close}>Cancel</button><button className="btn primary" onClick={start}>Start</button></div>
    </Modal>
  );
}

function NameAllDexDialog() {
  const [onlyObfuscated, setOnlyObfuscated] = useState(true);
  const [onlyUnnamed, setOnlyUnnamed] = useState(true);
  const [classes, setClasses] = useState(true);
  const [methods, setMethods] = useState(true);
  const [comments, setComments] = useState(true);
  const [maxFunctions, setMaxFunctions] = useState(0);
  const [parallel, setParallel] = useState(1);
  const [minConfidence, setMinConfidence] = useState(0);
  const [err, setErr] = useState('');
  const start = async () => {
    try {
      await api.nameAll({ onlyUnnamed, onlyObfuscated, classes, methods, comments, maxFunctions, parallel, minConfidence });
      close();
      pollNaming();
    } catch (e: any) { setErr(String(e.message ?? e)); }
  };
  return (
    <Modal title="Name classes and methods with the agent" onClose={close}>
      <div className="hint">
        Methods first, callees before callers: the model reads each method's deobfuscated pseudo-Java (decrypted strings,
        names found so far) with its class's superclass and fields. Then each class, from its methods (with their new names
        and descriptions), fields and strings. Names become Java identifiers, unique per class; they are saved in the project
        database as they come and show everywhere at once. You can stop at any time; rename or clear any of them by hand.
      </div>
      <label><input type="checkbox" checked={onlyObfuscated} onChange={(e) => setOnlyObfuscated(e.target.checked)} /> only names that look obfuscated (a, bc, Il1l, non-ASCII)</label>
      <label><input type="checkbox" checked={onlyUnnamed} onChange={(e) => setOnlyUnnamed(e.target.checked)} /> skip what you already named</label>
      <label><input type="checkbox" checked={methods} onChange={(e) => setMethods(e.target.checked)} /> methods</label>
      <label><input type="checkbox" checked={classes} onChange={(e) => setClasses(e.target.checked)} /> classes</label>
      <label><input type="checkbox" checked={comments} onChange={(e) => setComments(e.target.checked)} /> also add the model's one-line description as a comment</label>
      <div className="row"><label>At most</label><input type="number" min={0} value={maxFunctions} onChange={(e) => setMaxFunctions(Number(e.target.value))} /><span className="hint">methods (0 = all)</span></div>
      <div className="row"><label>Parallel requests</label><input type="number" min={1} max={16} value={parallel} onChange={(e) => setParallel(Number(e.target.value))} /><span className="hint">needs llama-server -np N</span></div>
      <div className="row"><label>Min. confidence</label><input type="number" min={0} max={1} step={0.05} value={minConfidence} onChange={(e) => setMinConfidence(Number(e.target.value))} /><span className="hint">skip less certain names</span></div>
      {err && <div className="error-box">{err}</div>}
      <div className="actions"><button className="btn" onClick={close}>Cancel</button><button className="btn primary" disabled={!classes && !methods} onClick={start}>Start</button></div>
    </Modal>
  );
}

export function Dialogs() {
  const d = useStore((s) => s.dialog);
  if (!d) return null;
  switch (d.kind) {
    case 'open': return <OpenDialog />;
    case 'goto': return <GotoDialog />;
    case 'rename': return <TextDialog kind="rename" addr={d.addr ?? getState().cursor ?? 0n} />;
    case 'comment': return <TextDialog kind="comment" addr={d.addr ?? getState().cursor ?? 0n} />;
    case 'renameVar': return <VarDialog func={d.addr ?? 0n} word={d.word ?? ''} />;
    case 'loader': return <LoaderDialog />;
    case 'memoryDump': return <MemoryDumpDialog />;
    case 'agentSettings': return <AgentSettingsDialog />;
    case 'nameAll': return getState().session?.kind === 'js' ? <NameAllJsDialog /> : <NameAllDialog />;
    case 'nameAllDex': return <NameAllDexDialog />;
    case 'setType': return <SetTypeDialog addr={d.addr ?? getState().cursor ?? 0n} word={d.word} />;
    case 'userTypes': return <UserTypesDialog />;
    case 'debugInfo': return <DebugInfoDialog />;
    case 'discover': return <DiscoverDialog />;
  }
}
