// Lift output: pseudo C, mach MLIR, LLVM IR, LLVM IR -O2, recompiled
// assembly and diagnostics, with addresses linked to the disassembly cursor.

import { useEffect, useMemo, useState } from 'react';
import { api, big, hex, type LeanResult, type LeanTheorem, type LiftOptions } from '../api';
import { asmLanguage, cLanguage, llvmLanguage, mlirLanguage } from '../lang/languages';
import { cancelLift, getState, liftCurrent, navigate, openFunction, pollNaming, setLiftOptions, setState, setStatus, useStore, displayName, type State, shownName } from '../store';
import { saveText } from '../save';
import { CodeView, type DataLinks, type LineBadge } from './CodeView';
import { bubbleKind, bubbleTitle, openCveDiff } from './CveBubble';

const TABS: { id: State['outputTab']; label: string }[] = [
  { id: 'c', label: 'Pseudo C' },
  { id: 'mach', label: 'mach (MLIR)' },
  { id: 'llvm', label: 'LLVM IR' },
  { id: 'llvmOpt', label: 'LLVM IR (optimized)' },
  { id: 'asm', label: 'Assembly' },
  { id: 'diag', label: 'Diagnostics' },
  { id: 'lean', label: 'Proofs' },
];

/** The options a result was lifted with: "win64 · resolve · MBA · -O2". */
function optionsText(o: LiftOptions) {
  const parts = [o.abi || 'no ABI'];
  if (o.returns === 'rax') parts.push('C signature');
  if (o.resolve) parts.push('resolve');
  if (o.mba) parts.push('MBA');
  if (o.snapshot) parts.push('snapshot');
  if (o.evalLoops === false) parts.push('loops kept');
  if (o.devirtualize) parts.push('devirt');
  if (o.lean) parts.push('Lean');
  parts.push(o.optimize ? `-O${o.optLevel}` : 'unoptimized');
  return parts.join(' · ');
}

const LEAN_COLOR: Record<string, string> = {
  proven: 'var(--ok, #6c6)', failed: 'var(--danger, #e66)', timeout: 'var(--warn, #db6)',
  error: 'var(--warn, #db6)', pending: 'var(--fg-dim)',
};

/** One theorem: status, step, claim; the Lean text and Lean's message on click. */
function LeanRow({ t }: { t: LeanTheorem }) {
  const [open, setOpen] = useState(t.status === 'failed');
  return (
    <>
      <tr className="link" onClick={() => setOpen((v) => !v)}>
        <td style={{ color: LEAN_COLOR[t.status], whiteSpace: 'nowrap' }}>{t.status}</td>
        <td>{t.addr ? <a className="addr-link" onClick={(e) => { e.stopPropagation(); navigate(big(t.addr)); }}>{t.addr}</a> : '–'}</td>
        <td style={{ whiteSpace: 'nowrap' }}>{t.kind}</td>
        <td>{t.claim} <span style={{ color: 'var(--fg-dim)' }}>· {t.inputs} input{t.inputs === 1 ? '' : 's'}, {t.inputBits} bits</span></td>
      </tr>
      {open && (
        <tr>
          <td colSpan={4}>
            {t.message && <pre className="error-box" style={{ whiteSpace: 'pre-wrap', margin: '4px 0' }}>{t.message}</pre>}
            <pre style={{ whiteSpace: 'pre-wrap', margin: '4px 0', fontSize: 11.5 }}>{t.text}</pre>
          </td>
        </tr>
      )}
    </>
  );
}

/** The Proofs tab: Lean verification of the lift's deobfuscation steps. */
function LeanView({ lean }: { lean: LeanResult | null }) {
  if (!lean)
    return (
      <div className="empty">
        This lift was not verified with Lean.{' '}
        <button className="btn small" onClick={() => { setLiftOptions({ lean: true }); liftCurrent(); }}>Lift again with Lean verification</button>
        <div style={{ marginTop: 8, color: 'var(--fg-dim)', fontSize: 12 }}>
          Every step resolution and MBA simplification take (opaque predicates, constant values, stack offsets,
          path conditions, MBA rewrites) becomes a Lean 4 theorem over bit-vectors, proven with bv_decide,
          whose proof Lean's kernel checks: a check independent of Z3 and SiMBA.
        </div>
      </div>
    );
  return (
    <div className="diag mono">
      {!lean.ran && <div className="error-box">Lean did not run: {lean.error}</div>}
      <div className="stats">
        {lean.theorems.length} theorem{lean.theorems.length === 1 ? '' : 's'}
        {lean.ran && <> · {lean.proven} proven · {lean.failed} failed · {lean.timeout} timed out · {lean.errors} errors · {lean.seconds.toFixed(1)}s · {lean.version}</>}
        {lean.dropped > 0 && <> · {lean.dropped} over the limit (not checked)</>}
        {lean.skipped.length > 0 && <> · {lean.skipped.length} step{lean.skipped.length === 1 ? '' : 's'} not stated</>}
      </div>
      {lean.failed > 0 && (
        <div className="error-box">
          A failed theorem has a counterexample: the step it states is wrong for some input, so the output may be wrong there.
          Please report it (the .lean files are in {lean.dir}).
        </div>
      )}
      {lean.theorems.length === 0 ? <div className="empty">This lift took no step that needs a proof (turn on Resolve control flow and Simplify MBA).</div> : (
        <table>
          <tbody>{lean.theorems.map((t) => <LeanRow key={t.name} t={t} />)}</tbody>
        </table>
      )}
      {lean.skipped.length > 0 && (
        <div className="stats">
          Not stated as theorems:
          <ul style={{ margin: '4px 0' }}>{lean.skipped.map((s, i) => <li key={i}>{s}</li>)}</ul>
        </div>
      )}
      {lean.theorems.length > 0 && (
        <div className="stats" style={{ color: 'var(--fg-dim)' }}>
          {lean.file && (
            <button className="btn small" style={{ marginRight: 8 }} onClick={() => saveText('obligations.lean', lean.file)}>Download .lean</button>
          )}
          {lean.dir
            ? <>Files: {lean.dir}</>
            : lean.ran && lean.proven === lean.theorems.length
              ? <>All proven: the .lean files were removed (click a theorem for its text, or download them).</>
              : null}
        </div>
      )}
    </div>
  );
}

/** Why the Pseudo C view is empty, with a one-click fix: it is printed from
 *  the optimized C view, which needs an ABI, the C signature (returns rax)
 *  and LLVM -O. */
function PseudoCMissing() {
  const lift = useStore((s) => s.lift);
  const session = useStore((s) => s.session);
  const o = lift?.options;
  const missing: string[] = [];
  if (!o?.abi) missing.push('an ABI');
  if (o?.returns !== 'rax') {
    const abiName = o?.abi || session?.abi;
    const retName = abiName === 'aapcs64' ? 'x0' : abiName === 'ebpf' ? 'r0'
      : abiName === 'lp64d' || abiName === 'lp64' || abiName === 'ilp32d' || abiName === 'ilp32' ? 'a0' : 'rax';
    missing.push(`returns: ${retName} (the C signature)`);
  }
  if (!o?.optimize) missing.push('-O (LLVM optimization)');
  const abi = o?.abi || session?.abi || 'sysv';
  const fix = () => {
    setLiftOptions({ abi, returns: 'rax', optimize: true });
    liftCurrent(true);
  };
  return (
    <div className="empty">
      {missing.length
        ? <>Pseudo C is printed from the optimized C view, which needs {missing.join(', ')}.{' '}</>
        : <>No Pseudo C for this lift (the C function was not produced).{' '}</>}
      {missing.length > 0 && <button className="btn small" onClick={fix}>Lift with {abi} · C signature · -O</button>}
    </div>
  );
}

export function OutputPane() {
  const lift = useStore((s) => s.lift);
  const tab = useStore((s) => s.outputTab);
  const cursor = useStore((s) => s.cursor);
  const func = useStore((s) => s.func);
  const session = useStore((s) => s.session);
  const functions = useStore((s) => s.functions);
  const names = useStore((s) => s.names);
  const cveMarks = useStore((s) => s.cveMarks);
  const demangle = useStore((s) => s.demangle);
  // Pseudo C with the library's definitions instead of #includes (kept
  // across sessions); the converted view of the current text.
  const [selfContained, setSelfContained] = useState(() => {
    const q = new URLSearchParams(location.search).get('selfcontained');  // deep link
    return q !== null ? q === '1' : localStorage.getItem('kw.selfContained') === '1';
  });
  const [scView, setScView] = useState<{ src: string; text: string; addrs: string[] } | null>(null);
  const pseudo = lift?.result?.pseudoC;
  useEffect(() => {
    if (!selfContained || !pseudo?.text || scView?.src === pseudo.text) return;
    let live = true;
    api.selfContained(pseudo.text, pseudo.addrs)
      .then((v) => { if (live) setScView({ src: pseudo.text, ...v }); })
      .catch((e: any) => setStatus(`self-contained C: ${e.message ?? e}`));
    return () => { live = false; };
  }, [selfContained, pseudo?.text]); // eslint-disable-line react-hooks/exhaustive-deps
  // Mangled C++ names in this lift's views, shown demangled.
  const demangled = useMemo(() => {
    const d = lift?.result?.demangled;
    return demangle && d ? new Map(Object.entries(d)) : undefined;
  }, [demangle, lift?.result]);
  const cveId = useStore((s) => s.cve?.id ?? 'CVE');
  const dataLinks = useMemo((): DataLinks | undefined => {
    const r = lift?.result;
    const segs = (session?.segments ?? [])
      .filter((s) => s.size > 0)
      .map((s) => {
        const start = big(s.addr);
        return { start, end: start + BigInt(s.size), name: s.name };
      });
    if (!r?.dataLinks && !r?.thisVftable && segs.length === 0) return undefined;
    return {
      names: new Map(Object.entries(r?.dataLinks ?? {}).map(([k, v]) => [k, big(v)])),
      vftable: r?.thisVftable ? { addr: big(r.thisVftable.addr), ptr: r.thisVftable.ptr } : undefined,
      segments: segs,
    };
  }, [lift?.result, session?.segments]);
  const funcLinks = useMemo(() => {
    const m = new Map<string, bigint>();
    const addName = (raw: string, addr: bigint) => {
      if (!raw) return;
      m.set(raw, addr);
      const short = raw.includes('!') ? raw.slice(raw.lastIndexOf('!') + 1) : raw;
      const clean = short.replace(/[^A-Za-z0-9_]/g, '_');
      if (clean) {
        if (!m.has(clean)) m.set(clean, addr);
        if (!m.has('__imp_' + clean)) m.set('__imp_' + clean, addr);
        if (clean.startsWith('_') && !m.has(clean.slice(1))) m.set(clean.slice(1), addr);
      }
    };
    for (const f of functions) addName(f.name, big(f.addr));
    for (const [addr, name] of names) addName(name, addr);
    return m;
  }, [functions, names]);
  const viewAddrs = (() => {
    const rr = lift?.result;
    if (!rr) return undefined;
    const v = tab === 'c' ? rr.pseudoC : tab === 'mach' ? rr.mach : tab === 'llvm' ? rr.llvm : tab === 'llvmOpt' ? rr.llvmOpt : rr.asm;
    return v?.addrs;
  })();
  // CVE evidence as bubbles in a gutter column. A line carries the address
  // of the instruction it came from (often the branch or call after the
  // compare or load the evidence is on): a marker goes to its own address,
  // else to the nearest line address after it in the same few instructions
  // (32 bytes; the function-entry marker 64). Markers on one line merge.
  const cveBadges = useMemo(() => {
    const m = new Map<string, LineBadge>();
    if (!cveMarks.size || !viewAddrs) return m;
    const lines = [...new Set(viewAddrs.filter(Boolean).map((a) => big(a)))].sort((x, y) => (x < y ? -1 : x > y ? 1 : 0));
    const grouped = new Map<bigint, typeof cveMarks extends Map<bigint, infer V> ? V : never>();
    for (const [a, marks] of cveMarks) {
      const reach = marks.every((x) => x.side === 'site') ? 64n : 32n;
      const at = lines.find((l) => l >= a && l - a <= reach);
      if (at === undefined) continue;
      grouped.set(at, [...(grouped.get(at) ?? []), ...marks]);
    }
    for (const [at, marks] of grouped) {
      const key = '0x' + at.toString(16);
      m.set(key, {
        label: 'CVE', className: 'cve-bubble ' + bubbleKind(marks), title: bubbleTitle(cveId, marks),
        onClick: (x, y) => openCveDiff(key, marks, x, y),
      });
    }
    return m;
  }, [cveMarks, cveId, viewAddrs]);
  const r = lift?.result;
  // The optimization level of the result on screen (else the toolbar's).
  const toolbarLevel = useStore((s) => s.liftOptions.optLevel);
  const optLevel = lift?.options?.optLevel ?? toolbarLevel;
  const problems = r ? r.diagnostics.filter((d) => d.kind === 'unresolved' || d.kind === 'error').length : 0;

  let body: React.ReactNode;
  if (!session) body = <div className="empty">No binary</div>;
  else if (!lift)
    body = (
      <div className="empty">
        Press <span className="kbd">F5</span> or <button className="btn small" onClick={() => liftCurrent()}>Lift</button> to lift{' '}
        {func ? shownName(displayName(big(func.addr))) : 'the function at the cursor'}.
      </div>
    );
  else if (lift.running)
    body = (
      <div className="progress">
        <div className="spinner" /> Lifting {shownName(displayName(lift.addr))}… {lift.elapsed.toFixed(1)}s {lift.phase && <span>({lift.phase})</span>}
        <button className="btn small" onClick={cancelLift}>Cancel</button>
      </div>
    );
  else if (lift.error) body = <div className="error-box">{lift.error}</div>;
  else if (r && !r.ok && tab !== 'diag') body = <div className="error-box">{r.error}</div>;
  else if (r) {
    if (tab === 'lean') {
      body = <LeanView lean={r.lean ?? null} />;
    } else if (tab === 'diag') {
      body = (
        <div className="diag mono">
          {!r.ok && <div className="error-box">{r.error}</div>}
          <div className="stats">
            {r.instructions} instructions → {r.ops} ops · {r.seconds.toFixed(2)}s · resolution: {r.stats.iterations} iterations,{' '}
            {r.stats.tables} tables, {r.stats.constantTargets} constant targets, {r.stats.foldedBranches} constant branches
            ({r.stats.revoked} revoked)
          </div>
          {r.mba && (
            <div className="stats">
              MBA: {r.mba.ran
                ? <>{r.mba.simplified + r.mba.llvmSimplified} simplified ({r.mba.simplified} of {r.mba.candidates} MLIR slices,{' '}
                    {r.mba.rejected} rejected; {r.mba.llvmSimplified} at the LLVM level) · opaque predicates proven:{' '}
                    {(r.stats.provenBranches ?? 0) + r.mba.llvmOpaque} ({r.stats.provenBranches ?? 0} in resolution, {r.mba.llvmOpaque} at the LLVM level)</>
                : <>off (enable MBA in the toolbar)</>}
              {r.mba.small > 0 && <> · {r.mba.small} small expressions (≤16 input bits) simplified by the cleanup</>}
            </div>
          )}
          {r.diagnostics.length === 0 ? <div className="empty">Nothing left: no unresolved jumps or stubs.</div> : (
            <table>
              <tbody>
                {r.diagnostics.map((d, i) => (
                  <tr key={i}>
                    <td>{d.addr ? <a className="addr-link" onClick={() => navigate(big(d.addr))}>{d.addr}</a> : '–'}</td>
                    <td className={'k-' + d.kind}>{d.kind}</td>
                    <td>{d.message}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      );
    } else {
      const pc = r.pseudoC ?? { text: '', addrs: [] };
      const sc = selfContained && scView && scView.src === pc.text ? scView : null;
      const v = tab === 'c' ? (sc ?? pc) : tab === 'mach' ? r.mach : tab === 'llvm' ? r.llvm : tab === 'llvmOpt' ? r.llvmOpt : r.asm;
      const lang = tab === 'c' ? cLanguage : tab === 'mach' ? mlirLanguage : tab === 'asm' ? asmLanguage : llvmLanguage;
      body = tab === 'c' && !v.text ? (
        <PseudoCMissing />
      ) : (
        <CodeView text={v.text} addrs={v.addrs} language={lang}
                  srcLines={tab === 'c' && !sc ? r.pseudoC?.src : undefined}
                  highlight={cursor !== null ? hex(cursor) : null}
                  onAddrClick={(a) => navigate(big(a), false)}
                  funcLinks={tab === 'c' ? funcLinks : undefined}
                  currentFuncAddr={lift?.addr}
                  localVars={tab === 'c' ? r.pseudoC?.variables : undefined}
                  demangled={demangled}
                  onFuncClick={tab === 'c' ? (a) => openFunction(a) : undefined}
                  dataLinks={tab === 'c' ? dataLinks : undefined}
                  onDataClick={(a) => navigate(a)}
                  lineBadges={cveBadges}
                  onRenameWord={tab === 'c' && lift ? (word) => {
                    // Only parameters and locals: not keywords, types,
                    // functions or globals.
                    if (r.pseudoC?.variables?.includes(word)) setState({ dialog: { kind: 'renameVar', addr: lift.addr, word } });
                    else setStatus(`${word} is not a parameter or local variable of this function (n renames those here)`);
                  } : undefined}
                  onTypeWord={tab === 'c' && lift ? (word) => {
                    // y on a variable: its type (a temporary; parameters
                    // through the prototype); elsewhere the usual dialog.
                    if (!r.pseudoC?.variables?.includes(word)) return false;
                    setState({ dialog: { kind: 'setType', addr: getState().cursor ?? lift.addr, word } });
                    return true;
                  } : undefined} />
      );
    }
  }

  return (
    <div className="pane">
      <div className="pane-header">
        <div className="tabs">
          {TABS.map((t) => (
            <div key={t.id} className={'tab' + (tab === t.id ? ' active' : '')} onClick={() => setState({ outputTab: t.id })}>
              {t.id === 'llvmOpt' ? `LLVM IR -O${optLevel}` : t.label}
              {t.id === 'diag' && problems > 0 && <span className="badge">{problems}</span>}
              {t.id === 'lean' && r?.lean && r.lean.ran && <span className={'badge' + (r.lean.failed ? '' : ' badge-ok')}>{r.lean.failed ? r.lean.failed : `${r.lean.proven}/${r.lean.theorems.length}`}</span>}
            </div>
          ))}
        </div>
        <span style={{ flex: 1 }} />
        {tab === 'c' && r && r.ok && lift && (
          <button
            className="btn small"
            title="Ask the local AI model to name this function, its parameters and local variables"
            disabled={!!getState().naming?.running}
            onClick={() => {
              api.nameAll({
                onlyUnnamed: false,
                comments: true,
                variables: true,
                maxFunctions: 1,
                parallel: 1,
                minConfidence: 0,
                functions: [hex(lift.addr)],
              }).then(() => {
                setStatus(`Naming ${shownName(displayName(lift.addr))} with AI…`);
                pollNaming(true);
              }).catch((e: any) => setStatus(String(e.message ?? e)));
            }}
          >
            Name (AI)
          </button>
        )}
        {tab === 'c' && r && r.ok && (
          <label className="lift-opts" title="Replace the platform headers' #include lines with the definitions, constants and declarations the code uses">
            <input type="checkbox" checked={selfContained} onChange={(e) => {
              setSelfContained(e.target.checked);
              localStorage.setItem('kw.selfContained', e.target.checked ? '1' : '0');
            }} /> self-contained
          </label>)}
        {r && r.ok && <span style={{ color: 'var(--fg-dim)', fontSize: 12 }}>{shownName(displayName(lift!.addr))} · {r.instructions} insns · {r.seconds.toFixed(2)}s</span>}
        {r && r.ok && lift?.options && <span className="lift-opts" title="The options this result was lifted with">{optionsText(lift.options)}</span>}
      </div>
      <div className="pane-body">{body}</div>
      <div className="pane-header desktop-only" style={{ borderTop: '1px solid var(--border)', borderBottom: 'none', color: 'var(--fg-dim)', fontSize: 11.5 }}>
        Click a function to jump · Double-click or Alt+click a line (or click its address) to sync disassembly · Ctrl+F searches
      </div>
    </div>
  );
}
