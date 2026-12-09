import { useState } from 'react';
import { api } from '../api';
import { cancelDiscovery, getState, setState, startDiscovery, useStore } from '../store';
import { Modal } from './Dialogs';

const close = () => setState({ dialog: null });

/** Function discovery: asked once when a binary is opened for the first
 *  time (the answer is kept in the project), and from Analyze all ▾. Finds
 *  function starts and extents in the code sections: symbols, .pdata and
 *  .eh_frame as seeds, the call graph closed in parallel (jump tables
 *  followed, noreturn calls end a path), then code pointers in data and
 *  validated prologues in the gaps between known code. */
export function DiscoverDialog() {
  const discovery = useStore((s) => s.discovery);
  const functions = useStore((s) => s.functions.length);
  const [pointers, setPointers] = useState(true);
  const [gaps, setGaps] = useState(true);
  const [ehFrame, setEhFrame] = useState(true);
  const name = getState().session?.name ?? 'the binary';
  const running = !!discovery?.running;
  const finished = discovery && !discovery.running && discovery.found !== undefined && !discovery.cancelled;

  const notNow = async () => {
    try { await api.setExtra('discovery', { declined: true }); } catch { /* ignore */ }
    close();
  };
  const run = () => startDiscovery({ pointers, gaps, eh_frame: ehFrame });

  return (
    <Modal title="Find functions" onClose={close}>
      <div>Analyse {name} for function starts and extents?</div>
      <div className="hint">
        Known now: {functions} functions. Discovery walks the code from the entry point, symbols, exports and
        unwind info, follows calls, tail calls and jump tables in parallel, stops after calls that never return,
        and then checks code addresses in data and function prologues in the gaps between known code.
        The functions found appear in the function list and the disassembly.
      </div>
      <label><input type="checkbox" checked={ehFrame} disabled={running} onChange={(e) => setEhFrame(e.target.checked)} /> start from unwind info (.eh_frame)</label>
      <label><input type="checkbox" checked={pointers} disabled={running} onChange={(e) => setPointers(e.target.checked)} /> code addresses in data and lea operands (function pointers, vtables)</label>
      <label><input type="checkbox" checked={gaps} disabled={running} onChange={(e) => setGaps(e.target.checked)} /> prologues in the gaps between known code (stripped binaries)</label>
      {running && <div className="hint" style={{ marginTop: 8 }}>
        {discovery?.phase}: {discovery?.functions} functions, {discovery?.walked} walks ({(discovery?.seconds ?? 0).toFixed(1)} s)
      </div>}
      {finished && <div className="hint" style={{ marginTop: 8 }}>
        Found {discovery.found} functions in {(discovery.seconds ?? 0).toFixed(2)} s
        {discovery.bySource && ': ' + Object.entries(discovery.bySource).sort((a, b) => b[1] - a[1]).map(([k, n]) => `${n} ${k}`).join(', ')}
        {discovery.noReturn ? `; ${discovery.noReturn} never return` : ''}.
      </div>}
      <div className="actions">
        {!running && !finished && <button className="btn" onClick={notNow} title="Don't ask again for this project (Analyze all ▾ can still run it)">Not now</button>}
        <span style={{ flex: 1 }} />
        {running
          ? <button className="btn" onClick={cancelDiscovery}>Cancel</button>
          : <button className="btn" onClick={close}>Close</button>}
        {!running && <button className="btn primary" onClick={run}>{finished ? 'Run again' : 'Analyse'}</button>}
      </div>
    </Modal>
  );
}
