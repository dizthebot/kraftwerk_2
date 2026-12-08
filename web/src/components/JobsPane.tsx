// Lift jobs running in the background (and recent ones): click to open the
// function, cancel a running one. On top, lifting all functions (Analyze
// all > Lift all functions) with a progress bar.

import { useEffect, useState } from 'react';
import { api, big, type JobInfo } from '../api';
import { cancelJob, cancelLiftAll, liftAllPercent, liftAllPhase, liftAllRate, openFunction, shortDuration, useStore } from '../store';

export function JobsPane() {
  const session = useStore((s) => s.session);
  const [jobs, setJobs] = useState<JobInfo[]>([]);
  const liftAll = useStore((s) => s.liftAll);
  useEffect(() => {
    if (!session) return;
    let live = true;
    const tick = () => api.jobs().then((j) => { if (live) setJobs(j); }).catch(() => {});
    tick();
    const t = setInterval(tick, 1000);
    return () => { live = false; clearInterval(t); };
  }, [session]);

  const running = jobs.filter((j) => !j.done && !j.cancelled).length;
  const status = (j: JobInfo) =>
    j.cancelled ? 'cancelled'
    : !j.done ? `running ${j.elapsed.toFixed(0)} s${j.phase ? ` · ${j.phase}` : ''}`
    : j.stored ? 'from the database'
    : j.ok === false ? 'failed'
    : `done in ${j.elapsed.toFixed(1)} s`;
  return (
    <div className="pane">
      <div className="pane-header" style={{ color: 'var(--fg-dim)' }}>
        {running ? `${running} running` : 'No lift running'} · {jobs.length} jobs
      </div>
      {liftAll && (() => {
        const pct = liftAllPercent(liftAll);
        const rate = liftAllRate(liftAll);
        const count = liftAll.phase === 'signatures'
          ? `${liftAll.signaturesDone ?? 0}/${liftAll.signaturesTotal ?? 0}`
          : `${liftAll.done ?? 0}/${liftAll.total ?? 0}`;
        return (
          <div className="liftall-row mono" title={`Lift all functions: ${liftAllPhase(liftAll)}` +
               '\nPhase 1 computes the signatures (argument counts for calls), phase 2 lifts every function.' +
               (liftAll.already ? `\n${liftAll.already} were already stored` : '') +
               (liftAll.failed ? `\n${liftAll.failed} failed` : '')}>
            <span style={{ color: 'var(--func)' }}>Lift all</span>
            <span style={{ color: liftAll.running ? 'var(--accent)' : 'var(--fg-dim)' }}>{liftAllPhase(liftAll)}</span>
            <div className="progress"><div style={{ width: `${pct}%` }} /></div>
            <span style={{ color: liftAll.running ? 'var(--accent)' : 'var(--fg-dim)', minWidth: '4ch', textAlign: 'right' }}>{pct}%</span>
            <span style={{ color: 'var(--fg-dim)' }}>
              {count}
              {rate ? ` · ${rate.perSecond >= 10 ? rate.perSecond.toFixed(0) : rate.perSecond.toFixed(1)} funcs/s` : ''}
              {rate ? ` · ~${shortDuration(rate.left)} left${liftAll.phase === 'signatures' ? ' in this phase' : ''}` : ''}
              {` · ${shortDuration(liftAll.seconds ?? 0)}`}
              {liftAll.failed ? <span style={{ color: 'var(--danger)' }}> · {liftAll.failed} failed</span> : null}
            </span>
            {liftAll.running && <button className="btn small" onClick={cancelLiftAll}>Cancel</button>}
          </div>
        );
      })()}
      <div className="pane-body mono">
        {jobs.length === 0 ? <div className="empty">Lifts run here in the background.</div> :
          [...jobs].reverse().map((j) => (
            <div key={j.id} className="xrow link" style={{ gap: 8, alignItems: 'center' }}
                 onClick={() => openFunction(big(j.addr))} title="Open the function">
              <span style={{ color: 'var(--func)', flex: 1, minWidth: 0, overflow: 'hidden', textOverflow: 'ellipsis' }}>{j.name}</span>
              <span style={{ color: 'var(--fg-dim)' }}>{j.addr}</span>
              <span style={{ color: !j.done && !j.cancelled ? 'var(--accent)' : j.ok === false ? 'var(--danger)' : 'var(--fg-dim)', minWidth: 150 }}>{status(j)}</span>
              {!j.done && !j.cancelled &&
                <button className="btn small" onClick={(e) => { e.stopPropagation(); cancelJob(j.id); }}>Cancel</button>}
            </div>
          ))}
      </div>
    </div>
  );
}
