// The binary's sections (segments for formats without sections): range,
// size, permissions and where their bytes are in the file. Click: go to the
// start; the section holding the cursor is marked.

import { big, type Segment } from '../api';
import { goTo, useStore } from '../store';

const hexs = (n: bigint) => '0x' + n.toString(16);

function perms(s: Segment) {
  return `${s.read === false ? '-' : 'r'}${s.write ? 'w' : '-'}${s.exec ? 'x' : '-'}`;
}

function sizeText(n: number) {
  if (n >= 1 << 30) return `${(n / (1 << 30)).toFixed(1)} G`;
  if (n >= 1 << 20) return `${(n / (1 << 20)).toFixed(1)} M`;
  if (n >= 1 << 10) return `${(n / (1 << 10)).toFixed(1)} K`;
  return `${n}`;
}

export function SectionsPane() {
  const session = useStore((s) => s.session);
  const cursor = useStore((s) => s.cursor);
  const segs = session?.segments ?? [];
  const holds = (s: Segment) => cursor !== null && cursor >= big(s.addr) && cursor < big(s.addr) + BigInt(s.size);
  return (
    <div className="pane">
      <div className="pane-body mono sec-body">
      <div className="frow fhead sec-row sec-head">
        <span className="sec-name">name</span>
        <span className="sec-addr">start</span>
        <span className="sec-addr">end</span>
        <span className="sec-size">size</span>
        <span className="sec-perm">perm</span>
        <span className="sec-addr" title="Where the section's bytes start in the file">file offset</span>
        <span className="sec-size" title="Bytes the file holds for the section (the rest is zero-filled)">in file</span>
      </div>
        {segs.length === 0 ? <div className="empty">No sections</div> : segs.map((s) => {
          const start = big(s.addr), end = start + BigInt(s.size);
          const fileSize = s.fileSize ?? 0;
          const wx = s.write && s.exec;
          const tip = `${s.name || '(unnamed)'}: ${hexs(start)}–${hexs(end)} (${s.size} bytes), ${perms(s)}` +
            (fileSize ? `\nfile: ${s.fileOffset} + ${fileSize} bytes` + (fileSize < s.size ? `, ${s.size - fileSize} zero-filled` : '')
                      : '\nnot in the file (zero-filled)') +
            (wx ? '\nwritable and executable: code that can change itself (packers, protections)' : '') +
            '\nClick to go to its start';
          return (
            <div key={s.addr + s.name} className={'xrow link sec-row' + (holds(s) ? ' cursor current' : '')}
                 onClick={() => goTo(start)} title={tip}>
              <span className="sec-name" style={{ color: 'var(--func)' }}>{s.name || '—'}</span>
              <span className="sec-addr" style={{ color: 'var(--addr)' }}>{s.addr.replace(/^0x/, '')}</span>
              <span className="sec-addr" style={{ color: 'var(--addr)' }}>{end.toString(16)}</span>
              <span className="sec-size">{sizeText(s.size)}</span>
              <span className="sec-perm" style={{ color: wx ? 'var(--danger)' : s.exec ? 'var(--mnemonic)' : s.write ? 'var(--warn)' : 'var(--fg-dim)' }}>{perms(s)}</span>
              <span className="sec-addr" style={{ color: 'var(--fg-dim)' }}>{fileSize ? (s.fileOffset ?? '').replace(/^0x/, '') : '—'}</span>
              <span className="sec-size" style={{ color: 'var(--fg-dim)' }}>{fileSize ? sizeText(fileSize) : '—'}</span>
            </div>
          );
        })}
      </div>
      <div className="pane-header" style={{ borderTop: '1px solid var(--border)', borderBottom: 'none', color: 'var(--fg-dim)', fontSize: 12 }}>
        {segs.length} sections{session?.base ? ` · base ${session.base}` : ''}{session?.snapshot ? ' · memory snapshot' : ''}
      </div>
    </div>
  );
}
