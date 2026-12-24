// Which layout the window gets: the desktop's docks, or the phone layout
// with one pane at a time ('phone') or two side by side ('phone2', an
// unfolded foldable, a small tablet or a phone held sideways). Follows the
// window while it changes; styles.css sees it as classes of <html>.

import { useSyncExternalStore } from 'react';

export type Layout = 'desktop' | 'phone' | 'phone2';

const small = window.matchMedia(
  '(max-width: 640px), (pointer: coarse) and (max-width: 1000px), (pointer: coarse) and (max-height: 500px)');
const wide = window.matchMedia('(min-width: 600px)');

export function layout(): Layout {
  return !small.matches ? 'desktop' : wide.matches ? 'phone2' : 'phone';
}

function setClasses() {
  const l = layout();
  document.documentElement.classList.toggle('phone', l !== 'desktop');
  document.documentElement.classList.toggle('phone2', l === 'phone2');
}
setClasses();
small.addEventListener('change', setClasses);
wide.addEventListener('change', setClasses);

export function useLayout(): Layout {
  return useSyncExternalStore((changed) => {
    small.addEventListener('change', changed);
    wide.addEventListener('change', changed);
    return () => {
      small.removeEventListener('change', changed);
      wide.removeEventListener('change', changed);
    };
  }, layout);
}

/** Height of a row in the lists: fingers need more than a mouse. */
export function useRowHeight(): number { return useLayout() === 'desktop' ? 20 : 30; }
