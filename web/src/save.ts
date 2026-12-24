/** Saving results as files: a download in the browser; in the app, whose
 *  WebView has no downloads, Android's "Save to" (MainActivity.kt). */
import { getState } from './store';

let text = '';

export function saveText(name: string, content: string) {
  if (getState().features.app) {
    text = content;
    location.href = `kraftwerk-app://save?name=${encodeURIComponent(name)}`;
    return;
  }
  const url = URL.createObjectURL(new Blob([content], { type: 'text/plain' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** App only: saves what the engine answers to a GET of `from`. */
export function saveFromEngine(name: string, from: string) {
  location.href = `kraftwerk-app://save?name=${encodeURIComponent(name)}&from=${encodeURIComponent(from)}`;
}

/** Called by the app once the user has chosen where. */
(window as any).kraftwerkSave = () => { const t = text; text = ''; return t; };
