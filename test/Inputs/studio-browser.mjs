// Runs kraftwerk-server and Studio (web/dist) in a Chromium without a
// display (chromium, chrome or electron) through the DevTools protocol, with
// a phone's window and touch input (Android's WebView is Chromium too):
//   const b = await studio({browser, server, web, dir, open, width, height, touch});
//   await b.tap('css'); await b.eval('expr'); await b.until('expr'); ...
import { spawn } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** Starts a program and waits for `what` in its output. */
function start(cmd, args, env, what) {
  const p = spawn(cmd, args, { env: { ...process.env, ...env }, stdio: ['ignore', 'pipe', 'pipe'] });
  const found = new Promise((resolve, reject) => {
    let out = '';
    const on = (d) => { out += d; const m = what.exec(out); if (m) resolve(m[1]); };
    p.stdout.on('data', on);
    p.stderr.on('data', on);
    p.on('error', reject);
    p.on('exit', (c) => reject(new Error(`${cmd} ended (${c}): ${out}`)));
    setTimeout(() => reject(new Error(`${cmd} did not start: ${out}`)), 30000).unref();
  });
  found.catch(() => {});
  return { p, found };
}

export async function studio({ browser, server, web, dir, open, env = {}, query = '', width = 411, height = 830, touch = true, dpr = 1 }) {
  for (const d of ['home', 'electron', 'profile']) mkdirSync(`${dir}/${d}`, { recursive: true });
  const electron = /electron/.test(browser);
  // Electron runs an application: here one empty window.
  writeFileSync(dir + '/electron/package.json', '{"name":"studio-test","main":"main.js"}');
  writeFileSync(dir + '/electron/main.js', `const { app, BrowserWindow } = require('electron');
app.whenReady().then(() => new BrowserWindow({ show: false, webPreferences: { offscreen: true } }).loadURL('about:blank'));`);
  const home = { HOME: dir + '/home', XDG_CACHE_HOME: dir + '/home/cache', XDG_DATA_HOME: dir + '/home/data', XDG_CONFIG_HOME: dir + '/home/config' };
  const serve = (...args) => start(server, [`--web=${web}`, ...args], { ...home, KRAFTWERK_OFFLINE: '1', ...env }, /(http:\/\/127\.0\.0\.1:\d+)/);
  let srv = serve('--port=0', ...(open ? [open] : []));
  const br = start(browser, [...(electron ? ['--ozone-platform=headless'] : ['--headless=new', '--no-first-run']),
    '--remote-debugging-port=0', `--user-data-dir=${dir}/profile`, '--disable-gpu', ...(electron ? [dir + '/electron'] : ['about:blank'])],
                   home, /DevTools listening on ws:\/\/([^/]+)/);
  const stop = () => { srv.p.kill('SIGKILL'); br.p.kill('SIGTERM'); };
  process.on('exit', stop);
  const base = await srv.found;
  const devtools = await br.found;
  let page;
  for (let i = 0; i < 100 && !page; ++i, await sleep(100))
    page = (await (await fetch(`http://${devtools}/json`)).json()).find((t) => t.type === 'page');
  const ws = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise((r, j) => { ws.onopen = r; ws.onerror = () => j(new Error('no DevTools connection')); });
  let id = 0;
  const waiting = new Map();
  const errors = [];
  ws.onmessage = (m) => {
    const d = JSON.parse(m.data);
    if (d.id !== undefined) { const w = waiting.get(d.id); waiting.delete(d.id); d.error ? w.reject(new Error(d.error.message)) : w.resolve(d.result); }
    else if (d.method === 'Runtime.exceptionThrown') errors.push(d.params.exceptionDetails.exception?.description ?? d.params.exceptionDetails.text);
  };
  const call = (method, params = {}) => new Promise((resolve, reject) => { waiting.set(++id, { resolve, reject }); ws.send(JSON.stringify({ id, method, params })); });
  await call('Runtime.enable');
  await call('Page.enable');
  const size = async (w, h) => {
    await call('Emulation.setDeviceMetricsOverride', { width: w, height: h, deviceScaleFactor: dpr, mobile: touch });
    await call('Emulation.setTouchEmulationEnabled', { enabled: touch, maxTouchPoints: 5 });
  };
  await size(width, height);
  const evaluate = async (expression) => {
    const r = await call('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
    if (r.exceptionDetails) throw new Error(`${expression}: ${r.exceptionDetails.exception?.description ?? r.exceptionDetails.text}`);
    return r.result.value;
  };
  const until = async (expression, ms = 15000) => {
    for (const end = Date.now() + ms; ;) {
      const v = await evaluate(expression);
      if (v) return v;
      if (Date.now() > end) throw new Error('never true: ' + expression);
      await sleep(100);
    }
  };
  /** Fingers, each along its points [x, y] (all with as many points). */
  const gesture = async (...paths) => {
    const points = (i) => paths.map((p, id) => ({ x: p[i][0], y: p[i][1], id }));
    await call('Input.dispatchTouchEvent', { type: 'touchStart', touchPoints: points(0) });
    for (let i = 1; i < paths[0].length; ++i) {
      await call('Input.dispatchTouchEvent', { type: 'touchMove', touchPoints: points(i) });
      await sleep(20);
    }
    await call('Input.dispatchTouchEvent', { type: 'touchEnd', touchPoints: [] });
  };
  /** The middle of the first visible element (with `text` in it). */
  const at = (selector, text) => until(`(() => {
    const t = ${JSON.stringify(text ?? null)};
    const e = [...document.querySelectorAll(${JSON.stringify(selector)})].find((e) => (t === null || e.textContent.includes(t)) && e.checkVisibility({ visibilityProperty: true }));
    if (!e) return null;
    e.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    const r = e.getBoundingClientRect();
    return [Math.min(innerWidth - 2, r.x + Math.min(r.width, 160) / 2), r.y + r.height / 2];
  })()`);
  const press = async ([x, y]) => {
    if (touch) return gesture([[x, y]]);
    for (const type of ['mousePressed', 'mouseReleased'])
      await call('Input.dispatchMouseEvent', { type, x, y, button: 'left', clickCount: 1 });
  };
  const tap = async (selector, text) => { await press(await at(selector, text)); await sleep(150); };
  const type = (text) => call('Input.insertText', { text });
  const shot = async (file) => writeFileSync(file, Buffer.from((await call('Page.captureScreenshot', { format: 'png' })).data, 'base64'));
  const goto = async (q) => {
    await call('Page.navigate', { url: `${base}/${q}` });
    await until(`location.href.startsWith(${JSON.stringify(base)}) && document.readyState === 'complete' && !!document.querySelector('.app')`);
  };
  /** The server crashes; a new one on its port has no file open. */
  const restart = async () => {
    const gone = new Promise((r) => srv.p.on('exit', r));
    srv.p.kill('SIGKILL');
    await gone;
    srv = serve(`--port=${new URL(base).port}`);
    await srv.found;
  };
  await goto(query);
  return { base, call, eval: evaluate, until, gesture, press, tap, type, shot, size, goto, at, errors, stop, restart };
}
