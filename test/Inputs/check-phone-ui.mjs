// Helper for test/Service/phone-ui.test.
import { sleep, studio } from './studio-browser.mjs';

const [, , browser, server, web, dir] = process.argv;
const errors = [];
const active = "[...document.querySelectorAll('.phone-pane.active')].map((e) => e.dataset.pane).join()";
const code = "document.querySelector('.phone-pane.active .cm-content')?.innerText ?? ''";
function ok(name, cond, what) {
  if (!cond) throw new Error(`${name}: ${JSON.stringify(what)}`);
  console.log(name, 'OK');
}

/** Opens `file`, answers the question about function discovery. */
async function open(name, file, options, body) {
  const b = await studio({ browser, server, web, dir: `${dir}/${name}`, open: `${dir}/${file}`, ...options });
  try {
    await body(b);
    errors.push(...b.errors);
  } catch (e) {
    await b.shot(`${dir}/failed.png`).catch(() => {});
    throw e;
  } finally {
    b.stop();
  }
}
const noDialog = async (b) => {
  await b.until("!!document.querySelector('.modal')");
  await b.eval('kraftwerkBack()');
  await b.until("!document.querySelector('.modal')");
};

await open('phone', 'prog', {}, async (b) => {
  const f = (await (await fetch(b.base + '/api/state')).json()).features;
  ok('STATE FEATURES', f.emulation === true && f.app === false, f);
  await noDialog(b);
  await b.until("document.querySelectorAll('.phone-pane.active .frow .fname').length >= 3");
  const tabs = await b.eval("[...document.querySelectorAll('.phone-tabs button')].map((e) => e.dataset.tab).join()");
  ok('PHONE LAYOUT', tabs === 'functions,disasm,output,agent,more' && await b.eval(active) === 'functions' &&
     await b.eval("!document.querySelector('.dv-tab') && document.documentElement.scrollWidth <= innerWidth"), tabs);

  await b.tap('.vrow .fname', 'sum');
  await b.until(`(${code}).includes('sum(')`);
  ok('FUNCTION SHOWS LIFT', await b.eval(active) === 'output', await b.eval(active));

  // A parameter or local on a line that has an address.
  const name = await b.eval(`fetch('/api/state').then(() => /\\bsum\\((?:const )?\\w+ \\*?(\\w+)/.exec(${code})[1])`);
  const spot = await b.eval(`(() => {
    const w = document.createTreeWalker(document.querySelector('.phone-pane.active .cm-content'), NodeFilter.SHOW_TEXT);
    for (let n; (n = w.nextNode());) {
      const m = new RegExp('\\\\b${name}\\\\b').exec(n.data);
      if (!m) continue;
      const r = document.createRange(); r.setStart(n, m.index); r.setEnd(n, m.index + m[0].length);
      const q = r.getBoundingClientRect(); return [q.x + q.width / 2, q.y + q.height / 2];
    }
  })()`);
  await b.press(spot);
  await b.until("!!document.querySelector('.phone-pane.active .cm-selectionBackground')");
  ok('TAP SELECTS VARIABLE', await b.eval(active) === 'output', name);
  await b.tap('.phone-actions .btn', 'Rename');
  await b.until("!!document.querySelector('.modal input')");
  ok('RENAME VARIABLE', (await b.eval("document.querySelector('.modal input').value")) === name,
     await b.eval("document.querySelector('.modal').innerText"));

  // Back: the dialog, a followed call, the pane, then nothing is left.
  const steps = [await b.eval('kraftwerkBack()'), await b.eval("!document.querySelector('.modal')")];
  await b.tap('.phone-pane.active .cm-func-link', 'mix');
  await b.until(`(${code}).includes(' mix(') && !(${code}).includes('sum(')`);
  steps.push(await b.eval('kraftwerkBack()'));
  await b.until(`(${code}).includes('sum(')`);
  steps.push(await b.eval(active) === 'output', await b.eval('kraftwerkBack()'));
  await sleep(100);
  steps.push(await b.eval(active) === 'functions', !(await b.eval('kraftwerkBack()')));
  ok('BACK', steps.every(Boolean), steps);

  await b.tap('[data-tab=disasm]');
  await b.until("!!document.querySelector('.phone-pane.active .vrow.cursor')");
  await b.tap('.phone-actions .btn', 'Comment');
  await b.until("document.querySelector('.modal h3')?.textContent.startsWith('Comment at')");
  await b.type('seen on a phone');
  await b.tap('.modal .btn', 'OK');
  await b.until("document.querySelector('.phone-pane.active').innerText.includes('seen on a phone')");
  await b.tap('.phone-actions .btn', 'Graph');
  await b.until("!!document.querySelector('.phone-pane.active .gnode')");
  ok('ACTION KEYS', await b.eval(active) === 'graph', await b.eval(active));

  const view = () => b.eval("(() => { const m = document.querySelector('.graph-host svg g').transform.baseVal.consolidate().matrix; return [m.e, m.f, m.a]; })()");
  await sleep(300);
  const v0 = await view();
  const cursor = await b.eval("document.querySelector('.phone-title').innerText");
  const line = (x0, y0, x1, y1) => [...Array(9)].map((_, i) => [x0 + ((x1 - x0) * i) / 8, y0 + ((y1 - y0) * i) / 8]);
  await b.gesture(line(200, 300, 260, 400));
  await sleep(200);
  const v1 = await view();
  ok('GRAPH PAN', Math.abs(v1[0] - v0[0] - 60) < 3 && Math.abs(v1[1] - v0[1] - 100) < 3 && v1[2] === v0[2] &&
     cursor === await b.eval("document.querySelector('.phone-title').innerText"), [v0, v1]);
  await b.gesture(line(180, 400, 140, 400), line(230, 400, 270, 400)); // 50 -> 130 pixels apart
  await sleep(200);
  const v2 = await view();
  ok('GRAPH PINCH', Math.abs(v2[2] / v1[2] - Math.min(3 / v1[2], 2.6)) < 0.1, [v1, v2]);

  await b.tap('[data-tab=more]');
  await b.tap('.phone-more .btn', 'Sections');
  await b.until("document.querySelector('.phone-pane.active').innerText.includes('.text')");
  ok('MORE PANES', await b.eval(active) === 'sections' && await b.eval("!document.querySelector('.phone-more')"), await b.eval(active));
  await b.tap('[aria-label=Menu]');
  await b.tap('.phone-menu .btn', 'Settings');
  await b.until("document.querySelector('.modal h3')?.textContent === 'Settings'");
  ok('MENU', await b.eval("!document.querySelector('.phone-menu')"));
  await b.eval('kraftwerkBack()');

  // Unfolded: lists and code left, the lift stays right.
  await b.size(750, 832);
  await b.until("document.querySelectorAll('.phone-column').length === 2");
  await b.tap('[data-tab=functions]');
  await b.tap('.vrow .fname', 'mix');
  await b.until("[...document.querySelectorAll('.phone-pane.active .cm-content')].some((e) => e.innerText.includes(' mix('))");
  ok('TWO COLUMNS', await b.eval(active) === 'functions,output', await b.eval(active));
});

await open('dex', 'classes.dex', {}, async (b) => {
  await b.tap('.phone-pane.active .vrow', 'PhoneUi');
  await b.tap('.phone-pane.active .vrow', 'twice');
  await b.until(`(${code}).includes('twice')`);
  const at = await b.eval(active);
  await b.eval('kraftwerkBack()');
  await sleep(100);
  ok('DEX', at === 'code' && await b.eval(active) === 'classes', at);
});

await open('desktop', 'prog', { width: 1500, height: 900, touch: false }, async (b) => {
  await noDialog(b);
  await b.until("document.querySelectorAll('.frow .fname').length >= 3");
  await b.tap('.vrow .fname', 'sum');
  await b.until("[...document.querySelectorAll('.cm-content')].some((e) => e.innerText.includes('sum('))");
  ok('DESKTOP', await b.eval("!!document.querySelector('.toolbar .brand') && !document.querySelector('.phone-dock') && document.querySelectorAll('.dv-groupview').length >= 4"));
});
// The Android app: its server says so, starts without a file after a crash,
// and the page opens the last one again, but not one that crashes it.
await open('app', 'prog', { env: { KRAFTWERK_APP: '1' } }, async (b) => {
  const state = async () => (await (await fetch(b.base + '/api/state')).json());
  ok('APP FEATURES', (await state()).features.app === true);
  await noDialog(b);
  await b.restart();
  await b.goto('');
  await b.until("document.querySelector('.phone-title')?.innerText.includes('prog')");
  ok('REOPENS AFTER A CRASH', (await state()).session?.name === 'prog', await state());
  await b.restart(); // while the file is being opened again
  await b.goto('');
  await b.until("document.querySelector('.modal h3')?.textContent === 'Open binary'");
  ok('NO CRASH LOOP', !(await state()).session && await b.eval("document.querySelector('.statusbar').innerText.includes('not opened again')"));
  ok('APP OPEN DIALOG', await b.eval("[...document.querySelectorAll('.modal .btn')].map((e) => e.textContent).join()") ===
     'Choose a file…,Installed apps…,Cancel', await b.eval("document.querySelector('.modal').innerText"));
});
ok('NO PAGE ERRORS', errors.length === 0, errors);
process.exit();
