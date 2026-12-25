// Helper for test/Service/loader-dialog.test.
import { studio } from './studio-browser.mjs';

const [, , browser, server, web, dir] = process.argv;
function ok(name, cond, what) {
  if (!cond) throw new Error(`${name}: ${JSON.stringify(what)}`);
  console.log(name, 'OK');
}
const b = await studio({ browser, server, web, dir, open: dir + '/lazy.exe', width: 1400, height: 900, touch: false });
try {
  const dialog = "document.querySelector('.modal')";
  /** The fields of the dialog's rows by their labels. */
  const fields = () => b.eval(`Object.fromEntries([...${dialog}.querySelectorAll('.row')].map((r) => [r.querySelector('label').textContent, r.querySelector('input, textarea').value]))`);
  const open = async () => {
    await b.until("[...document.querySelectorAll('button')].some((x) => x.textContent.includes('Emulate loader') && !x.disabled)");
    await b.tap('button', 'Emulate loader');
    await b.until(`${dialog}?.querySelector('h3').textContent === 'Emulate the loader stub'`);
  };
  const fill = async (label, text) => {
    await b.eval(`[...${dialog}.querySelectorAll('.row')].find((r) => r.querySelector('label').textContent === '${label}').querySelector('input, textarea').select()`);
    await b.type(text);
  };
  // (First the question about function discovery.)
  await b.tap('.modal .btn', 'Not now');
  await b.until(`!${dialog}`);
  await open();
  ok('EMPTY', Object.values(await fields()).every((v) => v === ''), await fields());
  await fill('Stop at', '0x140021000');
  await fill('Then call', 'nothing:1');
  await b.tap('.modal .btn.primary');
  ok('ERROR SHOWN', (await b.until(`${dialog}.querySelector('.error-box')?.textContent`)).includes("no function 'nothing'"));
  await fill('Then call', 'use:7\nuse:200\n');
  await fill('Limit', '10 000 000');
  await b.tap('.modal .btn.primary');
  const text = await b.until(`/state applied/.test(${dialog}.innerText) && ${dialog}.innerText`);
  ok('CALLS MADE', text.includes('2 function calls'), text);
  await b.shot(dir + '/dialog.png');
  await b.tap('.modal .btn', 'Close');
  await b.until("document.body.innerText.includes('loader applied')");
  ok('STATE SHOWN', true);

  // What was run is there again the next time.
  await b.goto('');
  await open();
  await b.until(`${dialog}?.querySelector('textarea')?.value`);
  const f = await fields();
  ok('REMEMBERED', f['Stop at'] === '0x140021000' && f['Then call'] === 'use:7\nuse:200' && f.Limit === '10000000', f);
  ok('NO PAGE ERRORS', b.errors.length === 0, b.errors);
} catch (e) {
  await b.shot(dir + '/failed.png').catch(() => {});
  throw e;
} finally {
  b.stop();
}
process.exit(0);
