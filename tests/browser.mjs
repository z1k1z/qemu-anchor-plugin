// Real file:// smoke test. Run through tests/check.py --browser in its private directory.
import { strict as assert } from 'node:assert';
import { spawn } from 'node:child_process';
import fs from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { setTimeout as wait } from 'node:timers/promises';

// The Actions container's HOME belongs to the host runner, not the test user.
const home = await fs.mkdtemp(resolve('firefox-'));
const profile = resolve(home, 'profile');
const downloads = resolve(home, 'downloads');
await fs.mkdir(profile);
await fs.mkdir(downloads);
const prefs = {
  'browser.download.folderList': 2,
  'browser.download.dir': downloads,
  'browser.download.useDownloadDir': true,
  'browser.helperApps.neverAsk.saveToDisk': 'application/octet-stream',
  'browser.download.always_ask_before_handling_new_types': false,
  'browser.shell.checkDefaultBrowser': false,
  'browser.newtabpage.enabled': false,
  'browser.startup.homepage_override.mstone': 'ignore',
  'network.offline': true
};
await fs.writeFile(resolve(profile, 'user.js'), Object.entries(prefs).map(([k, v]) =>
  'user_pref(' + JSON.stringify(k) + ', ' + JSON.stringify(v) + ');').join('\n'));
const ff = spawn('firefox', ['--headless', '--no-remote', '--profile', profile,
                             '--remote-debugging-port', '0', 'about:blank'], {
  env: {...process.env, HOME: home, XDG_CACHE_HOME: resolve(home, '.cache'),
        XDG_CONFIG_HOME: resolve(home, '.config'), XDG_DATA_HOME: resolve(home, '.local/share')}
});
process.on('exit', () => ff.kill());
setTimeout(() => { ff.kill(); process.exit(1); }, 40000).unref();
const address = await new Promise((ok, fail) => {
  let log = '';
  function read(chunk) {
    log += chunk;
    const match = log.match(/WebDriver BiDi listening on (ws:\/\/127\.0\.0\.1:\d+)/);
    if (match) ok(match[1]);
    log = log.slice(-1024);
  }
  ff.stderr.on('data', read);
  ff.stdout.on('data', read);
  ff.on('error', fail);
  ff.on('exit', () => fail(Error(log)));
});
const ws = new WebSocket(address + '/session');
await new Promise((ok, fail) => { ws.onopen = ok; ws.onerror = fail; });
const pending = new Map(), errors = [];
let serial = 0, context;
ws.onmessage = event => {
  const r = JSON.parse(event.data), task = pending.get(r.id);
  if (task) {
    pending.delete(r.id);
    if (r.error) task.fail(Error(r.message));
    else task.ok(r.result);
  } else if (r.method === 'log.entryAdded' && r.params.level === 'error') {
    errors.push(r.params.text);
  }
};
function send(method, params = {}) {
  const id = ++serial;
  ws.send(JSON.stringify({id, method, params}));
  return new Promise((ok, fail) => pending.set(id, {ok, fail}));
}
async function evaluate(expression) {
  const r = await send('script.evaluate', {expression, target: {context}, awaitPromise: true});
  if (r.type === 'exception') throw Error(r.exceptionDetails.text);
  return r.result;
}
const check = async expr => assert.ok((await evaluate(expr)).value, expr);
async function until(expr) {
  for (let i = 0; i < 100; i++) {
    if ((await evaluate(expr)).value) return;
    await wait(25);
  }
  throw Error('Timed out: ' + expr + ' ' + (await evaluate('document.body.innerText.slice(0,600)')).value);
}
const click = selector => evaluate('document.querySelector(' + JSON.stringify(selector) + ').click()');
const choose = (id, value, event = 'input') =>
  evaluate('(() => { const n = document.getElementById("' + id + '"); n.value="' + value +
           '"; n.dispatchEvent(new Event("' + event + '")); })()');
const navigate = file => send('browsingContext.navigate', {
  context, url: pathToFileURL(resolve(file)).href, wait: 'complete'
});
async function attach(id, file) {
  const input = await evaluate('document.getElementById("' + id + '")');
  await send('input.setFiles', {context, element: {sharedId: input.sharedId}, files: [resolve(file)]});
}
const gridReady = '!!document.querySelector(".hexgrid")';
try {
  await send('session.new', {capabilities: {alwaysMatch: {}}});
  context = (await send('browsingContext.getTree')).contexts[0].context;
  await send('session.subscribe', {events: ['log.entryAdded']});
  await send('browsingContext.setViewport', {context, viewport: {width: 1440, height: 1000}});
  await navigate('run.html');
  await until(gridReady);
  await check('document.querySelectorAll(".item").length === 82');
  await click('[data-index="1"]');
  await check('document.querySelector("#content").innerText.includes("42")');
  await click('#links button');
  await until(gridReady);
  await choose('kind', 'hit');
  await check('document.querySelectorAll(".item").length === 6');
  await click('[data-index="1"]');
  await until(gridReady);
  for (const address of ['0x1003', '0x3002']) {
    await click('#nextChange');
    await check('document.querySelector("#found").title.startsWith("+' + address + '")');
  }
  await click('#save');
  let file;
  for (let i = 0; i < 100 && !file; i++) {
    await wait(30);
    file = await fs.readFile(resolve(downloads, 'anchor-0-2.bin')).catch(() => undefined);
    if (file && file.length !== 12305) file = undefined;
  }
  const expected = Buffer.alloc(12305, 0x41);
  expected[4099] = 0x42;
  expected[12290] = 0x43;
  assert.deepEqual(file, expected);
  await choose('stream', 'tail', 'change');
  await until('document.querySelectorAll(".hexrow").length === 3');
  await choose('stream', 'bad', 'change');
  await check('document.getElementById("save").disabled');
  await choose('stream', '', 'change');
  await click('[data-tab="regs"]');
  await check('!!document.querySelector("tr.mod")');
  await click('[data-tab="trace"]');
  await check('document.getElementById("content").innerText.includes("Блоки после")');
  await click('[data-tab="json"]');
  await check('document.getElementById("raw").innerText.includes("base_path")');
  for (const file of ['run.html', 'run.jsonl']) {
    await attach('compareFile', file);
    await until('!document.getElementById("compare").hidden');
    await check('!document.getElementById("notice").innerText');
    await choose('kind', 'diff');
    await check('document.querySelectorAll(".item").length === 0');
    await click('#swap');
    await click('#removeCompare');
  }
  await navigate('manual.html');
  await until('document.getElementById("message").innerText.includes("Добавь файл")');
  await check('document.getElementById("save").disabled');
  await attach('files', process.argv[2]);
  await until(gridReady);
  await check('!document.getElementById("save").disabled');
  await navigate('holes.html');
  await click('[data-index="1"]');
  await until(gridReady);
  await click('#nextChange');
  await check('document.querySelector("#found").innerText === "??"');
  await click('[data-index="2"]');
  await until(gridReady);
  await check('document.querySelector(".bar").innerText.includes("№2")');
  await click('#nextChange');
  await check('document.querySelector("#message").innerText.includes("совпадают")');
  await send('browsingContext.setViewport', {context, viewport: {width: 390, height: 844}});
  await check('document.documentElement.scrollWidth <= 390');
  await navigate('signals.html');
  await until('document.querySelectorAll(".item.finding").length === 11');
  await check('document.getElementById("reason").innerText.includes("CHACHA.QR32")');
  await check('document.getElementById("reason").innerText.includes("16 → 12 → 8 → 7")');
  await check('document.querySelectorAll(".asm .op").length === 12');
  await check('document.querySelectorAll(".asm .turn").length === 4');
  await choose('query', 'qr32.part');
  await check('document.querySelectorAll(".item").length === 1');
  await check('document.querySelector("#reason .grade").innerText.includes("Частичное")');
  await click('#clear');
  const inside = (await evaluate('document.querySelectorAll(".asm tr")[3].cells[0].textContent')).value;
  assert.match(inside, /^0x[0-9a-f]+$/i);
  await choose('query', inside);
  await check('document.querySelectorAll(".item").length === 1');
  await click('#clear');
  await choose('algorithm','AES');
  await check('document.querySelectorAll(".item").length === 2');
  await check('document.getElementById("reason").innerText.includes("X86.AESENC")');
  await click('#clear');
  await choose('confidence','Точная инструкция');
  await check('document.querySelectorAll(".item").length === 4');
  await click('[data-tab="json"]');
  await check('document.getElementById("raw").innerText.includes("rule_id")');
  await click('#clear');
  await attach('compareFile','signals.jsonl');
  await until('!document.getElementById("compare").hidden');
  await choose('kind','diff');
  await check('!document.querySelector(".item")');
  await click('#swap');
  await click('#removeCompare');
  await navigate('mixed.html');
  await choose('kind','hit');
  await check('document.querySelectorAll(".item").length === 7');
  await click('#links button');
  await check('document.querySelector("#reason .rule").textContent === "CHACHA.QR32"');
  await choose('kind','crypto');
  await check('document.querySelectorAll(".item").length === 11');
  await navigate('limited.html');
  await check('document.getElementById("notice").innerText.includes("crypto_limit")');
  await navigate('no-crypto.html');
  await check('document.getElementById("signals").hidden && !document.querySelector(".finding")');
  await navigate('signals.html');
  await check('document.documentElement.scrollWidth <= 390 && document.querySelectorAll(".asm .turn").length === 4');
  for (const name of ['groups','compare','profile']) {
    await click('[data-view="'+name+'"]');
    await check('document.documentElement.scrollWidth <= 390');
  }
  await navigate('path.html');
  await until('!!document.querySelector(".findingPath")');
  await click('.findingPath summary');
  await check('document.querySelector(".findingPath").innerText.includes("→")');
  await check('document.documentElement.scrollWidth <= 390');
  await until('document.querySelectorAll(".findingPath button").length === 4');
  await click('.findingPath button');
  await check('!!document.querySelector("#network .vertex.selected")');
  await check('document.querySelector(".connections").innerText.includes("К событию")');
  await navigate('heat.html');
  await until('!!document.querySelector(".pageBins button")');
  await check('document.querySelectorAll(".pageBins > *").length === 64');
  await click('.pageBins button');
  await check('!!document.querySelector(".pageTable tbody tr")');
  await check('document.documentElement.scrollWidth <= 390');
  await navigate('map.html');
  await until('!!document.querySelector("#network .vertex.selected")');
  await check('document.querySelector("#network").classList.contains("vertical")');
  await check('document.querySelector(".networkBox").scrollWidth <= document.querySelector(".networkBox").clientWidth');
  await check('document.documentElement.scrollWidth <= 390');
  await check('document.querySelectorAll("#network .vertex").length === 5');
  await evaluate('document.querySelector("#network .vertex[role=button]").dispatchEvent(new MouseEvent("click"))');
  await check('document.querySelector("#network .vertex.selected").textContent.includes("merge")');
  await click('[data-view="profile"]');
  await check('document.querySelector(".profile").innerText.includes("Пик RSS".toUpperCase())');
  await check('document.documentElement.scrollWidth <= 390');
  await send('browsingContext.setViewport', {context, viewport: {width: 1440, height: 980}});
  await navigate('run.html');
  await until(gridReady);
  await click('#bookmark');
  await click('#annotate');
  await choose('note','Разбор дампа');
  await click('#storeNote');
  await click('#marksOnly');
  await check('document.querySelectorAll(".item").length === 1 && document.getElementById("links").innerText.includes("Разбор дампа")');
  await click('#savedToggle');
  await choose('presetName','Пометки');
  await click('#savePreset');
  await click('#clear');
  await choose('presets','0','change');
  await check('document.querySelectorAll(".item").length === 1');
  await click('#clear');
  await navigate('run.html');
  await until(gridReady);
  await check('document.getElementById("markCount").innerText === "1"');
  await check('document.querySelectorAll("#presets option").length === 2');
  await click('[data-view="changes"]');
  await click('#scanChanges');
  await until('!!document.querySelector(".changeLink")');
  await click('.changeLink');
  await until('!!document.getElementById("found")');
  await check('document.querySelector("#found").title.startsWith("+0xfff")');
  await choose('kind','hit');
  async function exported(id,name) {
    await click('#exports summary'); await click('#'+id);
    for (let i=0; i<100; i++) {
      const file = await fs.readFile(resolve(downloads,name),'utf8').catch(()=>undefined);
      if (file) return file;
      await wait(25);
    }
    throw Error('Missing export '+name);
  }
  assert.equal(JSON.parse(await exported('jsonExport','anchor-events.json')).length,6);
  assert.equal((await exported('csvExport','anchor-events.csv')).trimEnd().split('\n').length,7);
  const items = JSON.parse(await exported('annoExport','anchor-annotations.json')).items;
  assert.ok(items.some(x => x.comment.includes('Разбор дампа')));
  const state = JSON.parse(await exported('backup','anchor-workspace.json'));
  assert.equal(state.runs[0][1].length,1);
  await click('#clear'); await click('[data-index="0"]'); await click('#annotate'); await choose('note','');
  await click('#storeNote');
  await check('document.getElementById("markCount").innerText === "0"');
  await attach('restoreSession',resolve(downloads,'anchor-workspace.json'));
  await until('document.getElementById("markCount").innerText === "1"');
  await check('document.querySelectorAll(".item").length === 6');
  await click('#clear');
  const track = await evaluate('document.getElementById("ruler")');
  const origin = {type:'element',element:{sharedId:track.sharedId}};
  await send('input.performActions',{context,actions:[{type:'pointer',id:'mouse',parameters:{pointerType:'mouse'},actions:[
    {type:'pointerMove',origin,x:-400,y:0,duration:20},{type:'pointerDown',button:0},
    {type:'pointerMove',origin,x:0,y:0,duration:70},{type:'pointerUp',button:0}
  ]}]});
  await check('!document.getElementById("unzoom").disabled && document.querySelectorAll(".item").length < 82');
  await click('#unzoom');
  await check('document.querySelectorAll(".item").length === 82');
  await click('#theme');
  await check('document.documentElement.dataset.theme === "day"');
  await navigate('bundle.html');
  await check('document.getElementById("activeRun").options.length === 3');
  await click('[data-view="compare"]');
  await check('document.querySelectorAll(".matrix th").length === 4');
  await click('.matrix tbody .link');
  await check('!document.getElementById("eventsPage").hidden');
  await click('[data-view="groups"]');
  await choose('groupQuery','hardware');
  await check('document.querySelector(".summaryPanel").innerText.includes("SM4")');
  await click('.ruleList button');
  await check('document.getElementById("reason").innerText.includes("X86.")');
  await choose('activeRun','2','change');
  await click('[data-view="map"]');
  await check('document.querySelectorAll("#network .vertex").length === 5');
  await choose('mapSearch','odd_tag');
  await check('document.querySelectorAll("[data-block]").length === 1');
  await click('[data-view="compare"]');
  await choose('compareMode','blocks','change');
  await check('document.querySelectorAll(".matrix tbody tr").length === 6');
  await check('document.querySelector(".matrix").innerText.includes("Не записано")');
  await choose('compareMode','edges','change');
  await check('document.querySelectorAll(".matrix tbody tr").length === 7');
  await click('.matrix tbody .link');
  await check('!!document.querySelector("#network .vertex.selected")');
  await click('[data-view="compare"]');
  await click('.matrix th:nth-child(3) button.icon');
  await check('document.getElementById("activeRun").options.length === 2');

  assert.deepEqual(errors, []);
} finally {
  ws.close();
  ff.kill();
}
