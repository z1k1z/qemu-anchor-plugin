// The integration test prepends the exact engine emitted by the plugin.
import { strict as assert } from 'node:assert';
import { readFileSync } from 'node:fs';
import { webcrypto } from 'node:crypto';
import { Blob } from 'node:buffer';

if (!globalThis.crypto) globalThis.crypto = webcrypto;
const load = name => parseRun(readFileSync(name, 'utf8'));
const hits = r => r.rows.filter(h => !h.access);
const bad = async (edit, pattern) => {
  const run = load('run.html');
  const [a, b] = hits(run);
  edit(run, a, b);
  await assert.rejects(restore(run, b), pattern);
};
if (process.argv[2] === 'system') {
  const a = load('first.html'), b = load('second.html');
  const h = a.rows[0], k = b.rows[0];
  assert.notEqual(h.rip, k.rip);
  assert.equal(h.module, 'demo.dll');
  assert.equal(h.rva, k.rva);
  assert.equal(pc(h), pc(k));
  assert.equal(pairRuns(a, b).pairs.get(h).other, k);
  assert.deepEqual(pairRuns(a, b).pairs.get(h).changes, []);
  assert.deepEqual((await restore(a, h)).bytes, (await restore(b, k)).bytes);
  k.rva = '0x1100';
  assert.equal(pairRuns(a, b).extra.length, 1);
  assert.equal(pairRuns(a, b).pairs.get(h).other, undefined);
  process.exit(0);
}

const run = load('run.html'), log = load('run.jsonl');
assert.equal(run.bad, 0);
assert.deepEqual(run.rows, log.rows);
assert.equal(run.tails.size, 6);
assert.equal(run.rows.length, 82);
assert.equal(run.source(run.rows.find(h => h.access)), run.rows[0]);
assert.equal(pairRuns(run, log).extra.length, 0);
for (const [h, pair] of pairRuns(run, log).pairs) {
  assert.deepEqual(pair.changes, []);
  assert.equal(pair.other.hit, h.hit);
}
const expected = new Uint8Array(12305).fill(65);
for (const [index, h] of hits(run).entries()) {
  if (index === 1) { expected[4099] = 66; expected[12290] = 67; }
  if (index === 3) expected.fill(65);
  if (index === 4) { expected[4095] = 68; expected[4096] = 69; }
  if (index === 5) for (let i = 0; i < 140; i += 2) expected[i] = 70;
  assert.deepEqual((await restore(run, h)).bytes, expected);
  assert.deepEqual((await restore(run, h.dumps.tail)).bytes, expected.slice(-17));
  await assert.rejects(restore(run, h.dumps.bad), /failed_eval_dumpva/);
}
const [a, b, copy] = hits(run);
assert.equal(run.prev.get(b), a);
assert.equal(copy.dedup_hit, b.hit);
assert.equal(run.parts.get(fileName(b.dump_path)).length, 2);
await bad((r, x) => r.files.delete(fileName(x.dump_path)), /база/);
await bad((r, x, y) => y.base_path = fileName(y.dump_path), /Цикл/);
await bad((r, x, y) => y.changed_ranges[0].len++, /диапазон|длина/);
await bad((r, x, y) => y.changed_ranges[1].off = 3, /диапазон/);
await bad((r, x, y) => y.changed_ranges[0].off = -1, /диапазон/);
await bad((r, x, y) => y.changed_bytes++, /длина/);
await bad((r, x, y) => r.parts.get(fileName(y.dump_path)).pop(), /Неполный/);
await bad((r, x, y) => r.parts.get(fileName(y.dump_path))[0].offset++, /фрагмент/);
await bad((r, x) => r.parts.get(fileName(x.dump_path))[0].data =
          'AAAA' + r.parts.get(fileName(x.dump_path))[0].data.slice(4), /SHA-256/);
await bad((r, x, y) => y.page_map.first_offset = 4096, /карта/);
await bad((r, x, y) => y.captured_len = 2 ** 48, /размер/);
const zero = load('empty-delta.html'), holes = load('holes.html'), multi = load('chunks.html');
assert.equal(hits(zero)[2].dumped_len, 0);
assert.deepEqual((await restore(zero, hits(zero)[2])).bytes, (await restore(zero, hits(zero)[1])).bytes);
const held = await restore(holes, hits(holes)[1]);
assert.ok(held.hole(4096) && !held.hole(4095));
assert.ok((await restore(multi, hits(multi)[0])).hole(4096));
assert.ok(multi.parts.values().next().value.length >= 3);
const manual = load('manual.html'), external = hits(manual)[0];
await assert.rejects(restore(manual, external), /Добавь файл/);
manual.local.set(fileName(external.dump_path), new Blob([readFileSync(external.dump_path)]));
assert.equal(new TextDecoder().decode((await restore(manual, external)).bytes), 'QEMU_ANCHOR_DEMO');
const interrupted = load('early.html');
assert.equal(interrupted.exits.length, 0);
assert.equal((await restore(interrupted, hits(interrupted)[0])).bytes.length, 16);
const first = load('links.html');
assert.equal(first.source(hits(first)[2]), hits(first)[1]);
assert.equal(first.next.get(hits(first)[1]), hits(first)[2]);

const signals = load('signals.html'), parsed = load('signals.jsonl');
assert.equal(signals.bad, 0);
assert.deepEqual(signals.rows, parsed.rows);
assert.equal(signals.findings.length, 11);
assert.equal(signals.byHit.size, 0);
assert.equal(signals.prev.size, 0);
assert.equal(pairRuns(signals, parsed).extra.length, 0);
for (const [h, pair] of pairRuns(signals, parsed).pairs) {
  assert.deepEqual(pair.changes, []);
  assert.equal(pair.other.crypto.rule_id, h.crypto.rule_id);
}
const mixed = load('mixed.html');
assert.equal(mixed.byHit.size, 7);
assert.equal(mixed.findings.length, 11);
for (const h of mixed.byHit.values()) assert.equal(mixed.related.get(h)[0].crypto.rule_id, 'CHACHA.QR32');
const c = structuredClone(signals.rows[0]);
c.crypto.confidence = 'partial';
assert.deepEqual(differences(signals.rows[0], c), ['уверенность']);
for (const patch of [{confidence:'constructor'}, {rule_id:23}, {evidence:[{}]}, {evidence:[]},
                     {evidence:[{rip:c.rip, disas:'test', bytes:'not-hex'}]}]) {
  const x = {...c, crypto:{...c.crypto,...patch}};
  assert.throws(() => new Run().add(x), /событие/);
}
