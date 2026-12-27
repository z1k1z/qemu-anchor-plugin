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

// A function only gets the strength supported by its patterns. Hardware
// instructions and equivocal operations stay visible as individual facts.
const groups = groupFindings(signals.rows);
assert.equal(groups.length, 1);
const fns = groups[0].functions;
assert.equal(fns.find(f => f.name === 'test_marker').families[0].best, 'strong');
assert.equal(fns.find(f => f.name === 'simd').families[0].widths[0], 128);
const aes = fns.find(f => f.name === 'hardware').families.find(f => f.algorithm === 'AES');
assert.equal(aes.instructions, 2);
assert.equal(aes.patterns, 0);
assert.match(aes.detail, /SM4/);
assert.equal(aes.rules.length, 2);
const stripped = {...signals.rows[0],symbol:undefined,rip:'0xfffffffffffee003'};
assert.equal(groupFindings([stripped])[0].functions[0].name, '0xfffffffffffee000 … +ff');
assert.equal(groupFindings([stripped,{...stripped, cr3:'0x5000'}]).length, 2);
const graph = executionGraph(load('map.html'));
assert.equal(graph.nodes.length, 6);
assert.equal(graph.edges.length, 7);
assert.equal(graph.edges.reduce((n,e) => n+e.visits,0), 13);
assert.equal(graph.nodes.find(v => v.symbol === 'merge').outgoing[0].visits, 3);
// Count comparisons ignore host PID and use module-relative addresses. A
// filtered, truncated or unrecorded map must not supply a spurious zero.
const mapA = load('map.html'), mapB = load('map.html');
for (const [i,r] of [mapA,mapB].entries()) {
  for (const b of r.blocks) {
    b.module = i ? 'Demo.DLL' : 'demo.dll';
    b.rva = '0x'+(Number(b.pc)-0x401000).toString(16);
    if (i) b.pc = '0x'+(Number(b.pc)+0x200000).toString(16);
    b.host_pid = 200+i;
  }
  for (const e of r.edges) e.host_pid = 200+i;
}
mapB.blocks.find(b => b.symbol === 'merge').visits += 9;
mapB.edges[0].visits += 11;
const counts = mapMatrix([mapA,mapB,run],false);
assert.deepEqual(counts.recorded,[true,true,false]);
assert.equal(counts.rows.length,6);
assert.equal(counts.rows.filter(r => r.different).length,1);
assert.equal(counts.rows[0].spread,9);
assert.equal(counts.rows[0].items[1].symbol,'merge');
const duplicate = {...mapA.blocks[0],host_pid:999,visits:50};
const aggregate = mapMatrix([{...mapA,blocks:[mapA.blocks[0],duplicate]}],false).rows[0].items[0];
assert.equal(aggregate.visits,50+mapA.blocks[0].visits);
assert.equal(aggregate[peakRecord],duplicate);
const arcs = mapMatrix([mapA,mapB],true);
assert.equal(arcs.rows.length,7);
assert.equal(arcs.rows[0].spread,11);
mapB.edges.shift();
mapB.exits[0].map_edges_missed = 1;
const partial = mapMatrix([mapA,mapB],true);
assert.deepEqual(partial.incomplete,[false,true]);
assert.ok(partial.rows.every(r => !r.different));
const restricted = load('map.html');
restricted.start.map_from = '0x401007';
restricted.blocks = restricted.blocks.filter(b => b.pc !== '0x401000');
const scoped = mapMatrix([load('map.html'),restricted],false);
assert.ok(scoped.unknown(scoped.rows.find(r => r.first.pc === '0x401000'),1));
assert.ok(scoped.rows.every(r => !r.different));
const emptyMap = load('map.html');
emptyMap.blocks = [];
const zeroes = mapMatrix([load('map.html'),emptyMap],false);
assert.ok(zeroes.rows.every(r => r.different && !zeroes.unknown(r,1)));
const windowGraph = executionGraph(run);
assert.equal(windowGraph.source,'history');
assert.ok(windowGraph.nodes.length > 0);
const isolated = executionGraph({rows:[{history:[{pc:'0x10'}]},{history:[{pc:'0x20'}]}],
  blocks:[],tails:new Map()});
assert.equal(isolated.edges.length,0);
const together = parseRuns(readFileSync('bundle.html','utf8'));
assert.equal(together.length, 3);
assert.equal(together[0].title,'signals.html');
assert.equal(together[1].rows.length,82);
assert.equal(together[2].blocks.length,6);
assert.ok(together.every(r => r.bad === 0));
const encoded = new TextEncoder().encode('{"event":"run_boundary","name":"два"}\r\n'+readFileSync('run.jsonl','utf8').trim());
const fragments = {name:'file',stream() {
  let off = 0;
  return new ReadableStream({pull(c) {
    if (off >= encoded.length) return c.close();
    c.enqueue(encoded.subarray(off,off+11)); off += 11;
  }});
}};
const [split] = await readFileRuns(fragments,() => false);
assert.equal(split.title,'два');
assert.equal(split.rows.length,run.rows.length);
assert.equal(split.bad,0);
assert.deepEqual(await readFileRuns(fragments,() => true),[]);
const matrix = compareMatrix([signals,parsed,mixed]);
assert.equal(matrix.length,18);
assert.equal(matrix.filter(row => row.different).length,7);
assert.ok(matrix.filter(row => !row.different).every(r => r.items.length === 3));
// With no TID, adjacent samples from different vCPUs are independent.
const byCPU = [{...a,tid:null,vcpu:0},{...b,tid:null,vcpu:1}];
assert.equal([...memoryPairs(run,byCPU,[])].length,0);
assert.deepEqual([...memoryPairs(run,byCPU.map(h => ({...h,tid:17})),[])].map(p => p.name),['','tail']);
const changes = await scanChanges(memoryPairs(run,run.rows,[]));
assert.equal(changes.compared,10);
assert.ok(changes.ranges.some(r => r.pair.h === b && r.start === 4099 && r.length === 1));
assert.ok(changes.ranges.some(r => r.pair.h.hit === 5 && r.start === 4095 && r.length === 2));
assert.equal(changes.availability,0);
assert.deepEqual((await scanChanges(memoryPairs(run,run.rows,[]),{limit:3})).ranges.map(r=>r.order),
  changes.ranges.slice(0,3).map(r=>r.order));
const same = await scanChanges(memoryPairs(run,run.rows,[load('run.html')]));
assert.equal(same.count,0);
assert.equal(same.compared,12);
const holesScan = await scanChanges(memoryPairs(holes,holes.rows,[]));
assert.equal(holesScan.changed,0);
assert.equal(holesScan.availability,4096);
assert.equal(holesScan.ranges[0].start,4096);
assert.equal((await scanChanges(memoryPairs(run,run.rows,[]),{budget:1})).limited,true);
await assert.rejects(scanChanges(memoryPairs(run,run.rows,[]),{cancelled:()=>true}), /остановлен/);
assert.throws(() => unreadable({zero_holes_truncated:true}), /пропусков/);
assert.ok(unreadable({zero_holes_count:1,zero_holes:[{off:2,len:2}],captured_len:4})(3));
const exported = annotations(signals.rows,new Map());
assert.equal(exported.format,'anchor.annotations');
assert.equal(exported.items.length,11);
assert.ok(exported.items[0].comment.includes('CHACHA.QR32'));
const formula = {...a,name:'  =1+1'};
assert.match(csvEvents([formula],new Map([[eventId(formula),'@sum("x")']])),/"'  =1\+1"/);
assert.match(csvEvents([formula],new Map([[eventId(formula),'@sum("x")']])),/"'@sum\(""x""\)"/);
