// Standalone benchmark for the local viewer engine, without UI or QEMU.
// Usage: node --expose-gc tests/viewer_bench.mjs [blocks per run]
import { strict as assert } from 'node:assert';
import { readFileSync } from 'node:fs';
import { runInThisContext } from 'node:vm';

const size = Number(process.argv[2] || 65536);
assert.ok(Number.isInteger(size) && size >= 8 && size <= 1048576);
assert.ok(global.gc, 'Use node --expose-gc');

// Load only the trusted source in this checkout, never an imported trace.
const shell = readFileSync(new URL('../viewer/report.html',import.meta.url),'utf8');
const source = shell.split('<script id="engine">')[1].split('</script>')[0];
const {Run,mapMatrix,executionGraph} = runInThisContext(
  '(() => {\n'+source+'\nreturn {Run,mapMatrix,executionGraph};\n})()'
);
function sample(pid) {
  const run = new Run();
  run.start = {exec_map:true,map_edges:true};
  run.exits = [{}];
  for (let b=0; b<size; b++) {
    run.blocks.push({id:b,host_pid:pid,cr3:'0x0',pc:'0x'+(0x401000+b*16).toString(16),visits:20});
    for (let j=1; j<=4; j++)
      run.edges.push({host_pid:pid,src:b,dst:(b+j)%size,visits:b===size-1 ? pid : 5});
  }
  return run;
}
function heap(label) {
  global.gc();
  const {heapUsed,arrayBuffers} = process.memoryUsage();
  console.log(label, ((heapUsed+arrayBuffers)/2**20).toFixed(1), 'MiB JS heap + buffers');
}
const runs = [sample(1),sample(3)];
console.log('Two runs, each with',size,'blocks and',4*size,'directed transitions');
heap('Inputs');
console.time('Compare transitions');
let matrix = mapMatrix(runs,true);
console.timeEnd('Compare transitions');
assert.equal(matrix.rows.length,4*size);
assert.equal(matrix.rows.filter(r => r.different).length,4);
assert.equal(matrix.rows[0].spread,2);
heap('Inputs and comparison');
matrix = null;
heap('After releasing comparison');
console.time('Build graph');
const graph = executionGraph(runs[0]);
console.timeEnd('Build graph');
assert.equal(graph.nodes.length,size);
assert.equal(graph.edgeCount,4*size);
assert.equal(graph.neighbors(graph.nodes[0]).outgoing.length,4);
heap('Inputs and graph');
assert.equal(runs.length,2);
assert.equal(graph.nodes[0].pc,'0x401000');
