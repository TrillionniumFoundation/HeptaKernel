// SPDX-License-Identifier: MIT
// Independent bounded invocation of the reviewed pure-data HIA subset interpreter.
import fs from 'node:fs';
import crypto from 'node:crypto';
import vm from 'node:vm';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
const root = path.dirname(fileURLToPath(import.meta.url));
const implementation = path.join(root, '../ns-time-implementation');
const identity = b => ({bytes:b.length, sha256:crypto.createHash('sha256').update(b).digest('hex'),
  git_blob:crypto.createHash('sha1').update(Buffer.from('blob '+b.length+'\0')).update(b).digest('hex')});
function need(ok, label) { if (!ok) throw Error(label); }
const checkerBytes = fs.readFileSync(path.join(implementation, 'tools/verify_linux_ns_time_pair_source.js'));
const sourceBytes = fs.readFileSync(path.join(root, 'linux_ns_time_pair.hepta.in'));
const recordBytes = fs.readFileSync(path.join(implementation, 'results/source-data-result.json'));
need(JSON.stringify(identity(checkerBytes)) === JSON.stringify({bytes:39816,sha256:'e07eeea96ad92f4b75456bb20eb55e029567b5d608fe002142e699f259fd240f',git_blob:'49116ae80d09b3099676af508f8fa8e1c4194b03'}), 'fixed checker identity');
need(identity(sourceBytes).git_blob === 'e43b9d61a39a7d3c27772270493eeedefb920d49', 'fixed source identity');
need(recordBytes.length === 28021 && identity(recordBytes).git_blob === '11d2327ef2980e623a5a8b36ff5ad043c92c7c67', 'fixed original data report');
const parts = ['1','2a','2b','3a','3b','3c','4a','4b'].map(id => fs.readFileSync(path.join(implementation, 'checker-part-'+id+'.txt'), 'utf8'));
const helper = fs.readFileSync(path.join(implementation, 'hash-helper-expression.txt'), 'utf8').trimEnd();
need(parts[0].split('"use strict";').length === 2, 'unique reviewed assembly insertion');
parts[0] = parts[0].replace('"use strict";', '"use strict";\nconst HASH = '+helper+';\n');
need(Buffer.from(parts.join('\n')).equals(checkerBytes), 'all reviewed parts equal entire frozen checker');
const original = JSON.parse(recordBytes);
need(JSON.stringify(original.checker) === JSON.stringify(identity(checkerBytes)), 'original report checker');
const result = original.result, summary = result.data_cases;
need(original.status === 'PURE_JAVASCRIPT_SOURCE_DATA_PASS' && result.status === 'HIA_SOURCE_INTERPRETATION_AND_INTEGER_ORACLE_PASS', 'original statuses');
need(summary.cases === 37176 && summary.whole_allocation_comparisons === summary.cases && summary.all_parsed_blocks_reached === true, 'original complete case counts');
need(Object.values(summary.result_counts).reduce((a,b)=>a+b,0) === summary.cases && summary.stores === summary.result_counts['0']*16, 'original statuses and store tally');
need(Object.values(summary.case_groups).reduce((a,b)=>a+b,0) === summary.cases, 'original group sum');
need(Object.entries(summary.view_lengths).reduce((a,[n,c])=>a+(Number(n)+64)*c,0) === summary.whole_allocation_bytes_compared, 'original whole allocation extent sum');
need(summary.result_transcript.bytes === summary.whole_allocation_bytes_compared+summary.cases*24, 'original whole transcript extent');
need(result.negative_controls.length === 14 && result.negative_controls.every(r=>r.status==='EXPECTED_REJECTION'), 'fourteen original rejection records');
const factory = vm.runInThisContext(checkerBytes.toString('utf8'), {timeout:5000,filename:'frozen-ns-time-checker.js'});
const checker = factory(), program = checker.parseProgram(sourceBytes.toString('utf8'));
const exports = ['native_linux_ns_to_timespec64','native_linux_ns_to_kernel_old_timeval64'];
need(program.exports.join(',') === exports.join(','), 'actual parsed exports');
const constants = [...program.functions.values()].flatMap(fn=>[...fn.blocks.values()].flatMap(block=>block.operations.filter(op=>op.op==='const')));
need(constants.find(op=>op.output==='sign_mask').attrs.value === '9223372036854775808', 'lossless sign constant');
need(constants.find(op=>op.output==='all_bits').attrs.value === '18446744073709551615', 'lossless complement constant');
function floor(x,d) { const q=x/d; return x%d<0n?q-1n:q; }
function expected(n,operation) {
  const scale=operation===0?1n:1000n, units=1000000000n/scale;
  const total=floor(n,scale), seconds=floor(total,units);
  return [seconds,total-seconds*units];
}
const values=[-(1n<<63n),-(1n<<63n)+1n,-1000000001n,-1000000000n,-1001n,-1000n,-999n,-1n,0n,1n,999n,1000n,1001n,1000000001n,(1n<<63n)-1n];
const lengths=[0,15,16,17,79], base=5, trailer=13;
const blocks={}, opcodes={}, trace=crypto.createHash('sha256');
let cases=0,writes=0,maximumSteps=0,shortViews=0,fullViews=0;
for (const n of values) for (let operation=0;operation<2;operation++) for (const length of lengths) {
  const bytes=Uint8Array.from({length:base+length+trailer},(_,i)=>(i*71+cases*17+201)&255);
  const expectedWhole=bytes.slice();
  if (length>=16) {
    const pair=expected(n,operation), view=new DataView(expectedWhole.buffer);
    view.setBigInt64(base,pair[0],true);view.setBigUint64(base+8,pair[1],true);
  }
  const observed=checker.evaluate(program,exports[operation],BigInt.asUintN(64,n),{bytes,base,length});
  need(observed.status===(length<16?2n:0n), 'independent status');
  need(bytes.every((v,i)=>v===expectedWhole[i]), 'independent complete nonaligned allocation');
  need(observed.privateCalls===1 && observed.writes.length===(length<16?0:16), 'one private call and exact writes');
  if(length<16) shortViews++; else {
    fullViews++;
    const positions=observed.writes.map(r=>r.view_index).sort((a,b)=>a-b);
    need(positions.every((v,i)=>v===i), 'exact output byte set');
  }
  for(const [k,v] of Object.entries(observed.blocks)) blocks[k]=(blocks[k]||0)+v;
  for(const [k,v] of Object.entries(observed.opcodes)) opcodes[k]=(opcodes[k]||0)+v;
  writes+=observed.writes.length; maximumSteps=Math.max(maximumSteps,observed.steps);
  trace.update(n.toString()+':'+operation+':'+length+':').update(bytes);cases++;
}
const allBlocks=[...program.functions.values()].flatMap(fn=>[...fn.blocks.keys()].map(b=>fn.name+'/'+b));
need(allBlocks.length===10 && allBlocks.every(k=>blocks[k]>0), 'all ten actual parsed blocks independently reached');
need(Object.keys(opcodes).length===15, 'all fifteen opcode types reached');
const metadata=checker.expectedMetadata(program), metadataBytes=Buffer.from(metadata.bytes);
const expectedHex=fs.readFileSync(path.join(implementation,'results/expected-metadata.hex'),'utf8').replace(/\s/g,'');
need(metadataBytes.equals(Buffer.from(expectedHex,'hex')) && metadataBytes.equals(Buffer.from(result.expected_metadata.hex,'hex')), 'whole predicted metadata bytes agree');
need(JSON.stringify(identity(metadataBytes))===JSON.stringify(result.expected_metadata.identity), 'independent predicted metadata hash');
need(fs.readFileSync(path.join(implementation,'tools/verify_linux_ns_time_pair_source.js')).equals(checkerBytes) && fs.readFileSync(path.join(root,'linux_ns_time_pair.hepta.in')).equals(sourceBytes) && fs.readFileSync(path.join(implementation,'results/source-data-result.json')).equals(recordBytes), 'whole reviewed inputs unchanged');
const record={schema:'heptakernel.linux-ns-time-pair-independent-interpreter-sample.v1',status:'PASS',
  checker:identity(checkerBytes),source:identity(sourceBytes),author_original_data_report:identity(recordBytes),
  reviewed_parts_equal_whole_checker:true,author_result_arithmetic_relations_verified:true,
  cases,short_views:shortViews,full_views:fullViews,synthetic_view_base:base,trailing_bytes:trailer,lengths,
  stores:writes,maximum_steps_per_case:maximumSteps,block_coverage:blocks,opcode_coverage:opcodes,
  transcript_sha256:trace.digest('hex'),expected_metadata:identity(metadataBytes),
  scope:{actual_restricted_HIA_AST_data_interpretations:cases,author_full_verify_reexecuted:false,
    HIA_compiler_calls:0,C_compiler_calls:0,native_subject_calls:0,guest_calls:0,old_interrupted_tasks_resumed:false}};
fs.writeFileSync(path.join(root,'checker-sample-result.json'),JSON.stringify(record,null,2)+'\n',{flag:'wx',mode:0o600});
console.log(JSON.stringify({status:record.status,cases,all_blocks:allBlocks.length,opcode_types:Object.keys(opcodes).length,expected_metadata:record.expected_metadata,transcript_sha256:record.transcript_sha256}));
