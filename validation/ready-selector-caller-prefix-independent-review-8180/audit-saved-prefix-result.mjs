// SPDX-License-Identifier: MIT
// Independent saved-data audit only. Does not import a proof, decoder, or target.
import fs from 'node:fs';
import crypto from 'node:crypto';
import assert from 'node:assert/strict';
const ROOT = '/tmp/heptakernel-8180-caller-prefix-proof-r-01';
const OUT = '/tmp/heptakernel-8180-caller-prefix-independent-l-01';
const pins = {
  checker: ['prove-prefix-relations.mjs',51189,'7908882871a57b43f77e842011f2e569ac57a8ca576e1faad0f4c5c861f075c0','413f5f0252b0c37bcb11cb40bba01771b78c9689'],
  observer: ['observe-prefix-proof-once.mjs',12778,'687b2f0ddb0fbf98c1386d60ebf9195d662ae062b8a1afafd5c3a40f08eed3f8','257360a45081ab54ce749e6f8efa9298fe1f77ab'],
  source: ['inputs/stack-source.hepta',85613,'60b55b74d0330d67d837aba12d56fc651db9f0a47efa36b9615c05b99ebb5bd5','d4de068775008199b30699cd89f756220d5b8f6a'],
  object: ['inputs/stack-object.data',73120,'8f2cc2c0af594f5cbaa94295727ee11fff6535a9dc777e892f02469a4f417469','ee8035b0ebab314f02a2bfa7f262f80721dd24bd'],
  decoder: ['inputs/prefix-decoded-report.json',2384272,'7fb89d677d02624a178820f607ad08762b55994446f87a06f338dbf194a09378','9539d9afa5e2c395fa8d4f2f7863892bdcb3f520'],
  result: ['data-01/prefix-proof-result.json',7703042,'feb1a215d78a3763f034d4bc5fb975accf6aa5716aca9234f368460705aabdf2','21563850f32bf3bbdbd48a79600ffd236bc3a2af'],
};
function identity(b) { return {bytes:b.length,sha256:crypto.createHash('sha256').update(b).digest('hex'),git_blob:crypto.createHash('sha1').update(Buffer.from('blob '+b.length+'\0')).update(b).digest('hex')}; }
function read(path, pin) {
  const fd=fs.openSync(path,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);
  try { const a=fs.fstatSync(fd,{bigint:true}); assert(a.isFile() && a.size <= 8388608n); const b=fs.readFileSync(fd); const z=fs.fstatSync(fd,{bigint:true});
    for(const k of ['dev','ino','size','mtimeNs','ctimeNs']) assert.equal(a[k],z[k]);
    assert.equal(b.length,Number(a.size)); const id=identity(b);
    if(pin) assert.deepEqual(id,{bytes:pin[1],sha256:pin[2],git_blob:pin[3]}); return {bytes:b,identity:id,path};
  } finally {fs.closeSync(fd);}
}
function json(b) { return JSON.parse(b.toString('utf8')); }
function signature(p) {
  const s={kind:p.kind,condition:p.condition,assigned:p.assigned};
  if(p.kind==='goto') Object.assign(s,{target:p.target,args:p.args});
  if(p.kind==='call_boundary') Object.assign(s,{callee:p.callee,args:p.args,source_call:p.source_call});
  return s;
}
function edgeKey(e) {return JSON.stringify([e.prefix,e.from,e.to]);}
function sortedUnique(v) {assert.equal(new Set(v).size,v.length);return [...v].sort();}
const inputs=Object.fromEntries(Object.entries(pins).map(([k,p])=>[k,read(ROOT+'/'+p[0],p)]));
const r=json(inputs.result.bytes),d=json(inputs.decoder.bytes);
assert.equal(r.schema,'heptakernel.ready-selector-caller-prefix-block-relation.v1');
assert.equal(r.status,'CONDITIONAL_FIXED_PREFIX_ENTRY_TO_CALL_REFINEMENT_PASS');
assert.deepEqual([r.instruction_count,r.bytes,r.HIA_blocks,r.CFG_edge_count],[760,4675,12,781]);
assert.equal(r.all_traps_unreachable_claimed,false);assert.equal(r.CALL_or_callee_effects_transferred,false);
assert.equal(r.undefined_or_forgotten_flags_observed,false);
assert(r.preconditions.some(s=>s.includes('[-F,16)')&&s.includes('[-F-2208,16)')));
assert(r.preconditions.some(s=>s.includes('stops before executing each final CALL')));
assert.equal(r.scope.target_execution,0);assert.equal(r.scope.old_decoder_calls,0);
assert.equal(r.scope.compiler_calls,0);assert.equal(r.scope.native_units,0);assert.equal(r.scope.guest_boots,0);
const relations=[];let localPaths=0,assignmentEqualities=0,edgeValueEqualities=0,shiftSites=0;
let instructionCount=0,flagReads=0,terminalCount=0,excludedCount=0,callTerminals=0;
const allTraceEdges=new Set(); const names=['f12','f10','f31'];
assert.deepEqual(r.functions.map(f=>f.name),names);
for(const f of r.functions) {
  const sourceRecords=[];const covered=f.entry.trace.map(t=>t.offset);const blockNames=f.blocks.map(b=>b.name);
  for(const t of f.entry.trace) allTraceEdges.add(edgeKey({prefix:f.name,from:t.offset,to:t.end}));
  for(const b of f.blocks) {
    assert.equal(b.machine_paths.length,b.source_paths.length);assert.equal(b.all_matches.length,b.source_paths.length);
    const seenS=new Set(),seenM=new Set();
    for(const m of b.all_matches) {
      assert(Number.isInteger(m.source_path)&&Number.isInteger(m.machine_path));
      assert(!seenS.has(m.source_path)&&!seenM.has(m.machine_path));seenS.add(m.source_path);seenM.add(m.machine_path);
      const s=b.source_paths[m.source_path],p=b.machine_paths[m.machine_path];assert(s&&p);
      assert.deepEqual(signature(s),signature(p));assert.equal(p.live_frame_invariant_checked,true);
      localPaths++;assignmentEqualities+=s.assigned.length;edgeValueEqualities+=(s.args?.length||0);
      for(const t of p.trace) for(const q of t.flags_read) {assert(Number.isSafeInteger(q.writer));flagReads++;}
    }
    assert.equal(seenS.size,b.source_paths.length);assert.equal(seenM.size,b.machine_paths.length);
    const seenRaw=[...new Set(b.machine_paths.flatMap(p=>p.trace.map(t=>t.offset)))].sort((a,b)=>a-b);
    assert.deepEqual(seenRaw,b.instruction_offsets); covered.push(...seenRaw);
    for(const e of b.all_CFG_edges) allTraceEdges.add(edgeKey({prefix:f.name,...e}));
    for(const op of b.source_operations) if(op.op==='int.shr.checked'||op.op==='int.shl.checked') shiftSites++;
    sourceRecords.push({block:b.name,paths:b.source_paths.length,assignments_compared:b.source_paths.reduce((n,p)=>n+p.assigned.length,0),instructions:seenRaw.length});
  }
  assert.equal(new Set(covered).size,covered.length);
  assert.deepEqual([...covered].sort((a,b)=>a-b),d.instructions.filter(x=>x.prefix===f.name).map(x=>x.text_offset));
  assert.equal(covered.length,f.instruction_count);instructionCount+=covered.length;
  const comp=f.entry_relation,terms=comp.entry_to_boundary_paths;terminalCount+=terms.length;excludedCount+=comp.constant_excluded_paths.length;
  assert.equal(comp.visited_block_states,f.blocks.length);
  for(const t of terms) {
    assert(t.route.length>0&&t.route[0]==='start');assert.equal(new Set(t.route).size,t.route.length);
    assert.deepEqual(t.relations.map(z=>z.block),t.route);assert.equal(t.all_prefix_value_and_condition_relations_equal,true);
    for(let i=0;i<t.relations.length;i++) {
      const q=t.relations[i],b=f.blocks.find(x=>x.name===q.block);assert(b);
      assert(b.all_matches.some(m=>m.source_path===q.source_path&&m.machine_path===q.machine_path));
      assert.deepEqual(Object.keys(q.parameter_bindings).sort(),b.typed_parameters.map(p=>f.name+'.'+b.name+'.'+p.name).sort());
      if(i+1<t.relations.length) assert.equal(b.source_paths[q.source_path].target,t.relations[i+1].block);
    }
    if(t.kind==='call_boundary') {assert.equal(t.callee_target,70373);assert.equal(t.CALL_or_callee_effects_transferred,false);assert.deepEqual(t.source_arguments,t.machine_call_arguments);assert.equal(t.source_arguments.length,3);callTerminals++;}
    else if(t.kind==='outside_prefix_source_interface') {assert.equal(t.later_body_semantics_proved,false);assert.deepEqual(t.source_arguments,t.machine_frame_arguments);}
    else {assert.equal(t.kind,'trap');assert.equal(t.trap,'#UD');}
  }
  for(const q of comp.constant_excluded_paths) assert(q.condition.some(x=>x.k==='const'&&x.v==='0'));
  relations.push({function:f.name,instructions:f.instruction_count,blocks:sourceRecords,entry_states:comp.visited_block_states,terminal_paths:terms.map(t=>({kind:t.kind,route:t.route,target:t.target_source_block??null,source_shift:t.source_shift??null,condition_count:t.condition.length})),excluded_paths:comp.constant_excluded_paths.length});
}
assert.deepEqual(sortedUnique(r.complete_CFG_edges.map(edgeKey)),[...allTraceEdges].sort());
assert.deepEqual(sortedUnique(r.complete_CFG_edges.map(edgeKey)),sortedUnique(d.graph.prefixes.flatMap(p=>p.edges.map(e=>edgeKey({prefix:p.name,...e})))));
assert.deepEqual([instructionCount,shiftSites,flagReads,callTerminals],[760,9,118,3]);
assert.equal(r.flags_read_relations.length,118);
assert.equal(r.semantic_negative_controls.length,3);assert(r.semantic_negative_controls.every(c=>c.status==='REFUSED'&&c.reason.length>0));
const receipt=r.observer.inputs;
for(const [role,actual]of Object.entries(inputs))if(role!=='result') {
  const observed=receipt[role==='observer'?'self':role];assert(observed);
  for(const k of ['bytes','sha256','git_blob'])assert.equal(observed[k],actual.identity[k]);assert.equal(observed.complete_postread_equal,true);
}
assert.equal(Object.keys(receipt).length,10);assert(Object.values(receipt).every(x=>x.complete_postread_equal===true));
assert.equal(r.observer.complete_postreads_equal,true);assert.equal(r.observer.complete_decoded_CFG_edges_joined,true);
assert.equal(r.observer.decoder_original_terminal.chunk_id,'86dba1');assert.equal(r.observer.decoder_original_terminal.exit_code,0);
for(const [role,p]of Object.entries(pins)) {const after=read(ROOT+'/'+p[0],p);assert(after.bytes.equals(inputs[role].bytes));}
const output={schema:'heptakernel.ready-caller-prefix-independent-saved-data-review.v1',status:'COMPLETE_SAVED_RELATIONS_DATA_REVIEW_PASS',inputs:Object.fromEntries(Object.entries(inputs).map(([k,v])=>[k,v.identity])),counts:{functions:3,blocks:12,local_paths:localPaths,assignment_equalities:assignmentEqualities,edge_or_call_value_equalities:edgeValueEqualities,instructions:instructionCount,CFG_edges:allTraceEdges.size,checked_shift_sites:shiftSites,flag_reads:flagReads,entry_terminal_paths:terminalCount,constant_excluded_paths:excludedCount,entry_call_boundaries:callTerminals},relations,complete_input_postreads_equal:true,findings:[],interpretation:'This independent method only reads saved sources, bytes and JSON. It checks the complete saved local signatures and interface/coverage records without invoking the author symbolic transfer or substitution functions. Source-review reasoning remains necessary for the semantic interpretation; retained symbolic trap records may have unsatisfiable conditions.',actions:{author_method_calls:0,decoder_calls:0,compiler_calls:0,target_calls:0,native_calls:0,guest_calls:0}};
const bytes=Buffer.from(JSON.stringify(output,null,2)+'\n');fs.writeFileSync(OUT+'/saved-data-review.json',bytes,{flag:'wx',mode:0o600});assert(fs.readFileSync(OUT+'/saved-data-review.json').equals(bytes));
process.stdout.write(JSON.stringify({status:output.status,output:identity(bytes),counts:output.counts})+'\n');
