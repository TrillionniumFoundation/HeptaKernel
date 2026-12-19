// SPDX-License-Identifier: MIT
(function makeSavedBlockResultAudit(){
 const parseExact=function parseExactIntegerJSON(text) {
  let p=0; const fail=message=>{throw Error(message+" at "+p);};
  const ws=()=>{while(p<text.length && /[\t\r\n ]/.test(text[p])) p++;};
  function value() {
    ws(); const c=text[p];
    if(c==='"') { const begin=p++; while(p<text.length) {if(text[p]==="\\"){p+=2;continue;}if(text[p++]==='"') return JSON.parse(text.slice(begin,p));}fail("unterminated string"); }
    if(c==="{") {p++;ws();const result={};if(text[p]==="}"){p++;return result;}while(true){ws();if(text[p]!=='"')fail("object key");const k=value();if(Object.hasOwn(result,k))fail("duplicate key");ws();if(text[p++]!==":")fail("colon");Object.defineProperty(result,k,{value:value(),enumerable:true,writable:true,configurable:true});ws();const sep=text[p++];if(sep==="}")return result;if(sep!==",")fail("object comma");}}
    if(c==="[") {p++;ws();const result=[];if(text[p]==="]"){p++;return result;}while(true){result.push(value());ws();const sep=text[p++];if(sep==="]")return result;if(sep!==",")fail("array comma");}}
    for(const [word,v] of [["true",true],["false",false],["null",null]])if(text.slice(p,p+word.length)===word){p+=word.length;return v;}
    const m=/^-?(?:0|[1-9][0-9]*)/.exec(text.slice(p));if(!m)fail("integer");p+=m[0].length;if(/[.eE]/.test(text[p]||" "))fail("non-integer number");const n=BigInt(m[0]);return n>=-9007199254740991n&&n<=9007199254740991n?Number(n):n;
  }
  const result=value();ws();if(p!==text.length)fail("trailing input");return result;
};
 const audit=function auditSavedBlockRelations(t,H,parseExact){
 const need=(x,m)=>{if(!x)throw Error(m);};
 const norm=x=>typeof x==="bigint"?x.toString():Array.isArray(x)?x.map(norm):x&&typeof x==="object"?Object.fromEntries(Object.keys(x).sort().map(k=>[k,norm(x[k])])):x;
 const same=(a,b,m)=>need(JSON.stringify(norm(a))===JSON.stringify(norm(b)),m),id=s=>H.identityData(H.utf8Data(s)),triple=x=>({bytes:x.bytes,sha256:x.sha256,git_blob:x.git_blob});
 const pins={old:{bytes:1448290,sha256:"d84b6378c820940f7efb83448beb261a06a8d73d714e2867718bee370a5e7e9a",git_blob:"b708c7d94dc4de790fb8b7c6b77181b6f9b789d8"},new:{bytes:1449511,sha256:"c3b28cada7eabeefe9b39441064987e37681c09dec1a6e912be7923629a0f12e",git_blob:"3936f807a7b4217057fb47cd8006eef3a29215f6"},decoder:{bytes:788972,sha256:"4b409049416e181d5888839ca9366cfc19d19f931ced2682621a8efecd9d53c1",git_blob:"fb1b5a91459a89ff393b1f25ea70b4e4550a2e6a"},execution:{bytes:8985,sha256:"b128695ea9b59de0d07e8ce8ac4e6adcac3537e81a7b2cac75b29f9bcffb9420",git_blob:"cf9fac7904fca5dc6b6f699a2ff9001b709271a6"}};
 for(const k of Object.keys(pins))same(id(t[k]),pins[k],"whole "+k);
 const d=parseExact(t.decoder),old=parseExact(t.old),fresh=parseExact(t.new),exec=JSON.parse(t.execution),index=new Map(d.instructions.map(x=>[x.text_offset,x]));
 const CFG=[];for(const x of d.instructions){const c=x.control;const ts=c.kind==="return"?["return"]:c.kind==="trap"?["#UD"]:["direct_call","conditional_branch"].includes(c.kind)?[c.target,c.fallthrough]:[c.target??c.fallthrough];for(const to of ts)CFG.push({from:x.text_offset,to});}
 const signature=p=>({kind:p.kind,condition:p.condition,...(p.kind==="goto"?{target:p.target,args:p.args}:p.kind==="ret"?{value:p.value}:{}),assigned:p.assigned});
 function one(r,ordinal){
  const rec=exec.attempts[ordinal],actual=ordinal===1?"old":"new";
  same(triple(rec.result),pins[actual],"original result pin");same(r.observer.inputs.checker.git_blob,rec.checker.git_blob,"checker execution join");same(r.observer.inputs.self.git_blob,rec.driver.git_blob,"wrapper execution join");
  need(rec.original_terminal.exit_code===0&&rec.original_terminal.chunk_id===(ordinal===1?"2d796b":"16cc19")&&rec.proof_invocations===1,"distinct original terminal");
  same(triple(rec.stderr),id(""),"empty stderr");same(triple(rec.stdout),id(t[actual+"_stdout"]),"complete stdout");
  const stdout=JSON.parse(t[actual+"_stdout"]);same(stdout.output,pins[actual],"stdout result");need(stdout.complete_postreads_equal&&stdout.target_execution===0,"stdout scope");
  same(r.complete_CFG_edges,CFG,"complete raw CFG");need(r.instruction_count===328&&r.bytes===1998&&r.HIA_blocks===13&&r.CFG_edge_count===339,"whole counts");
  need(r.functions.map(x=>x.name).join(",")==="f39,f38","callee first");need(Object.values(r.scope).every(x=>x===0),"no subject execution");
  for(const role of ["object","source"])same(triple(r.observer.inputs[role]),d.inputs[role],"fixed "+role);
  same(triple(r.observer.inputs.decoder),pins.decoder,"fixed decoder");need(Object.keys(r.observer.inputs).length===5&&Object.values(r.observer.inputs).every(x=>x.complete_postread_equal),"all input readbacks");
  const covered=[],traceSeen=new Set(),stats={blocks:0,paths:0,returns:0,traps:0,gotos:0,trace_rows:0,memory_reads:0,memory_writes:0,flag_reads:0,assignments:0};
  const guards=new Set(),calls=new Set();
  const trace=rows=>{for(const step of rows){need(index.get(step.offset)?.next_offset===step.end,"raw trace boundary");traceSeen.add(step.offset);stats.trace_rows++;stats.memory_reads+=step.memory_reads.length;stats.memory_writes+=step.memory_writes.length;stats.flag_reads+=step.flags_read.length;for(const m of [...step.memory_reads,...step.memory_writes])need(m.width===64&&Number.isSafeInteger(m.address.offset)&&m.address.offset%8===0,"complete qword footprint");for(const f of step.flags_read)need(["CF","ZF"].includes(f.flag)&&f.value&&f.value.k!=="unobserved_flag","no undefined flag read");if(step.checked_count_lemma)guards.add(step.offset);if(step.callee_summary){need(step.offset===71764&&step.callee_summary.target===71924&&step.callee_summary.result.b===32,"callee summary");calls.add(step.offset);}}};
  for(const f of r.functions){
   const cells=f.layout.ranges;need(f.layout.frame_bytes===(f.name==="f39"?800:1376),"frame size");
   for(const c of cells)need(c.low%8===0&&c.high===c.low+8&&c.low>=-f.layout.frame_bytes&&c.high<=0,"frame cell");
   for(let a=0;a<cells.length;a++)for(let b=a+1;b<cells.length;b++)need(cells[a].high<=cells[b].low||cells[b].high<=cells[a].low,"frame nonoverlap");
   same(f.layout.return_address,{low:8,high:16},"return slot");need(f.entry.probe_reads.length===1&&f.entry.probe_reads[0].address.offset===-f.layout.frame_bytes,"probe");
   trace(f.entry.trace);covered.push(...f.entry.trace.map(x=>x.offset));
   for(const b of f.blocks){
    stats.blocks++;covered.push(...b.instruction_offsets);need(b.instruction_offsets.length===b.instruction_count&&b.machine_paths.length===b.source_paths.length&&b.machine_paths.length===b.all_matches.length,"block totals");
    const used=new Set();
    for(let k=0;k<b.machine_paths.length;k++){
     const p=b.machine_paths[k],m=b.all_matches[k];stats.paths++;need(Number.isSafeInteger(m.source_path)&&!used.has(m.source_path),"unique source path");used.add(m.source_path);need(m.all_assignment_values_equal&&m.all_edge_arguments_or_return_equal,"match claims");same(signature(p),signature(b.source_paths[m.source_path]),"stored whole path relation");stats.assignments+=p.assigned.length;trace(p.trace);
     const writes=p.trace.flatMap(x=>x.memory_writes).filter(x=>x.address.region==="output");
     if(p.kind==="ret"){stats.returns++;need(writes.length===1&&writes[0].address.offset===0&&p.value.b<=(f.name==="f39"?32:64),"one normalized result");same(writes[0].value,p.value,"actual saved output value");}
     else{need(writes.length===0,"nonreturn cannot write external output");if(p.kind==="trap")stats.traps++;else{need(p.kind==="goto","path kind");stats.gotos++;}}
    }
   }
  }
  same(covered.sort((a,b)=>a-b),d.instructions.map(x=>x.text_offset),"complete disjoint instruction partition");need(new Set(covered).size===328&&traceSeen.size===328&&stats.blocks===13,"all 328 raw rows/13 blocks");
  same([...guards].sort((a,b)=>a-b),[70962,71467,72251],"three guards");same([...calls],[71764],"one private call");
  need(r.semantic_negative_controls.length===3&&r.semantic_negative_controls.every(x=>x.status==="REFUSED"),"original negative controls");
  need(r.all_source_assignments_and_parallel_edge_values_equal&&r.all_return_values_normalized&&r.all_shift_trap_edges_unreachable_from_typed_function_entry&&!r.undefined_or_forgotten_flags_observed,"reported conditional claims");
  return stats;
 }
 need(exec.attempts.length===3&&exec.attempts[0].original_terminal.chunk_id==="2318cf"&&exec.attempts[0].original_terminal.exit_code===127&&exec.attempts[0].proof_invocations===0,"preserved launch failure");
 same(triple(exec.attempts[0].stderr),id(t.launch_stderr),"whole launcher failure stream");
 const before=one(old,1),after=one(fresh,2);
 const prune=r=>Object.fromEntries(Object.entries(r).filter(([k])=>!["preconditions","complete_activation_memory","observer"].includes(k)));
 same(prune(old),prune(fresh),"all saved proof content unchanged outside contract/observer");same(before,after,"same saved proof metrics");
 need(!Object.hasOwn(old,"complete_activation_memory")&&Object.hasOwn(fresh,"complete_activation_memory"),"separate original contracts");
 const act=fresh.complete_activation_memory;same(act.f38_and_nested_f39.parent_incoming_return,[8,16],"parent return covered");same(act.f38_and_nested_f39.covered_span,[-2192,16],"complete parent/child");same(act.standalone_f39.incoming_return,[8,16],"provider return covered");same(act.standalone_f39.covered_span,[-800,16],"complete provider");
 need(fresh.preconditions.some(x=>x.includes("any byte of complete_activation_memory")&&x.includes("incoming return [8,16)")),"stronger explicit isolation");
 return {schema:"heptakernel.ready-helper-block-saved-result-peer.v1",status:"OLD_AND_NEW_COMPLETE_ORIGINAL_DATA_BOUND",
  inputs:pins,old_metrics:before,new_metrics:after,raw_CFG_edges:339,complete_instruction_partition:328,
  original_terminals:{launch_failure:"2318cf/127",old:"37b2d6/session44892 -> 2d796b/0",new:"16cc19/0"},whole_original_streams_bound:true,
  complete_activation_memory:act,proof_payload_unchanged_except_contract_and_observer:true,
  scope:{proof_function_calls:0,decoder_calls:0,symbolic_transfer_reexecution:0,target_execution:0,guest_execution:0,runtime_memory_admission:false},
  qualification:"Checks complete saved expressions, traces and identities as data; does not regenerate them or observe runtime premises."};
};
 return (t,H)=>audit(t,H,parseExact);
})
