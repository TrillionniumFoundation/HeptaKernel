// SPDX-License-Identifier: MIT
// New complete fixed f10 caller relation with explicit normal-callee interfaces.
// Source-only module until a separately reviewed observer receives its first-data gate.
// No target entry, CPU emulation, old method import or physical primitive execution.
const U64 = (1n << 64n) - 1n;
const need = (ok, why) => { if (!ok) throw Error(why); };
const clone = x => structuredClone(x);
const key = x => JSON.stringify(x);
const eqx = (a,b) => key(a) === key(b);
const bits = n => n === 0n ? 0 : n.toString(2).length;
const lit = n => { n=BigInt(n); need(n>=0n&&n<=U64,"literal range"); return {k:"const",v:n.toString(),b:bits(n)}; };
const islit = x => x?.k==="const";
const bool = (k,...a) => ({k,a,b:1});
const variable = (name,b) => ({k:"var",name,b});
const ptr = (region,offset=0) => ({k:"ptr",region,offset});
const isptr = x => x?.k==="ptr";
const zero=()=>lit(0),one=()=>lit(1);
function low(x,n) {
  need(!isptr(x)&&[8,32,64].includes(n),"low bits domain");
  if(x.b<=n)return x;
  if(islit(x))return lit(BigInt(x.v)&((1n<<BigInt(n))-1n));
  if(x.k==="set_low8"&&n===8)return x.a[1];
  if(x.k==="low")return low(x.a[0],Math.min(n,x.n));
  if(n===32&&x.k==="add64")return arith("add",32,low(x.a[0],32),low(x.a[1],32));
  return {k:"low",n,a:[x],b:n};
}
function not(x) {
  need(x.b<=1&&!isptr(x),"boolean negation");
  if(islit(x))return lit(BigInt(x.v)===0n?1n:0n);
  return x.k==="not"?x.a[0]:bool("not",x);
}
function cmp(kind,a,b) {
  if(kind==="ne")return not(cmp("eq",a,b));
  need(!isptr(a)&&!isptr(b),"integer compare");
  if(eqx(a,b))return lit(kind==="eq"||kind==="le"?1:0);
  if(islit(a)&&islit(b)){
    const x=BigInt(a.v),y=BigInt(b.v);
    return lit((kind==="eq"?x===y:kind==="ne"?x!==y:kind==="lt"?x<y:x<=y)?1:0);
  }
  if(kind==="eq"||kind==="ne"){
    if(islit(a)&&a.b<=1&&b.b<=1)[a,b]=[b,a];
    if(a.b<=1&&islit(b)&&b.b<=1){
      const yes=BigInt(b.v)===1n;
      return (kind==="eq")===yes?a:not(a);
    }
  }
  return bool(kind,a,b);
}
function band(a,b){
  need(!isptr(a)&&!isptr(b),"and operands");
  if(islit(a)&&islit(b))return lit(BigInt(a.v)&BigInt(b.v));
  // Bit identity: m < 2^n cannot observe bits discarded by low_n.
  if(a.k==="low"&&islit(b)&&BigInt(b.v)<(1n<<BigInt(a.n)))return band(a.a[0],b);
  if(b.k==="low"&&islit(a)&&BigInt(a.v)<(1n<<BigInt(b.n)))return band(a,b.a[0]);
  if((islit(a)&&a.v==="0")||(islit(b)&&b.v==="0"))return zero();
  if(islit(a)&&a.v==="1"&&b.b<=1)return b;
  if(islit(b)&&b.v==="1"&&a.b<=1)return a;
  if(eqx(a,b))return a;
  return {k:a.b<=1&&b.b<=1?"bool_and":"and64",a:[a,b],b:Math.min(a.b,b.b)};
}
function arith(op,n,a,b){
  need([32,64].includes(n)&&!isptr(a)&&!isptr(b),"arithmetic width");
  if(islit(a)&&islit(b)){
    const mask=(1n<<BigInt(n))-1n;
    return lit((op==="add"?BigInt(a.v)+BigInt(b.v):BigInt(a.v)-BigInt(b.v))&mask);
  }
  if(op==="add"&&islit(b)&&b.v==="0")return low(a,n);
  return {k:op+n,a:[a,b],b:n};
}
function shift(op,a,c){
  need(!isptr(a)&&!isptr(c),"shift integers");
  if(islit(c)){
    const n=BigInt(c.v);need(n<64n,"normal shift domain");
    if(n===0n)return a;
    if(islit(a))return lit(op==="shr"?BigInt(a.v)>>n:(BigInt(a.v)<<n)&U64);
  }
  return {k:op+"64",a:[a,c],b:64};
}
function pred(xs,condition){
  need(condition.b<=1&&!isptr(condition),"path condition");
  if(islit(condition))return condition.v==="0"?[zero()]:xs;
  if(xs.some(x=>islit(x)&&x.v==="0"))return xs;
  if(xs.some(x=>eqx(x,not(condition))))return [zero()];
  const m=new Map(xs.map(x=>[key(x),x]));m.set(key(condition),condition);
  return [...m.values()].sort((a,b)=>key(a).localeCompare(key(b)));
}
function have(ps,c){return islit(c)&&c.v==="1"||ps.some(x=>eqx(x,c));}
function parseParams(s){
  if(!s)return [];
  return s.split(",").map(item=>{const m=/^([A-Za-z_]\w*):(u64|u32|bool)$/.exec(item);need(m,"typed parameter "+item);return {name:m[1],type:m[2]};});
}
const params = parseParams;
function sourceFunctions(raw){
 const lines=raw.split("\n"),functions=[];let fn=null,start=0,byte=0;
 for(let line=0;line<lines.length;line++){
  const text=lines[line],m=/^fn (f[0-9]+)\(([^)]*)\) -> \((u64|u32)\) effects\(([^)]*)\) entry\(([^)]*)\)$/.exec(text);
  if(m){need(!fn,"non-nested source function");fn={name:m[1],params:params(m[2]),result:m[3],effects:m[4].split(","),entry:m[5],line:line+1,byte,body:[]};start=line;}
  if(fn)fn.body.push(text);
  if(text==="end"){need(fn,"source function end");fn.raw=lines.slice(start,line+1).join("\n")+"\n";functions.push(fn);fn=null;}
  byte+=Buffer.byteLength(text)+1;
 }
 need(!fn&&functions.length===32&&new Set(functions.map(f=>f.name)).size===32,"complete unique source function inventory");return functions;
}
function bodyData(fn){
 const blocks=[];let block=null;const slots={},types={},order=[];let next=-32;
 function add(v){need(!Object.hasOwn(slots,v.name),"unique source SSA name");slots[v.name]=next;types[v.name]=v.type;order.push({name:v.name,type:v.type,offset:next});next-=16;}
 fn.params.forEach(add);
 for(const line of fn.body.slice(1,-1)){
  let m;
  if((m=/^block ([a-z_]+)\(([^)]*)\)$/.exec(line))){
   need(!block||block.term,"prior source terminator");block={name:m[1],params:params(m[2]),ops:[],term:null};blocks.push(block);
   for(const v of block.params)if(block.name===fn.entry)need(types[v.name]===v.type,"entry source parameter");else add(v);continue;
  }
  need(block&&!block.term,"statement in block");
  if((m=/^  ([A-Za-z_]\w*):(u64|u32|bool) = ([a-z0-9_.]+)\(([^)]*)\)(?: (\{.*\}))?$/.exec(line))){
   const op={name:m[1],type:m[2],op:m[3],args:m[4]?m[4].split(","):[],attributes:m[5]||null,raw:line};add(op);block.ops.push(op);continue;
  }
  if(line==="  _ = x86.fence.mfence()"){block.ops.push({name:null,type:null,op:"x86.fence.mfence",args:[],attributes:null,raw:line});continue;}
  if((m=/^  branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)$/.exec(line))){block.term={kind:"branch",value:m[1],yes:{target:m[2],args:m[3]?m[3].split(","):[]},no:{target:m[4],args:m[5]?m[5].split(","):[]}};continue;}
  if((m=/^  jump (\w+)\(([^)]*)\)$/.exec(line))){block.term={kind:"jump",target:m[1],args:m[2]?m[2].split(","):[]};continue;}
  if((m=/^  ret\((\w+)\)$/.exec(line))){block.term={kind:"ret",value:m[1]};continue;}
  throw Error("unparsed selected function line "+line);
 }
 for(const b of blocks){const live=new Map(b.params.map(v=>[v.name,v.type]));for(const op of b.ops){need(op.args.every(a=>live.has(a)),"block-local source operands");if(op.name)live.set(op.name,op.type);}need(b.term,"source block terminator");
  if(b.term.kind==="ret")need(live.get(b.term.value)===fn.result,"source result type");
  else {if(b.term.kind==="branch")need(live.get(b.term.value)==="bool","source branch type");for(const e of b.term.kind==="branch"?[b.term.yes,b.term.no]:[b.term]){const dst=blocks.find(x=>x.name===e.target);need(dst&&dst.params.length===e.args.length,"source edge arity");e.args.forEach((a,i)=>need(live.get(a)===dst.params[i].type,"source edge type"));}}
 }
 return {...fn,blocks,slots,types,order};
}



function bor(a,b){
 need(!isptr(a)&&!isptr(b),"OR integer operands");
 if(islit(a)&&islit(b))return lit(BigInt(a.v)|BigInt(b.v));
 if(islit(a)&&a.v==="0")return b;if(islit(b)&&b.v==="0")return a;
 if(islit(a)&&a.v==="1"&&b.b<=1||islit(b)&&b.v==="1"&&a.b<=1)return one();
 if(eqx(a,b))return a;
 return {k:a.b<=1&&b.b<=1?"bool_or":"or64",a:[a,b],b:Math.max(a.b,b.b)};
}
function bxor(a,b){
 need(!isptr(a)&&!isptr(b),"XOR integer operands");
 if(islit(a)&&islit(b))return lit(BigInt(a.v)^BigInt(b.v));
 if(islit(a)&&a.v==="0")return b;if(islit(b)&&b.v==="0")return a;
 if(eqx(a,b))return zero();
 return {k:"xor64",a:[a,b],b:Math.max(a.b,b.b)};
}
const WITNESS={f10:{entry:25073,end:27612,frame:1808,scratch:-1808,result:-1296,
 blocks:{start:25179,topology:25669,idlemode:26102,runningmode:26315,checkblock:26696,preempt:26909,compensate:27320,blockpath:27446,invalid:27572}}};
const CALLS=[
 {site:27047,next:27052,callee:"f38",target:70373,block:"preempt",result:"pick",args:["bits","realn","pc"],source_slots:[-960,-928,-880],result_slot:-976,child_complete_span:[-2192,16],translated_complete_span:[-4016,-1808],contract:"EXISTING_FIXED_HELPER_RELATION_WITH_ALL_ITS_PRECONDITIONS"},
 {site:27404,next:27409,callee:"f11",target:18083,block:"compensate",result:"cr",args:["cs","cw","cn","cc","ct"],source_slots:[-1040,-1056,-1072,-1088,-1104],result_slot:-1120,child_complete_span:[-1712,16],translated_complete_span:[-3536,-1808],contract:"EXPLICIT_MATCHED_NORMAL_CALLEE_EVENT_AND_PARENT_PRESERVATION_PREMISE"},
 {site:27530,next:27535,callee:"f12",target:22013,block:"blockpath",result:"xr",args:["xs","xw","xn","xc","xt"],source_slots:[-1136,-1152,-1168,-1184,-1200],result_slot:-1216,child_complete_span:[-4432,16],translated_complete_span:[-6256,-1808],contract:"EXPLICIT_MATCHED_NORMAL_CALLEE_EVENT_AND_PARENT_PRESERVATION_PREMISE"}
];
const widthOf=t=>t==="u64"?64:t==="u32"?32:1;
function blockEnd(name){const w=WITNESS.f10,names=Object.keys(w.blocks),i=names.indexOf(name);need(i>=0,"known complete source block");return i+1<names.length?w.blocks[names[i+1]]:w.end;}
function inProofScope(pc){return Number.isSafeInteger(pc)&&pc>=WITNESS.f10.entry&&pc<WITNESS.f10.end;}
function parseF10Full(source){
 need(typeof source==="string"&&source.length===85613&&/^[\x00-\x7f]*$/.test(source),"complete fixed ASCII source");
 const whole=sourceFunctions(source),original=whole.find(f=>f.name==="f10");need(original,"complete f10 source");const f=bodyData(original);
 need(f.byte===30968&&Buffer.byteLength(f.raw)===2168&&f.entry==="start"&&f.result==="u64"&&eqx(f.effects,["privilege","atomic","read","write","trap"])&&eqx(f.params,["slot","before","count","current","selected","reason"].map(name=>({name,type:"u64"}))),"complete f10 declaration and exact source extent");
 need(eqx(f.blocks.map(b=>b.name),Object.keys(WITNESS.f10.blocks)),"all nine complete source blocks parsed");
 f.variables=f.order;f.slot=Object.fromEntries(f.order.map(v=>[v.name,v]));
 need(f.variables.length===76&&f.slot.pick.offset===-976&&f.slot.cr.offset===-1120&&f.slot.xr.offset===-1216&&f.slot.bad.offset===-1232,"complete 76-cell source slot assignment");
 const calls=[];let statements=0;
 for(const b of f.blocks){
  b.ops=b.ops.map(op=>{
   const x={...op,attrs:op.attributes};statements++;
   need(["const","compare.lt","compare.le","compare.eq","compare.ne","bool.and","bit.and","int.sub.wrap","call"].includes(x.op),"complete fixed f10 operation inventory");
   if(x.op==="const"){
    const m=/^\{"value":([0-9]+)\}$/.exec(x.attrs||"");need(m&&x.args.length===0&&x.type==="u64","exact unsigned decimal constant");
    x.value=BigInt(m[1]).toString();need(BigInt(x.value)<=U64,"u64 constant range");
   }else if(x.op==="call"){
    const m=/^\{"function":"(f[0-9]+)"\}$/.exec(x.attrs||""),c=CALLS.find(c=>c.block===b.name);
    need(m&&c&&m[1]===c.callee&&x.name===c.result&&x.type==="u64"&&eqx(x.args,c.args),"exact source callee, argument order and full-u64 result");
    const callee=whole.find(g=>g.name===c.callee);need(callee&&callee.result==="u64"&&callee.params.length===x.args.length&&callee.params.every(v=>v.type==="u64"),"same whole-source typed callee declaration");
    need(eqx(x.args.map(a=>f.slot[a].offset),c.source_slots)&&f.slot[x.name].offset===c.result_slot,"complete source call slots");
    x.callee=c.callee;x.site=c.site;calls.push({site:c.site,callee:c.callee,block:b.name,result:x.name,args:x.args});
   }else need(x.attrs===null,"no unmodeled operation attribute");
   if(x.op.startsWith("compare."))need(x.type==="bool"&&x.args.length===2&&x.args.every(a=>f.types[a]==="u64"),"typed unsigned comparison");
   if(x.op==="bool.and")need(x.type==="bool"&&x.args.length===2&&x.args.every(a=>f.types[a]==="bool"),"typed boolean conjunction");
   if(["bit.and","int.sub.wrap"].includes(x.op))need(x.type==="u64"&&x.args.length===2&&x.args.every(a=>f.types[a]==="u64"),"typed u64 binary operation");
   return x;
  });
 }
 need(statements===31&&eqx(calls.map(c=>c.site),CALLS.map(c=>c.site)),"31 source assignments and exactly three source call sites");
 need(f.blocks.filter(b=>b.term.kind==="ret").length===3&&f.blocks.every(b=>b.term.kind==="ret"||b.term.kind==="branch"),"six branches and three full-source return blocks");
 return {fun:f,whole,source_calls:calls};
}
function callResult(c,args){
 need(CALLS.some(x=>x.site===c.site&&x.callee===c.callee)&&args.length===c.args.length&&args.every(x=>!isptr(x)&&Number.isInteger(x.b)&&x.b<=64),"typed normal-callee result witness");
 return {k:"normal_call_result",activation:"one arbitrary paired f10 invocation",site:c.site,callee:c.callee,event:"one matched source/machine call event at this site",a:clone(args),b:64};
}
function callValueRecord(c,args,value){
 need(value.k==="normal_call_result"&&value.b===64,"no narrowed callee result");
 return {site:c.site,callee:c.callee,source_result:c.result,args:clone(args),result:clone(value)};
}
function blockPremises(_fun,_block){return [];}
function blockSpec(fun,block){
 const env=Object.fromEntries(block.params.map(v=>[v.name,variable(fun.name+"."+block.name+"."+v.name,widthOf(v.type))]));
 const assigned=[],calls=[];const read=n=>{need(Object.hasOwn(env,n),"defined source value "+n);return env[n];};
 for(const op of block.ops){
  const a=op.args.map(read);let value;
  if(op.op==="const")value=lit(op.value);
  else if(op.op.startsWith("compare."))value=cmp(op.op.slice(8),...a);
  else if(op.op==="bool.and"||op.op==="bit.and")value=band(...a);
  else if(op.op==="int.sub.wrap")value=arith("sub",64,...a);
  else if(op.op==="call"){
   const c=CALLS.find(c=>c.site===op.site);need(c&&c.block===block.name&&c.callee===op.callee,"source call witness scope");
   value=callResult(c,a);calls.push(callValueRecord(c,a,value));
  }else throw Error("unmodeled complete f10 source operation "+op.op);
  need(!isptr(value)&&value.b<=widthOf(op.type),"source result width");env[op.name]=value;
  assigned.push({name:op.name,offset:fun.slot[op.name].offset,value});
 }
 const common={assigned:clone(assigned),calls:clone(calls)},t=block.term;
 if(t.kind==="ret")return {paths:[{kind:"ret",value:read(t.value),condition:[],...common}]};
 need(t.kind==="branch","complete f10 branch or return");
 const c=read(t.value),edge=(e,p)=>({kind:"goto",target:e.target,args:e.args.map(read),condition:pred([],p),...clone(common)});
 return {paths:[edge(t.yes,c),edge(t.no,not(c))]};
}
function bindCalleeEvidence(parsed,helper,callInterface){
 need(helper.schema==="heptakernel.ready-helper-machine-block-relation.v1"&&helper.status==="CONDITIONAL_FIXED_FRAGMENT_BLOCK_REFINEMENT_PASS"&&helper.instruction_count===328&&helper.bytes===1998&&helper.HIA_blocks===13&&helper.CFG_edge_count===339,"fixed completed helper relation inventory");
 need(helper.all_source_assignments_and_parallel_edge_values_equal===true&&helper.all_return_values_normalized===true&&helper.all_shift_trap_edges_unreachable_from_typed_function_entry===true&&helper.undefined_or_forgotten_flags_observed===false,"exact helper relation properties");
 need(helper.observer?.all_inputs_and_instruction_bytes_bound===true&&helper.observer.complete_postreads_equal===true&&helper.observer.inputs.source.git_blob==="d4de068775008199b30699cd89f756220d5b8f6a"&&helper.observer.inputs.object.git_blob==="ee8035b0ebab314f02a2bfa7f262f80721dd24bd"&&helper.observer.inputs.checker.git_blob==="d97d78b9836e50188774209b9b6ef3957c18847e","same helper object/source and final complete-activation contract");
 const helperRows=[];
 for(const name of ["f38","f39"]){
  const h=helper.functions.find(f=>f.name===name),source=bodyData(parsed.whole.find(f=>f.name===name));need(h&&source,"complete helper source and saved relation");
  need(h.blocks.length===source.blocks.length&&h.all_returns_normalized_bits===(name==="f38"?64:32),"helper blocks and normalized result width");
  for(let i=0;i<source.blocks.length;i++){
   const b=source.blocks[i],p=h.blocks[i];
   need(p.name===b.name&&eqx(p.typed_parameters,b.params.map(v=>({...v,slot:source.slots[v.name]})))&&eqx(p.source_terminator,b.term),"same helper parameters, slots and terminator");
   const ops=b.ops.map(o=>{const x={name:o.name,type:o.type,op:o.op,args:o.args,attrs:o.attributes};if(o.op==="const"){const m=/^\{"value":([0-9]+)\}$/.exec(o.attributes||"");need(m,"helper decimal constant");x.value=BigInt(m[1]).toString();}return x;});
   need(eqx(ops,p.source_operations),"all complete helper source operations equal saved proof");
  }
  helperRows.push({name,source_byte:source.byte,source_bytes:Buffer.byteLength(source.raw),entry:h.entry.entry,blocks:source.blocks.map(b=>b.name),normalized_output_bits:h.all_returns_normalized_bits});
 }
 const choose=helper.functions.find(f=>f.name==="f38"),fls=helper.functions.find(f=>f.name==="f39");
 need(choose.entry.entry===70373&&choose.entry.frame_bytes===1376&&choose.trap_unreachability.status==="ENTRY_INTERVALS_EXCLUDE_BOTH_F38_SHIFT_TRAPS"&&fls.entry.entry===71924&&fls.loop_lemma.maximum_advances===64,"helper entry and termination premises");
 need(eqx(helper.complete_activation_memory.f38_and_nested_f39.covered_span,[-2192,16])&&eqx(helper.complete_activation_memory.standalone_f39.covered_span,[-800,16]),"helper complete activation includes read-only control cells");
 need(callInterface.schema==="heptakernel.ready-f10-three-call-data-interface.v1"&&callInterface.status==="FIXED_SOURCE_AND_SAVED_CALL_INTERFACE_DATA_JOIN_PASS"&&callInterface.selected_instructions===51&&callInterface.selected_bytes===327,"same completed local call-interface observation");
 need(eqx(callInterface.geometry.parent_complete_activation,[-1808,16])&&callInterface.geometry.callee_entry_SP===-1816&&callInterface.geometry.callee_BP_after_normal_push_RBP===-1824&&callInterface.geometry.result_qword_offset_in_child_coordinates===528,"saved data call geometry");
 need(eqx(callInterface.source_function.derived_slots,parsed.fun.variables)&&callInterface.source_function.identity.git_blob==="387f0dac2588676c318e9761d266f2eb48bfa1ca","saved call-interface source and all 76 slots");
 need(callInterface.selected_windows.length===3,"three complete saved interface windows");
 for(const c of CALLS){
  const v=callInterface.selected_windows.find(x=>x.callee===c.callee),b=parsed.fun.blocks.find(x=>x.name===c.block),op=b.ops.find(x=>x.op==="call");
  need(v&&v.source_block===c.block&&v.source_call===op.raw&&v.call.offset===c.site&&v.call.target===c.target&&v.call.normal_continuation===c.next,"saved interface exact source and direct-call target");
  need(v.setup.RDI_relative_to_P===-1808&&v.setup.RSI_relative_to_P===-1296&&v.setup.preCALL_RBP==="P"&&v.setup.preCALL_RSP==="P-1808","saved full-width call setup");
  need(eqx(v.argument_copies.map(x=>({name:x.source_name,slot:x.source_slot,cell:x.argument_vector_qword,bytes:x.bytes_copied,stride:x.stride_bytes})),c.args.map((name,j)=>({name,slot:c.source_slots[j],cell:[-1808+j*16,-1800+j*16],bytes:8,stride:16}))),"all saved source-to-argument qword copies");
  need(eqx(v.result_reload.source_qword,[-1296,-1288])&&v.result_reload.destination_source_variable===c.result&&eqx(v.result_reload.destination_qword,[c.result_slot,c.result_slot+8])&&v.result_reload.bytes===8&&eqx(v.result_reload.range_not_narrowed,["0",U64.toString()]),"saved complete u64 result reload");
 }
 return {helper_relation:{git_blob:"3936f807a7b4217057fb47cd8006eef3a29215f6",source_functions:helperRows,complete_activation:helper.complete_activation_memory,all_original_preconditions:clone(helper.preconditions),full_u64_output_is_not_narrowed:true,normal_return_contract_adopted_only_under_all_original_premises:true},
  call_interface:{git_blob:"f51e127a110f980abeb05691dde0e866ef9564ed",selected_instructions:51,selected_bytes:327,geometry:clone(callInterface.geometry),earlier_value_gap_addressed_by_this_new_local_relation:true},
  atomic_callees:{names:["f11","f12"],status:"EXPLICIT_CONDITIONAL_NORMAL_EVENT_INTERFACE_ONLY",same_source_and_machine_event_required:true,whole_u64_return_witness:true,normal_return_and_private_parent_preservation_assumed:true,enclosing_arguments_output_and_immutable_code_preservation_assumed:true,callee_behavior_or_return_codes_proved_here:false,atomic_or_fence_effects_proved_here:false},
  authority:"The companion observer must bind complete original helper and interface reports, their actual successful original terminal/API records, whole source/object and complete streams. This function does not execute or reprove either prior method."};
}

function registerName(name){need(["rax","rcx","rdx","rdi","rsi","rbp","rsp"].includes(name),"fragment register "+name);return name;}
function memkey(p){need(isptr(p)&&Number.isSafeInteger(p.offset)&&p.offset%8===0,"exact nonoverlapping qword cell offset");return p.region+":"+p.offset;}
function stateFor(fun,block=null){
  const w=WITNESS[fun.name],s={regs:{rbp:ptr("frame",0),rsp:ptr("frame",-w.frame)},mem:{},condition:block?blockPremises(fun,block):[],assigned:[],calls:[],writes:[],trace:[],flags:{CF:null,ZF:null},flag_writers:{CF:null,ZF:null},guard_lemmas:[],left:false,returned:false};
  s.mem["frame:-8"]=ptr("output",0);s.mem["frame:0"]=ptr("caller_bp",0);s.mem["frame:8"]=ptr("return_ip",0);
  if(block)for(const v of block.params)s.mem["frame:"+fun.slot[v.name].offset]=variable(fun.name+"."+block.name+"."+v.name,widthOf(v.type));
  return s;
}
function getreg(s,op){
  need(op.kind==="reg","register operand");const name=registerName(op.name),x=s.regs[name]??{k:"unknown_reg",name,b:64};
  need([8,32,64].includes(op.width),"register width");if(op.width===64)return x;
  need(!isptr(x),"partial pointer register");return low(x,op.width);
}
function putreg(s,op,value,effect){
  need(op.kind==="reg","register destination");const name=registerName(op.name);
  if(op.width===64)s.regs[name]=value;
  else {
    need(!isptr(value),"nonpointer partial register");
    if(op.width===32)s.regs[name]=low(value,32);
    else {need(op.width===8,"partial register width");const previous=s.regs[name]??{k:"unknown_reg",name,b:64};need(!isptr(previous),"byte write to pointer");s.regs[name]={k:"set_low8",a:[previous,low(value,8)],b:64};}
  }
  effect.register_writes.push({register:name,operand_width:op.width,value:s.regs[name]});
}
function address(s,operand){
  need(operand.kind==="mem"&&!operand.index&&(operand.scale===undefined||operand.scale===1),"unindexed memory form");
  need(operand.address_width===64&&Number.isSafeInteger(operand.displacement),"64-bit exact address");
  const base=s.regs[registerName(operand.base)];need(isptr(base),"known memory base");const offset=base.offset+operand.displacement;need(Number.isSafeInteger(offset),"address offset range");return ptr(base.region,offset);
}
function readop(s,operand,effect){
  if(operand.kind==="reg")return getreg(s,operand);
  if(operand.kind==="imm"){need(typeof operand.value==="string"&&/^-?[0-9]+$/.test(operand.value),"integer immediate text");return lit(BigInt(operand.value)&U64);}
  need(operand.kind==="mem"&&operand.width===64,"qword memory read");
  const p=address(s,operand),k=memkey(p);need(Object.hasOwn(s.mem,k),"initialized exact qword read "+k);
  effect.memory_reads.push({address:p,width:64,value:s.mem[k]});return s.mem[k];
}
function writeop(s,operand,value,effect,fun,block,phase){
  if(operand.kind==="reg"){putreg(s,operand,value,effect);return;}
  need(operand.kind==="mem"&&operand.width===64,"qword memory store");const p=address(s,operand),w=WITNESS[fun.name];
  need(p.region==="frame"&&p.offset>=-w.frame&&p.offset<=-16 || p.region==="output"&&p.offset===0 || phase==="prologue"&&p.region==="frame"&&p.offset===-8,"allowed memory store");
  if(p.region==="output")need(!isptr(value),"integer return output");
  s.mem[memkey(p)]=value;s.writes.push({address:p,width:64});effect.memory_writes.push({address:p,width:64,value});
  if(block&&p.region==="frame"){const local=block.ops.find(x=>fun.slot[x.name].offset===p.offset);if(local)s.assigned.push({name:local.name,offset:p.offset,value});}
}
function requiredFlag(s,name,effect){const f=s.flags[name];need(f&&f.k!=="unobserved_flag","defined observed flag "+name);need(Number.isSafeInteger(s.flag_writers[name]),"defined flag origin");effect.flags_read.push({flag:name,value:f,writer:s.flag_writers[name]});return f;}
function condition(s,cc,effect){
  if(cc==="b")return requiredFlag(s,"CF",effect);
  if(cc==="be")return not(band(not(requiredFlag(s,"CF",effect)),not(requiredFlag(s,"ZF",effect))));
  if(cc==="e")return requiredFlag(s,"ZF",effect);
  if(cc==="ne")return not(requiredFlag(s,"ZF",effect));
  throw Error("unsupported condition "+cc);
}
function flags(s,cf,zf,offset,effect){s.flags={CF:cf,ZF:zf};s.flag_writers={CF:offset,ZF:offset};effect.flags_written={CF:cf,ZF:zf,other_flags:"Not observed in this fragment; no preservation claim."};effect.flags_source=offset;}


function normalCalleeStep(s,ins,fun,block,e){
 const w=WITNESS[fun.name],c=CALLS.find(c=>c.site===ins.offset);
 need(c&&block?.name===c.block&&ins.target===c.target&&ins.end===c.next,"exact call site and whole-source callee entry");
 liveBlockInvariant(s,fun);
 need(eqx(s.regs.rdi,ptr("frame",w.scratch))&&eqx(s.regs.rsi,ptr("frame",w.result)),"actual RDI/RSI vector and result pointers");
 const payload=[],ce={register_writes:[],memory_reads:[],memory_writes:[],flags_read:[]};
 for(let j=0;j<c.args.length;j++){
  const cell=ptr("frame",w.scratch+16*j),k=memkey(cell),sourceCell=ptr("frame",fun.slot[c.args[j]].offset);
  need(Object.hasOwn(s.mem,k)&&Object.hasOwn(s.mem,memkey(sourceCell)),"initialized complete argument payload and source cells");
  const value=s.mem[k];need(!isptr(value)&&value.b<=64&&eqx(value,s.mem[memkey(sourceCell)]),"full source value reaches actual callee argument qword");
  ce.memory_reads.push({address:cell,width:64,value,origin:"callee argument payload under its normal interface"});
  payload.push(value);
 }
 const result=callResult(c,payload),memoryBefore=clone(s.mem),rsp=clone(s.regs.rsp),rbp=clone(s.regs.rbp);
 const childBP=-w.frame-16,translated=c.child_complete_span.map(x=>x+childBP);
 need(eqx(translated,c.translated_complete_span)&&translated[1]===-w.frame,"complete child activation translation");
 const sourceCall=callValueRecord(c,payload,result);s.calls.push(sourceCall);
 // The CALL encoding writes only its return qword. The normal callee summary
 // separately supplies the result cell and restores control; it is not a
 // direct execution or instruction-by-instruction model of that callee.
 const returnCell=ptr("frame",-w.frame-8);memkey(returnCell);
 e.memory_writes.push({address:returnCell,width:64,value:ptr("code",ins.end),origin:"near CALL return address at uniform code bias"});
 writeop(s,{kind:"mem",base:"rsi",index:null,scale:1,address_width:64,displacement:0,width:64},result,ce,fun,block,"body");
 need(ce.memory_writes.length===1&&eqx(ce.memory_writes[0].address,ptr("frame",w.result)),"one complete contract result qword");
 s.writes.at(-1).origin="conditional normal callee result";
 for(const [k,v]of Object.entries(memoryBefore))if(k!=="frame:"+w.result)need(eqx(s.mem[k],v),"modeled parent cells unchanged by the stated preservation contract");
 for(const name of ["rax","rcx","rdx","rdi","rsi"])delete s.regs[name];
 s.flags={CF:null,ZF:null};s.flag_writers={CF:null,ZF:null};
 e.register_forget={registers:["rax","rcx","rdx","rdi","rsi"],all_other_unmodeled_GPRs:"No preservation claim.",reason:"Normal callee summaries do not preserve these modeled GPRs."};
 e.flags_forget={CF:true,PF:true,AF:true,ZF:true,SF:true,OF:true,reason:"All arithmetic flags are unconstrained across normal callee return. A later CF/ZF read requires a fresh modeled writer."};
 need(eqx(s.regs.rbp,rbp)&&eqx(s.regs.rsp,rsp),"conditional normal return restores exact parent RBP/RSP");
 liveBlockInvariant(s,fun);
 e.normal_callee_contract={...sourceCall,source_operation:"call",direct_target:c.target,normal_continuation:c.next,contract_kind:c.contract,
  argument_payload_reads:ce.memory_reads,argument_payload_bytes:c.args.length*8,argument_stride:16,padding_read_or_initialized_claimed:false,
  result_write:ce.memory_writes[0],whole_u64_result:true,no_upper_bit_zeroing_or_return_code_assumed:true,
  before:{RBP:rbp,RSP:rsp,RDI:ptr("frame",w.scratch),RSI:ptr("frame",w.result)},
  normal_after:{RBP:clone(s.regs.rbp),RSP:clone(s.regs.rsp),continuation:c.next,result:clone(result)},
  control_geometry:{coordinates:"relative to live f10 RBP",CALL_return:[-1816,-1808],callee_saved_parent_BP:[-1824,-1816],callee_BP:-1824,child_complete_span:translated,parent_complete_span:[-1808,16]},
  parent_preservation:{complete_activation:[-1808,16],exception_result_qword:[-1296,-1288],saved_output_pointer:[-8,0],saved_BP:[0,8],incoming_return:[8,16],all_other_parent_bytes_preserved:"Required normal-callee contract, not inferred from this abstract map."},
  enclosing_region_preservation:{caller_argument_payloads:true,caller_external_output_qword:true,immutable_code:true,allowed_modified_regions:"Only the contracted child activation, designated callee result qword, and any separately paired shared-target event may change. Every other enclosing region is preserved by an explicit callee frame-condition premise; nonalias geometry alone does not prove this."},
  atomic_shared_target:c.callee==="f38"?null:{address:clone(payload[0]),bytes:8,physical_isolation_from_entire_live_parent_and_external_regions_required:true,event_and_effects:"Paired source/machine normal event is assumed; atomicity, permissions, fence effects and a later memory value are not proved here."},
  nonreturning_or_faulting_callee_execution:"Outside this normal-return conditional theorem; no totality is asserted for f11/f12.",
  child_instructions_or_physical_effects_executed:false};
}
function abstractInstruction(s,ins,fun,block,phase="body"){
 const w=WITNESS[fun.name],e={offset:ins.offset,end:ins.end,op:ins.op,condition:clone(s.condition),register_writes:[],memory_reads:[],memory_writes:[],flags_read:[]};
 const R=o=>readop(s,o,e),W=(o,v)=>writeop(s,o,v,e,fun,block,phase);let control=null;
 if(ins.op==="mov"||ins.op==="movzx"){
  let v=R(ins.src);
  if(ins.op==="movzx"){need(ins.src.kind==="reg"&&ins.src.width===8&&ins.dst.kind==="reg"&&ins.dst.width===32,"movzx exact byte-to-dword");v=low(v,8);}
  W(ins.dst,v);
 }else if(ins.op==="lea"){
  need(ins.dst.kind==="reg"&&ins.dst.width===64,"lea qword destination");W(ins.dst,address(s,ins.src));
 }else if(ins.op==="and"||ins.op==="sub"){
  need(ins.dst.kind==="reg"&&ins.dst.width===64,"64-bit f10 ALU");const a=R(ins.dst),b=R(ins.src);let v;
  if(isptr(a)){
   need(ins.op==="sub"&&ins.dst.name==="rsp"&&islit(b)&&phase==="prologue"&&BigInt(b.v)===BigInt(w.frame),"only stack allocation pointer arithmetic");
   v=ptr(a.region,a.offset-Number(b.v));flags(s,{k:"unobserved_flag",name:"allocation_CF",b:1},{k:"unobserved_flag",name:"allocation_ZF",b:1},ins.offset,e);
  }else{v=ins.op==="and"?band(a,b):arith("sub",64,a,b);flags(s,ins.op==="and"?zero():cmp("lt",a,b),cmp("eq",v,zero()),ins.offset,e);}
  W(ins.dst,v);
 }else if(ins.op==="cmp"||ins.op==="test"){
  need(ins.dst.width===64,"complete f10 comparisons use qwords");
  const a=R(ins.dst),b=R(ins.src);flags(s,ins.op==="cmp"?cmp("lt",a,b):zero(),cmp("eq",ins.op==="cmp"?a:band(a,b),ins.op==="cmp"?b:zero()),ins.offset,e);
 }else if(ins.op==="setcc"){
  need(ins.dst.kind==="reg"&&ins.dst.width===8,"byte SETcc");let c=condition(s,ins.cc,e);
  if(ins.cc==="be"){const cf=s.flags.CF,zf=s.flags.ZF;if(cf?.k==="lt"&&zf?.k==="eq"&&eqx(cf.a,zf.a))c=cmp("le",...cf.a);}
  W(ins.dst,c);
 }else if(ins.op==="push"){
  need(phase==="prologue"&&ins.src.kind==="reg"&&ins.src.name==="rbp"&&ins.src.width===64,"sole saved BP push");
  const before=s.regs.rsp;need(isptr(before)&&before.region==="frame"&&before.offset===8,"entry SP");
  const value=R(ins.src);s.regs.rsp=ptr("frame",0);s.mem["frame:0"]=value;
  e.register_writes.push({register:"rsp",operand_width:64,value:s.regs.rsp});e.memory_writes.push({address:ptr("frame",0),width:64,value});
 }else if(ins.op==="jcc")control={kind:"conditional",condition:condition(s,ins.cc,e),yes:ins.target,no:ins.end};
 else if(ins.op==="jmp")control={kind:"jump",target:ins.target};
 else if(ins.op==="call"){need(phase==="body","no prologue CALL");normalCalleeStep(s,ins,fun,block,e);}
 else if(ins.op==="leave"){
  need(!s.left&&eqx(s.regs.rbp,ptr("frame",0))&&eqx(s.regs.rsp,ptr("frame",-w.frame)),"balanced frame before LEAVE");
  need(eqx(s.mem["frame:0"],ptr("caller_bp",0)),"saved BP preserved");
  s.regs.rsp=ptr("frame",8);s.regs.rbp=ptr("caller_bp",0);s.left=true;
  e.memory_reads.push({address:ptr("frame",0),width:64,value:s.mem["frame:0"]});e.register_writes.push({register:"rbp",operand_width:64,value:s.regs.rbp},{register:"rsp",operand_width:64,value:s.regs.rsp});
 }else if(ins.op==="ret"){
  need(s.left&&!s.returned&&eqx(s.regs.rsp,ptr("frame",8))&&eqx(s.mem["frame:8"],ptr("return_ip",0)),"RET consumes unchanged original return address");
  need(Object.hasOwn(s.mem,"output:0"),"return value written");s.regs.rsp=ptr("frame",16);s.returned=true;
  e.memory_reads.push({address:ptr("frame",8),width:64,value:s.mem["frame:8"]});e.register_writes.push({register:"rsp",operand_width:64,value:s.regs.rsp});control={kind:"ret",value:s.mem["output:0"]};
 }else throw Error("unmodeled complete f10 instruction "+ins.op);
 for(const access of [...e.memory_reads,...e.memory_writes]){need(access.width===64,"qword footprint width");memkey(access.address);}
 s.trace.push(e);return control;
}

function liveBlockInvariant(s,fun){
  const w=WITNESS[fun.name];
  need(!s.left&&!s.returned&&eqx(s.regs.rbp,ptr("frame",0))&&eqx(s.regs.rsp,ptr("frame",-w.frame)),"live block frame registers preserved");
  need(eqx(s.mem["frame:-8"],ptr("output",0))&&eqx(s.mem["frame:0"],ptr("caller_bp",0))&&eqx(s.mem["frame:8"],ptr("return_ip",0)),"live block output and saved-control cells preserved");
  need(s.writes.every(x=>x.address.region!=="output"),"no result write before a return path");
}



function blockMachine(fun,block,index){
 const w=WITNESS[fun.name],start=w.blocks[block.name],end=blockEnd(block.name),boundary=new Map(Object.entries(w.blocks).map(([name,at])=>[at,name]));
 const queue=[{pc:start,state:stateFor(fun,block),visited:[]}],paths=[],edges=[];let steps=0;
 while(queue.length){
  const item=queue.pop();let {pc,state:s,visited}=item;
  for(;;){
   need(++steps<2400,"finite within-block symbolic traversal");
   if(visited.length&&boundary.has(pc)){
    liveBlockInvariant(s,fun);
    const target=boundary.get(pc),dst=fun.blocks.find(x=>x.name===target);need(dst,"complete source successor");
    const args=dst.params.map(v=>{const x=s.mem["frame:"+fun.slot[v.name].offset];need(x&&!isptr(x),"initialized outgoing block value");return x;});
    paths.push({kind:"goto",target,args,condition:s.condition,assigned:s.assigned,calls:s.calls,trace:s.trace,writes:s.writes});break;
   }
   need(pc>=start&&pc<end&&!visited.includes(pc),"only acyclic within-block instruction paths");
   const ins=index.get(pc);need(ins&&ins.end<=end,"whole instruction in selected complete HIA block");
   visited=[...visited,pc];const control=abstractInstruction(s,ins,fun,block);
   if(control?.kind==="conditional"){
    for(const [target,c]of[[control.yes,control.condition],[control.no,not(control.condition)]]){
     const branch=clone(s);branch.condition=pred(branch.condition,c);
     edges.push({from:pc,to:target,condition:c,path_condition:branch.condition});queue.push({pc:target,state:branch,visited});
    }break;
   }
   if(control?.kind==="jump"){edges.push({from:pc,to:control.target,condition:one(),path_condition:s.condition});pc=control.target;continue;}
   if(control?.kind==="ret"){
    need(eqx(s.regs.rbp,ptr("caller_bp",0))&&eqx(s.regs.rsp,ptr("frame",16)),"complete return frame/register relation");
    need(s.writes.filter(x=>x.address.region==="output").length===1&&eqx(s.mem["frame:-8"],ptr("output",0)),"single qword external result write and stable output pointer");
    paths.push({kind:"ret",value:control.value,condition:s.condition,assigned:s.assigned,calls:s.calls,trace:s.trace,writes:s.writes});break;
   }
   need(control===null,"no unmodeled terminal or effect boundary");
   if(ins.op==="call")edges.push({from:pc,to:"callee:"+ins.target,condition:one(),path_condition:s.condition,normal_contract:CALLS.find(c=>c.site===pc).contract});
   edges.push({from:pc,to:ins.end,condition:one(),path_condition:s.condition});pc=ins.end;
  }
 }
 const spec=blockSpec(fun,block),used=new Set(),matches=[];
 for(let i=0;i<paths.length;i++){
  const p=paths[i],at=spec.paths.findIndex((expected,j)=>!used.has(j)&&eqx(pathSignature(p),pathSignature(expected)));
  need(at>=0,"whole symbolic path, every assignment and every call interface equal for "+fun.name+"."+block.name+" "+JSON.stringify(pathSignature(p)));
  used.add(at);matches.push({machine_path:i,source_path:at,kind:p.kind,condition:p.condition,all_assignment_values_equal:true,all_calls_and_full_u64_results_equal:true,all_edge_arguments_or_return_values_equal:true});
 }
 need(used.size===spec.paths.length&&paths.length===spec.paths.length,"no omitted source or architectural path");
 const covered=[...new Set(paths.flatMap(p=>p.trace.map(x=>x.offset)))].sort((a,b)=>a-b),expected=[...index.values()].filter(i=>i.offset>=start&&i.offset<end).map(i=>i.offset);
 need(eqx(covered,expected),"all complete block instruction bytes covered");
 return {name:block.name,start,end,typed_parameters:block.params.map(v=>({...v,slot:fun.slot[v.name].offset})),source_operations:block.ops,source_terminator:block.term,source_paths:spec.paths,machine_paths:paths,all_matches:matches,all_CFG_edges:edges,instruction_offsets:covered,instruction_count:covered.length};
}

function prologue(fun,index){
  const w=WITNESS[fun.name],s=stateFor(fun);s.regs={rbp:ptr("caller_bp",0),rsp:ptr("frame",8),rdi:ptr("arguments",0),rsi:ptr("output",0)};
  delete s.mem["frame:-8"];delete s.mem["frame:0"];
  s.mem["frame:"+(-w.frame)]={k:"arbitrary_accessible_stack_qword",b:64};
  fun.params.forEach((v,i)=>s.mem["arguments:"+(i*16)]=variable(fun.name+".start."+v.name,widthOf(v.type)));
  let pc=w.entry,steps=0;
  while(pc<w.blocks.start){const ins=index.get(pc);need(ins&&ins.end<=w.blocks.start&&++steps<32,"prologue instruction extent");need(abstractInstruction(s,ins,fun,null,"prologue")===null,"straight prologue");pc=ins.end;}
  need(pc===w.blocks.start&&eqx(s.regs.rbp,ptr("frame",0))&&eqx(s.regs.rsp,ptr("frame",-w.frame)),"frame allocation state");
  liveBlockInvariant(s,fun);
  need(eqx(s.mem["frame:-8"],ptr("output",0))&&eqx(s.mem["frame:0"],ptr("caller_bp",0)),"saved output and BP");
  for(const v of fun.params)need(eqx(s.mem["frame:"+fun.slot[v.name].offset],variable(fun.name+".start."+v.name,widthOf(v.type))),"argument vector to entry slot");
  const probes=s.trace.flatMap(t=>t.memory_reads.map(r=>({...r,instruction:t.offset}))).filter(r=>r.address.region==="frame"&&r.address.offset===-w.frame);
  need(probes.length===1,"one complete stack probe read");
  return {entry:w.entry,end:pc,frame_bytes:w.frame,argument_stride_bytes:16,result_slot_bytes_written:0,normal_return_result_bytes:8,trace:s.trace,probe_reads:probes,instruction_count:steps};
}


function frameLayout(fun){
 const w=WITNESS[fun.name],ranges=fun.variables.map(x=>({kind:"value",name:x.name,low:x.offset,high:x.offset+8,type:x.type}));
 ranges.push({kind:"saved_output",low:-8,high:0},{kind:"callee_result",low:w.result,high:w.result+8});
 const maxParams=Math.max(...fun.blocks.map(b=>b.params.length),...CALLS.map(c=>c.args.length));
 need(maxParams===6,"six complete parallel-copy scratch qwords");
 for(let j=0;j<maxParams;j++)ranges.push({kind:"scratch",low:w.scratch+j*16,high:w.scratch+j*16+8});
 for(const a of ranges)need(a.low>=-w.frame&&a.high<=0&&a.low%8===0&&a.high===a.low+8,"aligned region-relative qword frame interval");
 const disjoint=(a,b)=>a[1]<=b[0]||b[1]<=a[0];
 for(let i=0;i<ranges.length;i++)for(let j=i+1;j<ranges.length;j++)need(disjoint([ranges[i].low,ranges[i].high],[ranges[j].low,ranges[j].high]),"all 76 source cells, result, scratch and saved-output cells disjoint");
 const calls=CALLS.map(c=>{
  const shift=-w.frame-16,span=c.child_complete_span.map(x=>x+shift),args=c.args.map((_,j)=>[w.scratch+j*16,w.scratch+j*16+8]),result=[w.result,w.result+8];
  need(eqx(span,c.translated_complete_span)&&disjoint(span,[-w.frame,16])&&args.every(x=>disjoint(x,span)&&disjoint(x,result))&&disjoint(result,span),"callee activation and actual argument/result/control geometry");
  need(eqx([8+shift,16+shift],[-1816,-1808])&&eqx([shift,8+shift],[-1824,-1816]),"child incoming CALL return and saved-parent-BP are distinct control qwords");
  return {site:c.site,callee:c.callee,child_RBP_relative_to_parent:shift,complete_child_activation:span,child_contract_span:clone(c.child_complete_span),argument_payload_cells:args,argument_payload_bytes:args.length*8,padding_not_claimed_read:true,result_qword:result,
   CALL_return:[-1816,-1808],child_saved_BP:[-1824,-1816],parent_complete_activation:[-1808,16],static_intervals_disjoint:true,physical_isolation_is_a_required_premise:true,callee_contract_kind:c.contract};
 });
 return {frame_bytes:w.frame,ranges,unnamed_gap:{low:-16,high:-8,used_as_source_value:false},saved_BP:{low:0,high:8},incoming_return:{low:8,high:16},call_geometries:calls,
  external_arguments:{payload_cells:fun.params.map((_,j)=>[j*16,j*16+8]),payload_bytes:48,convex_hull_bytes:88,intervening_padding_not_claimed_read:true},
  external_arguments_and_result_disjoint_from_complete_parent_and_transitive_child_activations:"Required physical premise. No runtime mapping or alias authority is inferred."};
}
function verifyEntryAndEdges(fun,index){
 const w=WITNESS[fun.name],all=[...index.values()],prev=new Map(all.map(i=>[i.offset,[]])),boundaries=new Set(Object.values(w.blocks));
 const normalTargets=i=>i.op==="jcc"?[i.target,i.end]:i.op==="jmp"?[i.target]:i.op==="ret"?[]:[i.end];
 const atBlock=pc=>Object.entries(w.blocks).filter(([,at])=>at<=pc).at(-1);
 for(const i of all)for(const to of normalTargets(i)){
  need(prev.has(to),"every conditional normal continuation remains in the complete f10 interval");prev.get(to).push(i.offset);
  const a=atBlock(i.offset),b=atBlock(to);
  if(a&&b)need(a[0]===b[0]||boundaries.has(to),"no edge enters another HIA block interior");
  if(a)need(to>=w.blocks.start,"no body edge enters the prologue");
 }
 const prelude=all.filter(i=>i.offset<w.blocks.start);
 need(prelude.length===17&&eqx(prev.get(w.entry),[]),"one unique external entry and complete 17-instruction prologue");
 for(let j=1;j<prelude.length;j++)need(eqx(prev.get(prelude[j].offset),[prelude[j-1].offset]),"linear prologue has no interior entry");
 need(eqx(prev.get(w.blocks.start),[prelude.at(-1).offset]),"source start receives only complete prologue");
 const calls=all.filter(i=>i.op==="call");need(calls.length===3,"three exact full-function calls");
 for(let j=0;j<calls.length;j++){const i=calls[j],c=CALLS[j];need(i.offset===c.site&&i.target===c.target&&i.end===c.next&&prev.get(i.end).includes(i.offset),"direct target and normal continuation for every call");}
 need(eqx(all.filter(i=>i.op==="ret").map(i=>i.offset),[27445,27571,27611]),"three exact whole-function returns");
 return {entry:w.entry,prologue_instruction_offsets:prelude.map(i=>i.offset),source_start:w.blocks.start,no_internal_entry_or_prologue_reentry:true,no_cross_block_interior_branch:true,
  complete_function_selected:true,three_callee_edges_are_external_conditional_interfaces:true,callee_calls:clone(CALLS),normal_continuations_require_each_callee_contract:true,
  predecessors:Object.fromEntries(prev),selected_instruction_offsets:all.map(i=>i.offset),excluded_instruction_offsets:[]};
}

function exactInteger(x){
  if(typeof x==="bigint")return x;
  need(typeof x==="number"&&Number.isSafeInteger(x),"exact integer annotation");return BigInt(x);
}
export function parseLosslessIntegerJSON(raw){
  need(typeof raw==="string"&&raw.length<=4194304,"bounded fixed integer JSON");
  const marker="__HEPTA_8180_EXACT_INTEGER__";let rewritten="",i=0;
  while(i<raw.length){
    if(raw[i]==='"'){
      const start=i++;let escaped=false,closed=false;
      while(i<raw.length){const c=raw[i++];if(escaped){escaped=false;continue;}if(c==="\\"){escaped=true;continue;}if(c==='"'){closed=true;break;}}
      need(closed,"closed JSON string");const token=raw.slice(start,i),decoded=JSON.parse(token);
      need(typeof decoded==="string"&&!decoded.startsWith(marker),"reserved integer marker collision");rewritten+=token;continue;
    }
    if(raw[i]==="-"||/[0-9]/.test(raw[i])){
      const match=/^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/.exec(raw.slice(i));
      need(match&&/^-?(?:0|[1-9][0-9]*)$/.test(match[0]),"decoder JSON uses integer numeric tokens only");
      const token=match[0],value=BigInt(token);rewritten+=value<=BigInt(Number.MAX_SAFE_INTEGER)&&value>=BigInt(Number.MIN_SAFE_INTEGER)?token:JSON.stringify(marker+token);i+=token.length;continue;
    }
    rewritten+=raw[i++];
  }
  return JSON.parse(rewritten,(_key,value)=>typeof value==="string"&&value.startsWith(marker)?BigInt(value.slice(marker.length)):value);
}

function immediateValue(o){
  need(o.kind==="immediate"&&typeof o.raw_hex==="string"&&/^(?:[0-9a-f]{2})+$/.test(o.raw_hex),"encoded immediate bytes");
  need(o.raw_hex.length*4===o.encoded_width&&[8,32,64].includes(o.encoded_width)&&[8,64].includes(o.operation_width)&&o.operation_width>=o.encoded_width,"exact immediate widths");
  let value=0n;for(let i=o.raw_hex.length-2;i>=0;i-=2)value=(value<<8n)|BigInt("0x"+o.raw_hex.slice(i,i+2));
  const sign=1n<<BigInt(o.encoded_width-1),signed=value&sign?value-(1n<<BigInt(o.encoded_width)):value;
  need(exactInteger(o.unsigned_value)===value&&exactInteger(o.signed_value)===signed,"lossless current fragment immediate annotation");
  const effective=o.interpretation==="sign_extend"?signed:o.interpretation==="bit_pattern"?value:null;
  need(effective!==null&&exactInteger(o.effective_value)===(effective&((1n<<BigInt(o.operation_width))-1n)),"encoded effective immediate modulo its operation width");
  return {kind:"imm",value:effective.toString(),encoded_width:o.encoded_width};
}
function operand(o){
  if(o.kind==="register"){
    need(o.bit_offset===0&&[8,32,64].includes(o.width),"low register view");registerName(o.parent);
    if(o.access.includes("write")){
      if(o.width===32)need(eqx(o.write_zeroes_parent_bits,[32,64]),"32-bit zero-extension annotation");
      if(o.width===8)need(eqx(o.write_preserves_parent_bits,[8,64]),"8-bit high preservation annotation");
    }
    return {kind:"reg",name:o.parent,width:o.width};
  }
  if(o.kind==="memory"){
    need(o.segment==="default"&&o.index===null&&o.scale===1&&o.address_width===64&&o.rip_next_offset===null&&o.rip_relative_target===null,"limited register memory");
    registerName(o.base);need(Number.isSafeInteger(o.displacement),"signed displacement");
    return {kind:"mem",base:o.base,index:null,scale:1,address_width:64,displacement:o.displacement,width:o.width};
  }
  if(o.kind==="immediate")return immediateValue(o);
  throw Error("unsupported explicit operand "+o.kind);
}




function normalizeDecoder(report){
 need(report.schema==="heptakernel.ready-selector-f10-full-data-decode.v1"&&report.status==="FIXED_F10_FULL_RAW_DECODE_AND_SAVED_LISTING_JOIN_PASS"&&report.complete_postreads_equal===true,"complete fixed f10 raw observation");
 need(report.instruction_count===400&&report.instructions.length===400&&report.interval.start===25073&&report.interval.end===27612&&report.interval.bytes===2539,"complete 400-instruction inventory");
 need(report.method.git_blob==="de1e97e3b1fa99728483579e36dfa94a46f70405"&&report.inputs.object.git_blob==="ee8035b0ebab314f02a2bfa7f262f80721dd24bd"&&report.inputs.source.git_blob==="d4de068775008199b30699cd89f756220d5b8f6a","same complete object, HIA and raw decoder");
 need(report.source_binding.name==="f10"&&eqx(report.source_binding.complete_machine_interval,[25073,27612])&&report.source_binding.source_byte_offset===30968&&report.source_binding.whole_function_identity.git_blob==="387f0dac2588676c318e9761d266f2eb48bfa1ca"&&report.source_binding.saved_frame_allocation===1808,"complete fixed f10 source and machine interval");
 const out=[];let next=WITNESS.f10.entry;
 for(const r of report.instructions){
  need(r.function==="f10"&&r.text_offset===next&&r.next_offset===r.text_offset+r.size&&r.size>=1&&r.size<=15&&/^(?:[0-9a-f]{2})+$/.test(r.raw_hex)&&r.raw_hex.length===r.size*2,"continuous complete f10 instruction bytes");
  need(r.operand_order==="semantic destination/lhs first"&&eqx(r.encoding.legacy_prefixes,[])&&r.synchronization===null,"no legacy or synchronization prefix in f10");
  need(r.encoding.rex===null||r.encoding.rex.byte===72&&r.encoding.rex.W===1&&r.encoding.rex.R===0&&r.encoding.rex.X===0&&r.encoding.rex.B===0,"exact fixed REX subset");
  const x={function:"f10",offset:r.text_offset,end:r.next_offset,size:r.size,raw_hex:r.raw_hex,op:r.mnemonic};
  if(["mov","movabs","movzbl","lea","cmp","test","and","sub"].includes(r.mnemonic)){
   need(r.operands.length===2,"two explicit operands");x.dst=operand(r.operands[0]);x.src=operand(r.operands[1]);
   if(r.mnemonic==="movabs")x.op="mov";if(r.mnemonic==="movzbl")x.op="movzx";
   if(x.op!=="movzx"&&x.op!=="lea"&&x.src.kind==="reg")need(x.src.width===x.dst.width,"matching complete-f10 operand widths");
   if(["cmp","test","and","sub"].includes(x.op))need(x.dst.kind==="reg"&&x.dst.width===64,"all selected integer operations are u64");
  }else if(["setb","setbe","sete","setne"].includes(r.mnemonic)){
   need(r.operands.length===1,"SETcc operand count");x.op="setcc";x.cc=r.mnemonic.slice(3);x.dst=operand(r.operands[0]);
  }else if(["je","jmp","call"].includes(r.mnemonic)){
   need(r.operands.length===1&&r.operands[0].kind==="relative_target","relative control operand");
   const rel=r.operands[0],disp=immediateValue(rel.encoding);
   need(rel.encoding.encoded_width===32&&Number.isSafeInteger(Number(disp.value)),"exact signed rel32 displacement");
   need(r.control.target===rel.text_offset&&r.control.target===r.next_offset+Number(disp.value),"independent encoded relative target arithmetic");x.target=r.control.target;
   if(r.mnemonic==="je"){
    x.op="jcc";x.cc="e";need(r.control.kind==="conditional_branch"&&r.control.fallthrough===r.next_offset,"conditional branch fallthrough");
   }else if(r.mnemonic==="call"){
    const c=CALLS.find(c=>c.site===x.offset);
    need(c&&x.target===c.target&&x.end===c.next&&x.size===5&&r.encoding.opcode_hex==="e8"&&r.control.kind==="direct_call"&&r.control.fallthrough===x.end&&r.control.call_fallthrough_requires_normal_return===true,"exact E8 direct callee and conditional continuation");
    need(r.stack_effect?.rsp_change_at_transfer===-8&&eqx(r.stack_effect.memory,[{access:"write",address:"old_rsp - 8",value:"next_offset",width:64}]),"normal near-CALL return qword annotation");
    need(r.implicit_operands.length===1&&r.implicit_operands[0].parent==="rsp"&&r.implicit_operands[0].width===64&&r.implicit_operands[0].access==="read_write","CALL implicit stack register");
   }else need(r.control.kind==="direct_jump","relative JMP kind");
  }else if(r.mnemonic==="push"){
   need(r.operands.length===1&&r.stack_effect.rsp_change===-8,"PUSH operand");x.src=operand(r.operands[0]);
  }else{
   need(["leave","ret"].includes(r.mnemonic)&&r.operands.length===0,"only fixed LEAVE/RET zero-operand operations");
   if(r.mnemonic==="ret")need(r.control.kind==="return","RET control annotation");
  }
  const expected=x.op==="setcc"||x.op==="jcc"?(x.cc==="b"?["CF"]:x.cc==="be"?["CF","ZF"]:["ZF"]):[];
  need(eqx([...r.flags.read].sort(),expected.sort()),"complete explicit CF/ZF-read annotation");
  out.push(x);next=r.next_offset;
 }
 need(next===WITNESS.f10.end&&out.length===400&&out.reduce((n,r)=>n+r.size,0)===2539,"complete fixed f10 extent");
 const counts={push:1,mov:313,movzx:11,sub:3,cmp:11,setcc:11,and:11,test:6,jcc:6,jmp:12,lea:6,call:3,leave:3,ret:3};
 need(eqx(Object.keys(counts).sort(),[...new Set(out.map(i=>i.op))].sort()),"no unmodeled instruction kind");
 for(const [op,n]of Object.entries(counts))need(out.filter(i=>i.op===op).length===n,"complete "+op+" inventory");
 const starts=new Set(out.map(i=>i.offset));for(const i of out)if(i.target!==undefined&&i.op!=="call")need(starts.has(i.target),"every internal branch lands at an exact instruction start");
 return out;
}

function substituteExpression(expr,bindings,budget){
 need(++budget.count<=200000,"bounded symbolic substitution");
 if(expr.k==="var"){const value=bindings[expr.name];need(value&&!isptr(value)&&value.b<=expr.b,"typed substitution for every block parameter");return clone(value);}
 need(expr.k!=="ptr"&&expr.k!=="unknown_reg"&&expr.k!=="unobserved_flag","no unknown value in a proven source relation");
 if(islit(expr))return clone(expr);
 need(Array.isArray(expr.a),"complete expression children");
 const a=expr.a.map(x=>substituteExpression(x,bindings,budget));
 if(expr.k==="not")return not(a[0]);
 if(expr.k==="eq"||expr.k==="lt"||expr.k==="le")return cmp(expr.k,...a);
 if(expr.k==="and64"||expr.k==="bool_and")return band(...a);
 if(expr.k==="or64"||expr.k==="bool_or")return bor(...a);
 if(expr.k==="xor64")return bxor(...a);
 if(expr.k==="sub64"||expr.k==="add64")return arith(expr.k==="sub64"?"sub":"add",64,...a);
 if(expr.k==="shr64"||expr.k==="shl64"){
  if(islit(a[1])&&BigInt(a[1].v)>=64n)return {...clone(expr),a};
  return shift(expr.k==="shr64"?"shr":"shl",...a);
 }
 if(expr.k==="low")return low(a[0],expr.n);
 if(expr.k==="normal_call_result"){const c=CALLS.find(c=>c.site===expr.site&&c.callee===expr.callee);need(c&&expr.b===64&&expr.activation==="one arbitrary paired f10 invocation"&&expr.event==="one matched source/machine call event at this site","same normal call event under substitution");return callResult(c,a);}
 throw Error("unsupported composed expression "+expr.k);
}

function pathSignature(p){
 return {kind:p.kind,condition:p.condition,...(p.kind==="goto"?{target:p.target,args:p.args}:{value:p.value}),assigned:p.assigned,calls:p.calls};
}
function instantiateCalls(calls,sub){
 return calls.map(x=>{const c=CALLS.find(c=>c.site===x.site&&c.callee===x.callee),args=x.args.map(sub),value=sub(x.result);
  need(c&&x.source_result===c.result&&eqx(value,callResult(c,args))&&value.b===64,"same paired normal-event witness, arguments and all result bits under substitution");
  return callValueRecord(c,args,value);
 });
}
function composeEntryRelations(fun,blocks){
 const byName=new Map(blocks.map(b=>[b.name,b])),initial=fun.params.map(v=>variable(fun.name+".entry."+v.name,widthOf(v.type)));
 const queue=[{name:"start",args:initial,condition:[],route:[],relations:[],calls:[]}],terminal=[],discarded=[];let states=0;const budget={count:0};
 while(queue.length){
  const item=queue.pop();need(++states<=64&&!item.route.includes(item.name),"finite acyclic complete source CFG");
  const proof=byName.get(item.name),source=fun.blocks.find(b=>b.name===item.name);need(proof&&source&&item.args.length===source.params.length,"complete source block interface");
  const bindings=Object.fromEntries(source.params.map((p,j)=>[fun.name+"."+item.name+"."+p.name,item.args[j]])),sub=x=>substituteExpression(x,bindings,budget);
  for(const match of proof.all_matches){
   const sp=proof.source_paths[match.source_path],mp=proof.machine_paths[match.machine_path];
   need(eqx(pathSignature(sp),pathSignature(mp)),"full local source/machine correspondence before substitution");
   const sourceCondition=sp.condition.map(sub),machineCondition=mp.condition.map(sub);need(eqx(sourceCondition,machineCondition),"same instantiated branch predicates");
   let condition=clone(item.condition);for(const c of sourceCondition)condition=pred(condition,c);
   const route=[...item.route,item.name],assignments=sp.assigned.map(x=>({...x,value:sub(x.value)})),machineAssignments=mp.assigned.map(x=>({...x,value:sub(x.value)}));
   need(eqx(assignments,machineAssignments),"every instantiated assignment remains equal");
   const sourceCalls=instantiateCalls(sp.calls,sub),machineCalls=instantiateCalls(mp.calls,sub);need(eqx(sourceCalls,machineCalls),"same ordered paired callee events and full-width values");
   const calls=[...item.calls,...sourceCalls],relations=[...item.relations,{block:item.name,source_path:match.source_path,machine_path:match.machine_path,parameter_bindings:bindings,instantiated_assignments:assignments,instantiated_calls:sourceCalls}];
   if(condition.some(x=>islit(x)&&x.v==="0")){discarded.push({route,kind:sp.kind,condition,reason:"Only literal false or an exact predicate/complement contradiction excludes an entry-composed path. Every local path remains checked."});continue;}
   need(calls.length<=2&&calls.filter(c=>c.callee==="f11"||c.callee==="f12").length<=1&&new Set(calls.map(c=>c.site)).size===calls.length,"at most two distinct direct calls and one atomic-capable callee on a source path");
   if(sp.kind==="goto"){
    const args=sp.args.map(sub);need(eqx(args,mp.args.map(sub)),"all instantiated parallel edge values equal");queue.push({name:sp.target,args,condition,route,relations,calls});
   }else{
    need(sp.kind==="ret","whole f10 normal return, no silent boundary");const value=sub(sp.value);need(eqx(value,sub(mp.value))&&!isptr(value)&&value.b<=64,"complete normal return qword equality");
    if(item.name==="invalid")need(islit(value)&&value.v==="65","exact invalid return");
    else {const c=CALLS.find(c=>c.block===item.name);need(c&&value.k==="normal_call_result"&&value.site===c.site&&value.b===64&&eqx(value,calls.at(-1).result),"full atomic-callee return forwarded without truncation or a restricted return-code assumption");}
    terminal.push({kind:"ret",source_block:item.name,source_value:value,machine_result_qword:clone(value),condition,route,relations,calls,
     source_and_machine_equal_under_explicit_normal_callee_contracts:true,callee_count:calls.length,atomic_capable_callee_count:calls.filter(c=>c.callee!=="f38").length,
     direct_atomic_instructions:0,direct_fences:0,normal_return_output_bytes:8,original_RBP_RSP_and_return_address_restored:true});
   }
  }
 }
 const expectedRoutes=[
  ["start","invalid"],["start","topology","idlemode","invalid"],["start","topology","idlemode","blockpath"],
  ["start","topology","runningmode","checkblock","invalid"],["start","topology","runningmode","checkblock","blockpath"],
  ["start","topology","runningmode","preempt","invalid"],["start","topology","runningmode","preempt","compensate"]
 ];
 need(terminal.length===7&&discarded.length===0&&eqx(terminal.map(p=>key(p.route)).sort(),expectedRoutes.map(key).sort()),"all seven complete source route partitions retained");
 const [slot,before,count,current,selected]=initial,realn=arith("sub",64,count,one()),bits32=band(before,lit(4294967295));
 for(const p of terminal)for(const c of p.calls){
  const expected=c.callee==="f38"?[bits32,realn,current]:c.callee==="f11"?[slot,before,realn,current,selected]:[slot,before,count,current,selected];
  need(eqx(c.args,expected)&&c.result.b===64,"complete entry-to-call argument algebra without narrowing the return");
 }
 need(terminal.filter(p=>p.source_block==="invalid").length===4&&terminal.filter(p=>p.source_block==="blockpath").length===2&&terminal.filter(p=>p.source_block==="compensate").length===1,"four invalid, two block and one compensation normal routes");
 return {entry_parameters:fun.params.map((p,j)=>({...p,symbol:initial[j]})),visited_block_states:states,substitution_nodes:budget.count,entry_to_normal_return_paths:terminal,constant_excluded_paths:discarded,
  direct_calls_per_path_maximum:2,direct_atomic_capable_callee_calls_per_path_maximum:1,all_callee_return_terms_full_u64:true,
  method:"Finite induction over all nine HIA blocks, after independent local equality of every assignment, branch, ordered call interface, parallel move and return. Source and machine share one arbitrary u64 outcome for each matched normal callee event at its fixed site. This is not a deterministic-function assumption for effectful callees.",
  conditional_scope:"The theorem covers caller executions in which every reached callee obeys its explicit paired normal-return and private-parent-preservation contract. f38 binds an existing whole-input relation; f11/f12 behavior is a stated compositional premise here. Faulting or nonreturning callee executions, atomicity and fence ordering are not proved.",
  caller_guard_scope:"The start guard constrains count/current/selected only. It grants no authority over slot mapping, bitmap/generation validity or atomic target permissions."};
}

function proveIR(parsed,ir,calleeEvidence){
 const fun=clone(parsed.fun),index=new Map(ir.map(i=>[i.offset,i]));need(index.size===400,"400 unique whole-f10 instruction starts");
 const control=verifyEntryAndEdges(fun,index),layout=frameLayout(fun),entry=prologue(fun,index),blocks=fun.blocks.map(b=>blockMachine(fun,b,index));
 const covered=[...entry.trace.map(t=>t.offset),...blocks.flatMap(b=>b.instruction_offsets)].sort((a,b)=>a-b);
 need(eqx(covered,ir.map(i=>i.offset))&&new Set(covered).size===400,"complete disjoint prologue and nine-block instruction partition");
 need(blocks.reduce((n,b)=>n+b.all_matches.length,0)===15&&blocks.reduce((n,b)=>n+b.source_paths.reduce((m,p)=>m+p.assigned.length,0),0)===59,"all 15 local paths and 59 path assignments matched");
 const composition=composeEntryRelations(fun,blocks),observed=new Set(),edgeKey=(from,to)=>from+"->"+to;
 for(const t of entry.trace)observed.add(edgeKey(t.offset,t.end));
 for(const b of blocks){
  for(const edge of b.all_CFG_edges)observed.add(edgeKey(edge.from,edge.to));
  for(const p of b.machine_paths)if(p.kind==="ret")observed.add(edgeKey(p.trace.at(-1).offset,"return"));
 }
 const edges=[];
 for(const i of ir){
  const targets=i.op==="jcc"?[i.target,i.end]:i.op==="jmp"?[i.target]:i.op==="ret"?["return"]:i.op==="call"?["callee:"+i.target,i.end]:[i.end];
  for(const to of targets){
   need(observed.has(edgeKey(i.offset,to)),"every complete raw CFG edge covered");
   const coverage=String(to).startsWith("callee:")?"conditional_external_callee_interface":to==="return"?"normal_return_boundary":"within_complete_f10";
   edges.push({function:"f10",from:i.offset,to,coverage,...(i.op==="call"?{normal_contract_required:true}: {})});
  }
 }
 need(edges.length===409&&edges.length===observed.size&&edges.filter(e=>e.coverage==="conditional_external_callee_interface").length===3&&edges.filter(e=>e.coverage==="normal_return_boundary").length===3,"all 403 normal, three callee and three return CFG edges");
 const flagReads=blocks.flatMap(b=>b.machine_paths.flatMap((p,j)=>p.trace.flatMap(t=>t.flags_read.map(f=>({function:"f10",block:b.name,path:j,instruction:t.offset,flag:f.flag,writer:f.writer,value:f.value})))));
 need(flagReads.length>0&&flagReads.every(f=>index.has(f.writer)),"all consumed CF/ZF have fresh known in-function writers");
 const callTraces=blocks.flatMap(b=>b.machine_paths.flatMap((p,j)=>p.trace.filter(t=>t.op==="call").map(t=>({block:b.name,path:j,offset:t.offset,contract:t.normal_callee_contract,register_forget:t.register_forget,flags_forget:t.flags_forget}))));
 need(eqx([...new Set(callTraces.map(t=>t.offset))].sort((a,b)=>a-b),CALLS.map(c=>c.site))&&callTraces.every(t=>t.contract.whole_u64_result&&t.flags_forget.CF&&t.flags_forget.ZF),"every actual call has the complete normal-return summary and flags kill");
 const completeActivation={coordinates:"relative to live f10 RBP",parent_locals:[-1808,0],parent_saved_BP:[0,8],parent_incoming_return:[8,16],parent_covered_span:[-1808,16],
  conditional_children:layout.call_geometries.map(g=>({site:g.site,callee:g.callee,complete_span:g.complete_child_activation,contract_kind:g.callee_contract_kind})),conservative_union_span:[-6256,16],
  scope:"This includes all parent and transitive child activation/control cells, including read-only incoming return qwords. Child span and preservation contracts are explicit premises; physical isolation is not inferred from offsets."};
 const writes={coordinates:"relative to live f10 RBP except named external regions",parent_locals:[-1808,0],parent_saved_BP:[0,8],
  conditional_child_complete_span_overapproximations:layout.call_geometries.map(g=>({site:g.site,callee:g.callee,range:g.complete_child_activation})),
  result_qword_in_parent:[-1296,-1288],external_output:{bytes:8,region:"output",offset:0,only_at_normal_f10_return:true},
  external_effectful_callee_events:"f11/f12 may access their shared atomic target under separate matched-event, normal-access and physical-isolation premises. Their physical effects and fences are not modeled or restricted to the result slot by this theorem.",
  complete_footprint_for_all_hardware_effects_claimed:false};
 return {function:"f10",source_function:{byte_offset:fun.byte,bytes:Buffer.byteLength(fun.raw),parameters:fun.params,result:fun.result,effects:fun.effects,SSA_variables:76},entry,layout,control,blocks,entry_relation:composition,
  full_decoded_instruction_count:400,full_function_bytes:2539,ordinary_instruction_transfers:397,conditional_normal_callee_steps:3,HIA_blocks:9,source_statement_count:31,
  complete_CFG_edges:edges,CFG_edge_count:edges.length,flags_read_relations:flagReads,call_contract_traces:callTraces,
  flags_proof_scope:"Every CF/ZF read in the complete caller has a current modeled writer. All six flags are forgotten across each callee; the decoder's CALL-instruction flag preservation is not extended across the callee.",
  callee_evidence:calleeEvidence,complete_activation_memory:completeActivation,combined_may_write_footprint:writes,
  all_source_assignments_parallel_edges_and_call_arguments_equal:true,all_normal_return_values_equal_under_callee_contracts:true,all_instruction_bytes_and_CFG_edges_accounted:true,
  caller_has_direct_atomic_fence_shift_or_UD2:false,undefined_or_forgotten_flags_observed:false,
  complete_f11_or_f12_behavior_or_return_codes_proved_here:false,atomic_or_fence_physical_effects_qualified:false,unconditional_callee_termination_or_no_fault_claimed:false};
}
const PRECONDITIONS=[
 "Exactly the complete fixed HIA d4de0687 f10 and the complete 400 decoded instructions [25073,27612) of object ee8035b0 are related. The six u64 arguments occupy 8-byte payload cells at offsets 0,16,32,48,64,80 of the internal vector. Exactly 48 argument payload bytes are read; the intervening padding is not assumed initialized or read.",
 "x86-64 long mode, little-endian qwords, 64-bit addresses and this exact decoded ISA fragment apply. CET shadow stack is disabled. Every text-relative target and pushed return uses one immutable uniform code bias. Code and address arithmetic must not wrap.",
 "All caller instruction fetches, the real caller stack probe, argument/frame/control loads and stores, and the normal-return output store complete normally at valid canonical addresses with the required permissions and lifetime. These are assumptions, not a conclusion from f10's numeric guard.",
 "External caller argument payload cells and the output qword are mutually physically isolated from code and the entire complete_activation_memory union, including parent saved BP and read-only incoming return [8,16), all child CALL return/saved BP cells and all transitive child locals. Distinct abstract regions cannot be alternate physical aliases.",
 "Every modeled qword offset is divisible by eight within its region. Equal offsets denote the same cell and different such offsets cannot partially overlap. Region bases may be unaligned only under the normal-access premise. Actual cross-region physical separation is a separate obligation.",
 "No interrupt, signal, asynchronous entry, reentrancy, interior-function entry or concurrent mutation of private code, arguments, control or frame ownership interferes. This strong private-state noninterference premise does not establish scheduler or SMP authority.",
 "Each reached source and machine CALL represents the same matched invocation event of the same complete-source callee, with the proved ordered u64 payload values. Its result is an arbitrary shared full-u64 event witness, fresh for each matched f10 activation and site. No equality across distinct effectful events, no deterministic pure function for f11/f12, and no narrowing to a small return-code set is assumed.",
 "For f38, the fixed original helper theorem 3936 and all of its original premises are adopted conditionally, including its complete child footprint and normal return. Its complete u64 result is kept opaque here. That theorem's source/body and exact object fragment are pinned; it is not rerun.",
 "For f11/f12, a paired normal-callee event is an explicit unproved compositional premise in this caller theorem: each returns to its exact continuation, writes the same complete u64 result at parent [-1296,-1288), restores parent RBP/RSP, and preserves every byte of the live parent activation [-1808,16) except that result qword. Its frame condition also preserves every enclosing caller argument payload, caller external output qword and immutable code byte; allowed modifications are confined to its contracted child activation, designated callee result and separately paired shared-target event. This preservation is required independently of physical nonalias geometry. All other modeled GPRs and all six arithmetic flags are forgotten. No claim of totality, absence of faults, return codes 0/65/66, atomicity or fence ordering is supplied by this premise.",
 "The f11 complete activation [-1712,16) and f12 transitive activation [-4432,16), both in their own frame coordinates, are separately required contracts. With child RBP=parent RBP-1824 they occupy [-3536,-1808) and [-6256,-1808). The adopted f38/f39 footprint becomes [-4016,-1808). Every child probe and control access must satisfy its own normal-access premise.",
 "For an effectful callee, its entire physical shared target [a,a+8) must also avoid the complete live parent [-1808,16), all enclosing argument/result regions and code, in addition to every child private-frame requirement. Distinct virtual offsets or child-only isolation do not establish this. The paired event may affect shared memory under its separate contract; the caller model does not claim only stack/result writes globally.",
 "Only executions in which every reached callee meets these normal-event premises have the shown complete caller returns. Any callee trap, fault, nonreturn, abnormal control transfer or unmodeled external effect remains outside this conditional theorem. The local f10 byte interval itself has no checked shift, UD2, direct atomic instruction or fence.",
 "Each complete normal caller return restores its original BP and consumes the unchanged original incoming return address, writes exactly one complete output qword and advances its incoming SP by eight. This is a symbolic conditional relation, not evidence of a mapped or executed runtime stack."
];
export function proveF10Full(source,decoderReport,helperReport,callInterfaceReport){
 const parsed=parseF10Full(source),ir=normalizeDecoder(decoderReport),calleeEvidence=bindCalleeEvidence(parsed,helperReport,callInterfaceReport),result=proveIR(parsed,ir,calleeEvidence),controls=[];
 for(const [name,offset,edit]of[
  ["compare_pick_with_current_instead_of_selected",27073,i=>{need(i.op==="mov"&&i.src.kind==="mem"&&i.src.displacement===-896,"control selected load");i.src.displacement=-880;}],
  ["swap_f11_depart_argument_for_selected",27362,i=>{need(i.op==="mov"&&i.src.kind==="mem"&&i.src.displacement===-1088,"control f11 argument");i.src.displacement=-1104;}],
  ["truncate_f11_return_to_low32_before_source_result_store",27416,i=>{need(i.op==="mov"&&i.src.kind==="reg"&&i.src.name==="rax"&&i.src.width===64,"control full return store");i.src.width=32;}],
  ["redirect_f12_call_to_f11",27530,i=>{need(i.op==="call"&&i.target===22013,"control direct callee");i.target=18083;}]
 ]){
  const altered=clone(ir),row=altered.find(i=>i.offset===offset);need(row,"synthetic metadata control site");edit(row);let error=null;
  try{proveIR(parsed,altered,calleeEvidence);}catch(e){error=String(e.message);}
  need(error!==null,"synthetic negative control must refuse "+name);controls.push({name,offset,status:"REFUSED",reason:error,scope:"Only normalized in-memory metadata is changed. No modified binary, target or callee is entered."});
 }
 return {schema:"heptakernel.ready-selector-f10-full-caller-relation.v1",status:"CONDITIONAL_FIXED_F10_FULL_CALLER_REFINEMENT_PASS",preconditions:PRECONDITIONS,...result,semantic_negative_controls:controls,
  proof_method:"Complete source parsing, all 400 exact instruction records, nine independent local HIA/machine block relations and typed entry-path induction match every local operation, predicate, phi move, paired normal callee interface and full-qword return. Three CALLs use explicit normal-event summaries, with full volatile-register/flags kill and complete parent/child isolation premises.",
  trust_boundary:["A companion whole-input observer must verify the fixed complete HIA/object/raw report, original successful raw terminal and complete streams, fixed helper proof/original terminal/streams, and the original completed call-interface API record. Declared hash text alone is not custody.","The raw decoder has already run once; it is consumed as saved data. This method does not re-decode binary bytes or execute instructions.","The f38 relation is an explicitly bound earlier theorem under all its premises. f11/f12 normal-event and preservation contracts remain explicit assumptions here and are not proved by treating the results as shared symbols.","Only the listed fixed source and object are covered; no general compiler or whole-kernel claim follows."],
  not_proved:["Unconditional behavior, termination or absence of faults for f11/f12, their 0/65/66 return-code contracts, physical atomicity or memory ordering.","Mapping, permissions, stack ownership, no physical aliases or SMP/IRQ authority inferred from source guards or static interval arithmetic.","Behavior of nonreturning or faulting callees, exception handlers, signals, reentrancy, CET shadow stacks, guest boot or whole-kernel correctness.","A final value of shared target memory after a concurrent event, or any rollback/scheduler guarantee."],
  scope:{target_execution:0,CPU_emulation:0,concrete_CPU_test_inputs:0,object_loading:0,old_project_method_calls:0,old_decoder_calls:0,old_helper_proof_calls:0,compiler_calls:0,native_units:0,guest_boots:0,refs_written:0}};
}
