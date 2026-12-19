// SPDX-License-Identifier: MIT
// Static block-relation checker. No CPU emulation, concrete target inputs or target entry.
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
const WITNESS={f31:{entry:56698,end:58697,call:57738,frame:1584,scratch:-1584,result_temp:-1072,blocks:{start:56748,choose:57682,nopeer:58082,comparepick:58379,yes:58617,invalid:58657}}};
const widthOf=t=>t==="u64"?64:t==="u32"?32:1;
function parseFullF31(source){
 need(typeof source==="string"&&source.length===85613&&/^[\x00-\x7f]*$/.test(source),"complete fixed ASCII source");
 const whole=sourceFunctions(source),original=whole.find(f=>f.name==="f31");need(original,"complete f31 source");const f=bodyData(original);
 need(f.entry==="start"&&f.result==="u64"&&eqx(f.effects,["trap"])&&eqx(f.params,[{name:"packed",type:"u64"},{name:"before",type:"u64"}]),"complete f31 declaration");
 need(eqx(f.blocks.map(b=>b.name),Object.keys(WITNESS.f31.blocks)),"all six source blocks");
 f.variables=f.order;f.slot=Object.fromEntries(f.order.map(v=>[v.name,v]));
 let calls=0,shifts=0;
 for(const b of f.blocks){
  b.ops=b.ops.map(op=>{
   const x={...op,attrs:op.attributes};
   need(x.name&&["const","compare.lt","compare.eq","bool.and","bool.or","bit.and","int.sub.wrap","int.shr.checked","int.shl.checked","call"].includes(x.op),"complete pure f31 operation");
   if(x.op==="const"){
    const m=/^\{"value":([0-9]+)\}$/.exec(x.attrs||"");
    need(m&&x.args.length===0&&x.type==="u64","exact unsigned decimal constant");
    x.value=BigInt(m[1]).toString();need(BigInt(x.value)<=U64,"u64 constant range");
   }else if(x.op==="call"){
    need(b.name==="choose"&&x.name==="pick"&&x.type==="u64"&&x.attrs==='{"function":"f38"}'&&eqx(x.args,["cb","cn","cd"]),"sole exact selector source call");calls++;
   }else need(x.attrs===null,"no unmodeled operation attribute");
   if(x.op==="int.shr.checked"||x.op==="int.shl.checked")shifts++;
   return x;
  });
 }
 need(calls===1&&shifts===7,"one selector call and seven checked shifts");
 const selector=whole.find(x=>x.name==="f38"),provider=whole.find(x=>x.name==="f39");
 need(selector&&provider&&selector.result==="u64"&&eqx(selector.params,[{name:"ready",type:"u64"},{name:"count",type:"u64"},{name:"current",type:"u64"}])&&eqx(selector.effects,["trap"]),"fixed f38 source ABI");
 need(provider.result==="u32"&&eqx(provider.params,[{name:"word",type:"u64"}])&&eqx(provider.effects,["trap"]),"fixed f39 source ABI");
 return {fun:f,selector,provider};
}


function bindCalleeContract(parsed,bundle){
 const {helper,helper_execution,abi,abi_execution}=bundle;
 need(helper.schema==="heptakernel.ready-helper-machine-block-relation.v1"&&helper.status==="CONDITIONAL_FIXED_FRAGMENT_BLOCK_REFINEMENT_PASS","fixed prior helper theorem kind");
 need(helper.instruction_count===328&&helper.bytes===1998&&helper.HIA_blocks===13&&helper.CFG_edge_count===339,"complete prior helper coverage");
 for(const k of ["all_source_assignments_and_parallel_edge_values_equal","all_return_values_normalized","all_shift_trap_edges_unreachable_from_typed_function_entry"])need(helper[k]===true,"prior helper theorem obligation "+k);
 need(helper.undefined_or_forgotten_flags_observed===false&&helper.observer.complete_postreads_equal===true&&helper.observer.all_inputs_and_instruction_bytes_bound===true,"prior helper observation completeness");
 const hi=helper.observer.inputs;
 need(hi.source.git_blob==="d4de068775008199b30699cd89f756220d5b8f6a"&&hi.object.git_blob==="ee8035b0ebab314f02a2bfa7f262f80721dd24bd"&&hi.checker.git_blob==="d97d78b9836e50188774209b9b6ef3957c18847e"&&hi.self.git_blob==="0817112bbe58f414c63e306022aaa8bb86254ea9","same whole source/object and current helper proof tools");
 need(Object.values(hi).every(x=>x.complete_postread_equal===true),"prior helper input postreads");
 need(helper_execution.schema==="heptakernel.ready-helper-block-proof-original-executions.v1","original helper execution record");
 const observed=helper_execution.attempts.find(x=>x.ordinal===3);
 need(observed&&observed.proof_invocations===1&&observed.original_terminal.chunk_id==="16cc19"&&observed.original_terminal.exit_code===0&&observed.stderr.bytes===0,"original current helper proof completed exactly once");
 need(observed.checker.git_blob===hi.checker.git_blob&&observed.driver.git_blob===hi.self.git_blob&&observed.result.git_blob==="3936f807a7b4217057fb47cd8006eef3a29215f6"&&observed.result.bytes===1449511,"current helper proof lineage, not earlier contract");
 const h38=helper.functions.find(x=>x.name==="f38"),h39=helper.functions.find(x=>x.name==="f39");
 need(h38&&h39&&h38.entry.entry===70373&&h38.entry.frame_bytes===1376&&h38.instruction_count===255&&h38.all_returns_normalized_bits===64,"exact selector entry and u64 result");
 need(h39.entry.entry===71924&&h39.entry.frame_bytes===800&&h39.instruction_count===73&&h39.all_returns_normalized_bits===32&&h39.loop_lemma.maximum_advances===64,"bounded normalized private provider theorem");

 need(helper.observer.fragment_identity.bytes===1998&&helper.observer.fragment_identity.git_blob==="9dd92c21f4cf0c11ec2b83274b4789dd39b533d6","whole helper fragment, not an arbitrary same-name function");
 need(eqx(helper.complete_activation_memory.f38_and_nested_f39.covered_span,[-2192,16])&&eqx(helper.complete_activation_memory.standalone_f39.covered_span,[-800,16]),"complete helper activation including read-only return controls");
 need(eqx(helper.combined_may_write_footprint.external_result,{region:"output",offset:0,bytes:8}),"one external result qword in helper write footprint");
 for(const callee of[h38,h39]){
  const returns=callee.blocks.flatMap(b=>b.machine_paths.filter(p=>p.kind==="ret"));
  need(returns.length===(callee.name==="f38"?3:1),"complete normal helper return-path inventory");
  for(const p of returns){
   const ret=p.trace.at(-1),leave=p.trace.at(-2);
   need(ret.op==="ret"&&leave.op==="leave"&&p.value.b<=callee.all_returns_normalized_bits,"qualified normal return operation and value width");
   need(ret.memory_reads.some(x=>eqx(x.address,ptr("frame",8))&&eqx(x.value,ptr("return_ip",0)))&&ret.register_writes.some(x=>x.register==="rsp"&&eqx(x.value,ptr("frame",16))),"normal original return address and stack restoration");
   need(leave.memory_reads.some(x=>eqx(x.address,ptr("frame",0))&&eqx(x.value,ptr("caller_bp",0)))&&leave.register_writes.some(x=>x.register==="rbp"&&eqx(x.value,ptr("caller_bp",0))),"normal saved caller BP restoration");
  }
 }
 need(abi.schema==="heptakernel.ready-selector-three-callsite-source-abi.v1"&&abi.status==="STATIC_CALLSITE_BINDING_PASS_UNDER_ENTRY_AND_MEMORY_PRECONDITIONS"&&abi.whole_source_inverse_equal===true,"fixed saved callsite contract");
 const ai=abi.observation.inputs;
 need(abi.observation.complete_postreads_equal===true&&ai.new_source.git_blob===hi.source.git_blob&&ai.new_object.git_blob===hi.object.git_blob&&ai.helper_relation.git_blob==="3936f807a7b4217057fb47cd8006eef3a29215f6"&&ai.helper_original.git_blob==="cf9fac7904fca5dc6b6f699a2ff9001b709271a6","same whole callsite source/object/helper proof chain");
 const site=abi.sites.find(x=>x.function==="f31");need(site&&site.new_target?.name==="f38"&&site.new_target.entry===70373&&eqx(site.whole_caller_range,[56698,58697])&&site.source_block==="choose","same f31 caller/callee binding");
 need(abi_execution.schema==="heptakernel.ready-three-callsite-original-executions.v1","original callsite observation record");
 const ao=abi_execution.attempts.find(x=>x.ordinal===3);
 need(ao&&ao.method.git_blob==="4bcef4112950ee5d94c5228655cdf70ff314e0e7"&&ao.result.git_blob==="e37934c7f9205f8322307a1d0319294975a1342c"&&ao.original_terminal.chunk_id==="9451be"&&ao.original_terminal.exit_code===0&&ao.stderr.bytes===0,"current callsite source/whole result/original successful terminal");

 need(h39.loop_lemma.status==="STRUCTURAL_PREMISES_FOR_INDUCTION_CHECKED"&&h38.trap_unreachability.status==="ENTRY_INTERVALS_EXCLUDE_BOTH_F38_SHIFT_TRAPS","qualified helper termination and checked-shift premises");
 const w=WITNESS.f31,B=-w.frame-16,translate=r=>r.map(n=>n+B),activation=translate(helper.complete_activation_memory.f38_and_nested_f39.covered_span);
 const args=[0,16,32].map(d=>[w.scratch+d,w.scratch+d+8]),result=[w.result_temp,w.result_temp+8];
 need(eqx(activation,[-3792,-1584])&&eqx(site.activation.helper_complete_activation,activation)&&eqx(site.activation.argument_cells,args)&&eqx(site.activation.result_cell,result),"full translated helper activation and actual ABI cells");
 need(site.activation.call_RSP===-1584&&site.activation.helper_RBP===B&&site.activation.normal_return_RSP===-1584&&eqx(site.activation.source_result_cell,[-640,-632]),"exact call stack and pick slot");
 const separate=(a,b)=>a[1]<=b[0]||b[1]<=a[0];
 for(const area of [...args,result,[-8,0],[0,8],[8,16]])need(separate(activation,area),"complete child/parent-cell isolation");
 for(let i=0;i<args.length;i++){need(separate(args[i],result),"argument/output disjoint");for(let j=i+1;j<args.length;j++)need(separate(args[i],args[j]),"argument cell disjoint");}
 const returnSlot=[-w.frame-8,-w.frame],savedBP=[B,B+8];
 need(eqx(site.activation.helper_CALL_return,returnSlot)&&eqx(site.activation.helper_saved_caller_BP,savedBP),"new CALL control cells included");
 const footprint={coordinates:"relative to f31 RBP P",complete_helper_activation:activation,CALL_return_slot:returnSlot,saved_caller_BP:savedBP,f38_locals:translate([-1376,0]),nested_f39_CALL_return:translate([-1384,-1376]),nested_f39_saved_BP:translate([-1392,-1384]),nested_f39_locals:translate([-2192,-1392]),argument_cells:args,result_cell:result,complete_caller_and_child_activation:[-3792,16],only_parent_cell_written_by_helper:result};
 return {
  status:"BOUND_PRIOR_CONDITIONAL_HELPER_RELATION",selector_entry:70373,provider_entry:71924,call_offset:57738,normal_return_continuation:57743,
  source:"d4de068775008199b30699cd89f756220d5b8f6a",object:"ee8035b0ebab314f02a2bfa7f262f80721dd24bd",
  prior_helper_result:"3936f807a7b4217057fb47cd8006eef3a29215f6",prior_helper_execution:"cf9fac7904fca5dc6b6f699a2ff9001b709271a6",prior_helper_terminal:"16cc19",
  prior_callsite_result:"e37934c7f9205f8322307a1d0319294975a1342c",prior_callsite_execution:"9b3128220232a39b4b97c648822153ab573435c2",prior_callsite_terminal:"9451be",
  argument_types:["u64","u64","u64"],result_type:"u64",result_bits:64,selector_result_interval_not_strengthened:["0","18446744073709551615"],
  result_expression:"The same pure HIA f38(a0,a1,a2) value in source and machine relations; not an arbitrary correct black box and not constrained to the provider's u32 result range.",
  preserved_registers:["rbp","rsp"],clobbered_model_registers:["rax","rcx","rdx","rdi","rsi"],clobbered_model_flags:["CF","ZF"],
  footprint,prior_helper_preconditions:clone(helper.preconditions),prior_caller_value_invariant:"Not assumed: the current complete f31 block relation must establish actual argument values.",
  custody_requirement:"Companion observer must pin complete original report/record/source/object bytes, not only these declared identity strings.",
  normal_return_relation:"CALL installs code_bias+57743, the proved callee restores the calling RBP/RSP and consumes that return address, then the actual caller reloads the one result qword. CET, memory and noninterference premises remain explicit."
 };
}

function blockSpec(fun,block){
  const env=new Map(block.params.map(v=>[v.name,variable(fun.name+"."+block.name+"."+v.name,widthOf(v.type))]));
  const type=new Map(block.params.map(v=>[v.name,v.type]));
  let ps=[],assigned=[];const paths=[];
  for(const op of block.ops){
    const a=op.args.map(n=>{need(env.has(n),"HIA live operand");return env.get(n);}),types=op.args.map(n=>type.get(n));let value;
    if(op.op==="const")value=lit(op.value);
    else if(op.op.startsWith("compare.")){
      need(a.length===2&&types[0]===types[1]&&["u64","u32","bool"].includes(types[0])&&op.type==="bool","compare types");
      need(types[0]!=="bool"||["compare.eq","compare.ne"].includes(op.op),"only boolean equality");
      value=cmp(op.op.slice(8),...a);
    }else if(op.op==="bool.and"||op.op==="bool.or"){
      need(a.length===2&&types.every(t=>t==="bool")&&op.type==="bool","bool types");value=op.op==="bool.and"?band(...a):bor(...a);
    }else if(op.op==="bit.and"){
      need(a.length===2&&types.every(t=>t===op.type)&&op.type==="u64","bit and types");value=band(...a);
    }else if(op.op==="int.add.wrap"||op.op==="int.sub.wrap"){
      need(a.length===2&&types.every(t=>t===op.type)&&["u32","u64"].includes(op.type),"wrapping arithmetic types");
      value=arith(op.op.includes(".add.")?"add":"sub",widthOf(op.type),...a);
    }else if(op.op==="int.shr.checked"||op.op==="int.shl.checked"){
      need(a.length===2&&types.every(t=>t==="u64")&&op.type==="u64","checked shift types");
      const guard=cmp("lt",a[1],lit(64));
      paths.push({kind:"trap",condition:pred(ps,not(guard)),assigned:clone(assigned),source_shift:op.name});
      ps=pred(ps,guard);value=shift(op.op.includes(".shr.")?"shr":"shl",...a);
    }else if(op.op==="call"){
      need(fun.name==="f31"&&types.length===3&&types.every(t=>t==="u64")&&op.type==="u64","selector source ABI");value={k:"call_f38",a,b:64};
    }else if(op.op==="int.cast"){
      need(types.length===1&&types[0]==="u32"&&op.type==="u64"&&a[0].b<=32,"widened normalized u32");value=a[0];
    }else throw Error("unsupported source op");
    need(value.b<=widthOf(op.type),"source expression range");
    env.set(op.name,value);type.set(op.name,op.type);assigned.push({name:op.name,offset:fun.slot[op.name].offset,value});
  }
  const term=block.term;
  if(term.kind==="ret")paths.push({kind:"ret",condition:ps,value:env.get(term.value),assigned});
  else if(term.kind==="jump")paths.push({kind:"goto",condition:ps,target:term.target,args:term.args.map(x=>env.get(x)),assigned});
  else {
    need(env.get(term.value)?.b<=1,"source branch boolean");
    for(const [edge,cond] of [[term.yes,env.get(term.value)],[term.no,not(env.get(term.value))]])
      paths.push({kind:"goto",condition:pred(ps,cond),target:edge.target,args:edge.args.map(x=>env.get(x)),assigned:clone(assigned)});
  }
  return {params:Object.fromEntries([...env].filter(([name])=>block.params.some(v=>v.name===name))),values:Object.fromEntries(env),paths};
}

function registerName(name){need(["rax","rcx","rdx","rdi","rsi","rbp","rsp"].includes(name),"fragment register "+name);return name;}
function memkey(p){need(isptr(p)&&Number.isSafeInteger(p.offset)&&p.offset%8===0,"exact nonoverlapping qword cell offset");return p.region+":"+p.offset;}
function stateFor(fun,block=null){
  const w=WITNESS[fun.name],s={regs:{rbp:ptr("frame",0),rsp:ptr("frame",-w.frame)},mem:{},condition:[],assigned:[],writes:[],trace:[],flags:{CF:null,ZF:null},flag_writers:{CF:null,ZF:null},guard_lemmas:[],callee_uses:[],left:false,returned:false};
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

function abstractInstruction(s,ins,fun,block,phase="body"){
  const w=WITNESS[fun.name],e={offset:ins.offset,end:ins.end,op:ins.op,condition:clone(s.condition),register_writes:[],memory_reads:[],memory_writes:[],flags_read:[]};
  const R=o=>readop(s,o,e),W=(o,v)=>writeop(s,o,v,e,fun,block,phase);let control=null;
  if(ins.op==="mov"||ins.op==="movzx"){
    let v=R(ins.src);
    if(ins.op==="movzx"){need(ins.src.kind==="reg"&&ins.src.width===8&&ins.dst.kind==="reg"&&ins.dst.width===32,"movzx exact byte-to-dword");v=low(v,8);}
    W(ins.dst,v);
  }else if(ins.op==="lea"){
    need(ins.dst.kind==="reg"&&ins.dst.width===64,"lea qword destination");W(ins.dst,address(s,ins.src));
  }else if(["and","or","add","sub"].includes(ins.op)){
    need(ins.dst.kind==="reg"&&ins.dst.width===64,"64-bit fragment ALU");const a=R(ins.dst),b=R(ins.src);let v;
    if(isptr(a)){
      need(ins.op==="sub"&&ins.dst.name==="rsp"&&islit(b)&&phase==="prologue"&&BigInt(b.v)===BigInt(w.frame),"only stack allocation pointer arithmetic");
      v=ptr(a.region,a.offset-Number(b.v));flags(s,{k:"unobserved_flag",name:"allocation_CF",b:1},{k:"unobserved_flag",name:"allocation_ZF",b:1},ins.offset,e);
    }else{
      v=ins.op==="and"?band(a,b):ins.op==="or"?bor(a,b):arith(ins.op,64,a,b);
      const cf=ins.op==="and"||ins.op==="or"?zero():ins.op==="sub"?cmp("lt",a,b):bool("carry_add64",a,b);
      flags(s,cf,cmp("eq",v,zero()),ins.offset,e);
    }W(ins.dst,v);
  }else if(ins.op==="cmp"||ins.op==="test"){
    need(ins.dst.width===64,"64-bit comparison");const a=R(ins.dst),b=R(ins.src);
    flags(s,ins.op==="cmp"?cmp("lt",a,b):zero(),cmp("eq",ins.op==="cmp"?a:band(a,b),ins.op==="cmp"?b:zero()),ins.offset,e);
  }else if(ins.op==="setcc"){
    need(ins.dst.kind==="reg"&&ins.dst.width===8,"byte setcc");let c=condition(s,ins.cc,e);
    if(ins.cc==="be"){
      const cf=s.flags.CF,zf=s.flags.ZF;
      if(cf?.k==="lt"&&zf?.k==="eq"&&eqx(cf.a,zf.a))c=cmp("le",...cf.a);
    }W(ins.dst,c);
  }else if(ins.op==="shr"||ins.op==="shl"){
    need(ins.dst.kind==="reg"&&ins.dst.width===64&&ins.src.kind==="reg"&&ins.src.name==="rcx"&&ins.src.width===8,"REX.W shift by CL");
    const a=R(ins.dst),full=getreg(s,{kind:"reg",name:"rcx",width:64}),guard=cmp("lt",full,lit(64));
    need(have(s.condition,guard),"checked shift guard establishes full count <64");
    const hardware=band(low(full,8),lit(63));
    e.checked_count_lemma={full_count:full,hardware_masked_count:hardware,guard,rule:"For unsigned c<64, (low8(c)&63)=c."};
    s.guard_lemmas.push({offset:ins.offset,...e.checked_count_lemma});W(ins.dst,shift(ins.op,a,full));
    s.flags={CF:{k:"unobserved_flag",name:"shift_CF_count_dependent",b:1},ZF:{k:"unobserved_flag",name:"shift_ZF_count_dependent",b:1}};
    e.flags_forget={CF:true,ZF:true,reason:"Sound over-approximation, not a physical flag write: count=0 preserves flags; nonzero counts define some and leave some undefined. Every later flag read must have a new fully modeled writer."};
  }else if(ins.op==="push"){
    need(phase==="prologue"&&ins.src.kind==="reg"&&ins.src.name==="rbp"&&ins.src.width===64,"sole saved BP push");
    const before=s.regs.rsp;need(isptr(before)&&before.region==="frame"&&before.offset===8,"entry SP");
    const value=R(ins.src);s.regs.rsp=ptr("frame",0);s.mem["frame:0"]=value;
    e.register_writes.push({register:"rsp",operand_width:64,value:s.regs.rsp});e.memory_writes.push({address:ptr("frame",0),width:64,value});
  }else if(ins.op==="jcc")control={kind:"conditional",condition:condition(s,ins.cc,e),yes:ins.target,no:ins.end};
  else if(ins.op==="jmp")control={kind:"jump",target:ins.target};
  else if(ins.op==="ud2"){control={kind:"trap"};e.exception_boundary="Stop at UD2; subsequent exception delivery, handler state and its memory writes are outside the model.";}
  else if(ins.op==="call"){
    const contract=fun.callee_contract;
    need(contract?.status==="BOUND_PRIOR_CONDITIONAL_HELPER_RELATION"&&fun.name==="f31"&&block?.name==="choose"&&ins.offset===57738&&ins.target===70373&&ins.end===57743,"sole bound selector CALL");
    liveBlockInvariant(s,fun);
    need(eqx(s.regs.rdi,ptr("frame",w.scratch))&&eqx(s.regs.rsi,ptr("frame",w.result_temp))&&eqx(s.regs.rsp,ptr("frame",-w.frame)),"exact caller argument/result/SP interface");
    const args=[0,16,32].map(d=>{const p=ptr("frame",w.scratch+d),v=s.mem[memkey(p)];need(v&&!isptr(v)&&v.b<=64,"initialized selector u64 input");e.memory_reads.push({address:p,width:64,value:v,through_callee_contract:true});return v;});
    const value={k:"call_f38",a:args,b:64};
    s.mem[memkey(ptr("frame",w.result_temp))]=value;
    e.memory_writes.push({address:ptr("frame",w.result_temp),width:64,value,through_callee_contract:true},{address:ptr("frame",-w.frame-8),width:64,value:ptr("code",ins.end),through_CALL_instruction:true});
    s.writes.push({address:ptr("frame",w.result_temp),width:64,through_callee_contract:true},{address:ptr("frame",-w.frame-8),width:64,through_CALL_instruction:true});
    for(const r of["rax","rcx","rdx","rdi","rsi"])s.regs[r]={k:"unknown_reg",name:"after_f38_"+r,b:64};
    s.flags={CF:null,ZF:null};s.flag_writers={CF:null,ZF:null};
    e.callee_contract={
      helper_result:contract.prior_helper_result,original_terminal:contract.prior_helper_terminal,callsite_result:contract.prior_callsite_result,
      source_function:"f38",call_offset:ins.offset,target:ins.target,normal_return_continuation:ins.end,argument_values:args,result_value:value,
      result_interval_assumed:["0","18446744073709551615"],result_written_only_to:ptr("frame",w.result_temp),
      complete_transitive_footprint:contract.footprint,normal_return_RBP:ptr("frame",0),normal_return_RSP:ptr("frame",-w.frame),
      cleared_registers:contract.clobbered_model_registers,cleared_flags:contract.clobbered_model_flags,
      uniform_code_bias_return:"code_bias + 57743",
      semantic_scope:"Composition of the fixed prior successful helper relation and complete callsite contract. No old proof function or helper instruction is run or re-transferred here."
    };
    s.callee_uses.push({offset:ins.offset,target:ins.target,args,result:value,contract:e.callee_contract});
  }else if(ins.op==="leave"){
    need(!s.left&&eqx(s.regs.rbp,ptr("frame",0))&&eqx(s.regs.rsp,ptr("frame",-w.frame)),"balanced frame before leave");
    need(eqx(s.mem["frame:0"],ptr("caller_bp",0)),"saved BP preserved");
    s.regs.rsp=ptr("frame",8);s.regs.rbp=ptr("caller_bp",0);s.left=true;
    e.memory_reads.push({address:ptr("frame",0),width:64,value:s.mem["frame:0"]});e.register_writes.push({register:"rbp",operand_width:64,value:s.regs.rbp},{register:"rsp",operand_width:64,value:s.regs.rsp});
  }else if(ins.op==="ret"){
    need(s.left&&!s.returned&&eqx(s.regs.rsp,ptr("frame",8))&&eqx(s.mem["frame:8"],ptr("return_ip",0)),"ret consumes unchanged original return address");
    need(Object.hasOwn(s.mem,"output:0"),"return value written");s.regs.rsp=ptr("frame",16);s.returned=true;
    e.memory_reads.push({address:ptr("frame",8),width:64,value:s.mem["frame:8"]});e.register_writes.push({register:"rsp",operand_width:64,value:s.regs.rsp});control={kind:"ret",value:s.mem["output:0"]};
  }else throw Error("unmodeled instruction "+ins.op);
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
  const w=WITNESS[fun.name],names=Object.keys(w.blocks),start=w.blocks[block.name],next=names.indexOf(block.name)+1,end=next<names.length?w.blocks[names[next]]:w.end;
  const boundary=new Map(Object.entries(w.blocks).map(([name,pc])=>[pc,name]));
  const queue=[{pc:start,state:stateFor(fun,block),visited:[]}],paths=[],edges=[];let steps=0;
  while(queue.length){
    const item=queue.pop();let {pc,state:s,visited}=item;
    for(;;){
      need(++steps<2000,"finite block relation traversal");
      if(visited.length&&boundary.has(pc)){
        liveBlockInvariant(s,fun);
        const target=boundary.get(pc),dst=fun.blocks.find(x=>x.name===target);
        const args=dst.params.map(v=>{const x=s.mem["frame:"+fun.slot[v.name].offset];need(x&&!isptr(x),"initialized outgoing block value");return x;});
        paths.push({kind:"goto",target,args,condition:s.condition,assigned:s.assigned,trace:s.trace,writes:s.writes,guard_lemmas:s.guard_lemmas,callee_uses:s.callee_uses});break;
      }
      need(pc>=start&&pc<end&&!visited.includes(pc),"only acyclic within-block instruction paths");
      const ins=index.get(pc);need(ins&&ins.end<=end,"whole instruction in HIA block range");
      visited=[...visited,pc];const control=abstractInstruction(s,ins,fun,block);
      if(control?.kind==="conditional"){
        for(const [target,c] of [[control.yes,control.condition],[control.no,not(control.condition)]]){
          const branch=clone(s);branch.condition=pred(branch.condition,c);
          edges.push({from:pc,to:target,condition:c,path_condition:branch.condition});
          queue.push({pc:target,state:branch,visited});
        }break;
      }
      if(control?.kind==="jump"){edges.push({from:pc,to:control.target,condition:one(),path_condition:s.condition});pc=control.target;continue;}
      if(control?.kind==="ret"||control?.kind==="trap"){
        if(control.kind==="trap")liveBlockInvariant(s,fun);
        if(control.kind==="ret"){
          need(eqx(s.regs.rbp,ptr("caller_bp",0))&&eqx(s.regs.rsp,ptr("frame",16)),"return frame/register relation");
          need(s.writes.filter(x=>x.address.region==="output").length===1&&eqx(s.mem["frame:-8"],ptr("output",0)),"single qword result write and stable output pointer");
        }
        paths.push({kind:control.kind,...(control.kind==="ret"?{value:control.value}:{}),condition:s.condition,assigned:s.assigned,trace:s.trace,writes:s.writes,guard_lemmas:s.guard_lemmas,callee_uses:s.callee_uses});break;
      }
      edges.push({from:pc,to:ins.end,condition:one(),path_condition:s.condition});pc=ins.end;
    }
  }
  const spec=blockSpec(fun,block),used=new Set();
  const signature=p=>({kind:p.kind,condition:p.condition,...(p.kind==="goto"?{target:p.target,args:p.args}:p.kind==="ret"?{value:p.value}:{}),assigned:p.assigned});
  need(paths.length===spec.paths.length,"complete terminal path count "+fun.name+"."+block.name);
  const matches=[];
  for(const p of paths){
    const at=spec.paths.findIndex((expected,i)=>!used.has(i)&&eqx(signature(p),signature(expected)));
    need(at>=0,"whole symbolic path/assignment relation "+fun.name+"."+block.name+" "+JSON.stringify(signature(p)));
    used.add(at);matches.push({machine_path:matches.length,source_path:at,kind:p.kind,condition:p.condition,all_assignment_values_equal:true,all_edge_arguments_or_return_equal:true});
  }
  const covered=[...new Set(paths.flatMap(p=>p.trace.map(x=>x.offset)))].sort((a,b)=>a-b),expected=[...index.values()].filter(i=>i.offset>=start&&i.offset<end).map(i=>i.offset);
  need(eqx(covered,expected),"all block instruction bytes covered");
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
  ranges.push({kind:"saved_output",low:-8,high:0});const maxParams=Math.max(...fun.blocks.map(b=>b.params.length),3);
  for(let i=0;i<maxParams;i++)ranges.push({kind:"scratch",low:w.scratch+i*16,high:w.scratch+i*16+8});
  ranges.push({kind:"callee_result",low:w.result_temp,high:w.result_temp+8});
  for(const a of ranges)need(a.low>=-w.frame&&a.high<=0&&a.low%8===0&&a.high===a.low+8,"aligned disjoint qword frame interval");
  for(let i=0;i<ranges.length;i++)for(let j=i+1;j<ranges.length;j++)need(ranges[i].high<=ranges[j].low||ranges[j].high<=ranges[i].low,"disjoint frame cells");
  return {frame_bytes:w.frame,ranges,saved_BP:{low:0,high:8},return_address:{low:8,high:16},external_arguments_and_result_disjoint_from_complete_activation_and_control:"Required precondition, not discovered runtime authority."};
}

function verifyEntryAndEdges(fun,index){
 const w=WITNESS[fun.name],rows=[...index.values()].filter(i=>i.offset>=w.entry&&i.offset<w.end),prev=new Map(rows.map(i=>[i.offset,[]]));
 const targets=i=>i.op==="jcc"?[i.target,i.end]:i.op==="jmp"?[i.target]:["ret","ud2"].includes(i.op)?[]:[i.end];
 const boundaries=new Set(Object.values(w.blocks));
 for(const i of rows)for(const to of targets(i)){
  if(prev.has(to))prev.get(to).push(i.offset);
  else throw Error("full f31 control edge outside the complete function");
  const srcBlock=Object.entries(w.blocks).filter(([,at])=>at<=i.offset).at(-1);
  if(srcBlock&&to>=w.blocks.start&&to<w.end){
   const dstBlock=Object.entries(w.blocks).filter(([,at])=>at<=to).at(-1);
   need(srcBlock[0]===dstBlock[0]||boundaries.has(to),"no branch into another HIA block interior");
  }
 }
 const prologue=rows.filter(i=>i.offset<w.blocks.start);
 need(prologue.length>0&&eqx(prev.get(w.entry),[]),"unique external entry has no internal predecessor");
 for(let i=1;i<prologue.length;i++)need(eqx(prev.get(prologue[i].offset),[prologue[i-1].offset]),"linear prologue without interior entry");
 need(eqx(prev.get(w.blocks.start),[prologue.at(-1).offset]),"start invariant receives only complete prologue");
 need(rows.filter(i=>i.op==="call").length===1&&index.get(w.call)?.op==="call"&&index.get(w.call).target===70373&&index.get(w.call).end===57743,"sole composed selector call");
 return {entry:w.entry,prologue_instruction_offsets:prologue.map(i=>i.offset),source_start:w.blocks.start,no_internal_entry_or_prologue_reentry:true,no_cross_block_interior_branch:true,all_nonterminal_caller_edges_stay_within_full_function:true,callee_interface:{from:w.call,to:70373,normal_continuation:57743},predecessors:Object.fromEntries([...prev].filter(([at])=>at<=w.blocks.start))};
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
  need(o.raw_hex.length*4===o.encoded_width&&[8,32,64].includes(o.encoded_width)&&o.operation_width===64,"exact immediate widths");
  let value=0n;for(let i=o.raw_hex.length-2;i>=0;i-=2)value=(value<<8n)|BigInt("0x"+o.raw_hex.slice(i,i+2));
  const sign=1n<<BigInt(o.encoded_width-1),signed=value&sign?value-(1n<<BigInt(o.encoded_width)):value;
  need(exactInteger(o.unsigned_value)===value&&exactInteger(o.signed_value)===signed,"lossless current fragment immediate annotation");
  const effective=o.interpretation==="sign_extend"?signed:o.interpretation==="bit_pattern"?value:null;
  need(effective!==null&&exactInteger(o.effective_value)===(effective&U64),"encoded effective immediate modulo 2^64");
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



function normalizeDecoders(prefix,suffix){
 need(prefix.schema==="heptakernel.ready-selector-three-caller-prefix-data-decode.v1"&&prefix.status==="FIXED_PREFIX_RAW_DECODE_AND_EXPLICIT_LISTING_JOIN_PASS"&&prefix.complete_postreads_equal===true,"fixed prior prefix decoder completion");
 need(prefix.instruction_count===760&&prefix.prefix_bytes===4675&&prefix.instructions.length===760,"complete original prefix inventory");
 need(suffix.schema==="heptakernel.ready-selector-f31-suffix-data-decode.v1"&&suffix.status==="FIXED_F31_SUFFIX_RAW_DECODE_AND_SAVED_PREFIX_JOIN_PASS"&&suffix.complete_postreads_equal===true,"new suffix decoder completion");
 need(suffix.instruction_count===154&&suffix.instructions.length===154&&suffix.interval.start===57743&&suffix.interval.end===58697&&suffix.interval.bytes===954,"complete new suffix inventory");
 for(const r of[prefix,suffix])need(r.inputs.object.git_blob==="ee8035b0ebab314f02a2bfa7f262f80721dd24bd"&&r.inputs.source.git_blob==="d4de068775008199b30699cd89f756220d5b8f6a","same complete object/source binding");
 need(suffix.inputs.prefix.git_blob==="9539d9afa5e2c395fa8d4f2f7863892bdcb3f520"&&suffix.source_binding.name==="f31"&&eqx(suffix.source_binding.complete_machine_interval,[56698,58697]),"same original prefix and complete source function");
 const first=prefix.instructions.filter(r=>r.prefix==="f31"),rows=[...first,...suffix.instructions];
 need(first.length===177&&rows.length===331&&first.at(-1).text_offset===57738&&suffix.instructions[0].text_offset===57743,"exact disjoint CALL-continuation join");
 const out=[];let next=WITNESS.f31.entry;
 for(const r of rows){
  need(r.text_offset===next&&r.next_offset===r.text_offset+r.size&&r.size>=1&&r.size<=15&&/^(?:[0-9a-f]{2})+$/.test(r.raw_hex)&&r.raw_hex.length===r.size*2,"continuous complete whole-function instruction bytes");
  need(r.operand_order==="semantic destination/lhs first"&&r.encoding.legacy_prefixes.length===0,"fixed encoding subset");
  need(r.encoding.rex===null||r.encoding.rex.byte===72&&r.encoding.rex.W===1&&r.encoding.rex.R===0&&r.encoding.rex.X===0&&r.encoding.rex.B===0,"exact REX subset");
  const x={function:"f31",offset:r.text_offset,end:r.next_offset,size:r.size,raw_hex:r.raw_hex,op:r.mnemonic};
  if(["mov","movabs","movzbl","lea","cmp","test","and","or","add","sub","shr","shl"].includes(r.mnemonic)){
   need(r.operands.length===2,"two explicit operands");x.dst=operand(r.operands[0]);x.src=operand(r.operands[1]);
   if(r.mnemonic==="movabs")x.op="mov";if(r.mnemonic==="movzbl")x.op="movzx";
   if(x.op!=="movzx"&&x.op!=="lea"&&x.src.kind==="reg")need(x.src.width===x.dst.width||["shl","shr"].includes(x.op)&&x.src.width===8,"matching operand widths");
   if(x.op==="or")need(x.offset===58549&&x.raw_hex==="4809c8"&&eqx(x.dst,{kind:"reg",name:"rax",width:64})&&eqx(x.src,{kind:"reg",name:"rcx",width:64})&&r.flags.constant.CF===0&&r.flags.constant.OF===0&&r.flags.undefined.includes("AF"),"sole exact 64-bit OR and flag annotation");
  }else if(["setb","setbe","sete","setne"].includes(r.mnemonic)){
   need(r.operands.length===1,"SETcc operand count");x.op="setcc";x.cc=r.mnemonic.slice(3);x.dst=operand(r.operands[0]);
  }else if(["je","jb","jmp","call"].includes(r.mnemonic)){
   need(r.operands.length===1&&r.operands[0].kind==="relative_target","relative control operand");
   const rel=r.operands[0],disp=immediateValue(rel.encoding);
   need([8,32].includes(rel.encoding.encoded_width)&&Number.isSafeInteger(Number(disp.value)),"exact signed relative displacement");
   need(r.control.target===rel.text_offset&&r.control.target===r.next_offset+Number(disp.value),"relative control arithmetic");x.target=r.control.target;
   if(r.mnemonic==="je"||r.mnemonic==="jb"){x.op="jcc";x.cc=r.mnemonic.slice(1);need(r.control.kind==="conditional_branch"&&r.control.fallthrough===r.next_offset,"conditional fallthrough");}
   else need(r.control.kind===(r.mnemonic==="call"?"direct_call":"direct_jump"),"relative control kind");
  }else if(r.mnemonic==="push"){
   need(r.operands.length===1&&r.stack_effect.rsp_change===-8,"PUSH operand");x.src=operand(r.operands[0]);
  }else{
   need(["leave","ret","ud2"].includes(r.mnemonic)&&r.operands.length===0,"selected zero-operand operation");
   if(r.mnemonic==="ud2")need(r.control.kind==="trap"&&r.control.trap==="#UD","UD2 annotation");
   if(r.mnemonic==="ret")need(r.control.kind==="return","RET annotation");
  }
  const expected=x.op==="setcc"||x.op==="jcc"?(x.cc==="b"?["CF"]:x.cc==="be"?["CF","ZF"]:["ZF"]):[];
  need(eqx([...r.flags.read].sort(),expected.sort()),"complete explicit flags-read annotation");
  out.push(x);next=r.next_offset;
 }
 need(next===WITNESS.f31.end&&out.length===331&&out.reduce((n,r)=>n+r.size,0)===1999,"complete f31 decoded extent");
 for(const [op,count] of [["call",1],["ud2",7],["leave",2],["ret",2],["or",1]])need(out.filter(i=>i.op===op).length===count,"complete "+op+" instruction inventory");
 const starts=new Set(out.map(i=>i.offset));
 for(const i of out)if(i.target!==undefined){
  if(i.op==="call")need(i.offset===57738&&i.end===57743&&i.target===70373,"sole exact selector CALL");
  else need(starts.has(i.target),"full function branch reaches an exact instruction start");
 }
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
 if(expr.k==="call_f38"){need(a.length===3&&a.every(x=>x.b<=64),"composed selector arguments");return {k:"call_f38",a,b:64};}
 if(expr.k==="sub64")return arith("sub",64,...a);
 if(expr.k==="shr64"||expr.k==="shl64"){
  if(islit(a[1])&&BigInt(a[1].v)>=64n)return {...clone(expr),a};
  return shift(expr.k==="shr64"?"shr":"shl",...a);
 }
 if(expr.k==="low")return low(a[0],expr.n);
 throw Error("unsupported composed expression "+expr.k);
}
function pathSignature(p){return {kind:p.kind,condition:p.condition,...(p.kind==="goto"?{target:p.target,args:p.args}:p.kind==="ret"?{value:p.value}:{}),assigned:p.assigned};}
function composeEntryRelations(fun,blocks){
 const byName=new Map(blocks.map(b=>[b.name,b]));
 const initial=fun.params.map(v=>variable(fun.name+".entry."+v.name,widthOf(v.type)));
 const queue=[{name:"start",args:initial,condition:[],route:[],relations:[],callees:[]}],terminal=[],discarded=[];let states=0;
 const budget={count:0};
 while(queue.length){
  const item=queue.pop();need(++states<=128&&!item.route.includes(item.name),"finite acyclic complete source CFG");
  const proof=byName.get(item.name),source=fun.blocks.find(b=>b.name===item.name);
  need(proof&&source&&item.args.length===source.params.length,"complete source block interface");
  const bindings=Object.fromEntries(source.params.map((p,i)=>[fun.name+"."+item.name+"."+p.name,item.args[i]]));
  for(const match of proof.all_matches){
   const sp=proof.source_paths[match.source_path],mp=proof.machine_paths[match.machine_path];
   need(eqx(pathSignature(sp),pathSignature(mp)),"block correspondence remains exact at composition");
   const sub=x=>substituteExpression(x,bindings,budget);
   const sourceCondition=sp.condition.map(sub),machineCondition=mp.condition.map(sub);
   need(eqx(sourceCondition,machineCondition),"equal instantiated branch predicates");
   let condition=clone(item.condition);for(const c of sourceCondition)condition=pred(condition,c);
   const route=[...item.route,item.name];
   const assignments=sp.assigned.map(x=>({...x,value:sub(x.value)})),machineAssignments=mp.assigned.map(x=>({...x,value:sub(x.value)}));
   need(eqx(assignments,machineAssignments),"equal instantiated complete source assignments");
   const calls=mp.callee_uses.map(c=>{
    const args=c.args.map(sub),value=sub(c.result),sourcePick=assignments.find(x=>x.name==="pick");
    need(sourcePick&&eqx(value,sourcePick.value)&&value.k==="call_f38"&&value.b===64&&eqx(value.a,args),"source call matches actual argument qwords and result term");
    return {call_offset:c.offset,target:c.target,normal_return_continuation:57743,source_arguments:args,machine_arguments:clone(args),same_full_u64_result:value,prior_helper_result:c.contract.helper_result,prior_helper_terminal:c.contract.original_terminal};
   });
   const callees=[...item.callees,...calls];need(callees.length<=1,"at most one source selector call along a complete route");
   const relations=[...item.relations,{block:item.name,source_path:match.source_path,machine_path:match.machine_path,parameter_bindings:bindings,instantiated_assignments:assignments}];
   if(condition.some(x=>islit(x)&&x.v==="0")){
    discarded.push({route,kind:sp.kind,condition,reason:"Only a literal false or exact predicate/complement contradiction excludes this composed path. All raw local paths remain checked."});continue;
   }
   if(sp.kind==="goto"){
    const args=sp.args.map(sub);need(eqx(args,mp.args.map(sub)),"equal instantiated parallel edge arguments");
    queue.push({name:sp.target,args,condition,route,relations,callees});
   }else if(sp.kind==="ret"){
    const value=sub(sp.value);need(eqx(value,sub(mp.value))&&islit(value)&&["0","65"].includes(value.v),"complete caller normal return equals source 0 or 65");
    terminal.push({kind:"ret",source_block:item.name,source_value:value,machine_result_qword:clone(value),condition,route,relations,callee_uses:callees,source_and_machine_equal:true,original_RBP_RSP_and_return_address_restored:true});
   }else{
    need(sp.kind==="trap"&&mp.trace.at(-1).op==="ud2","matched source trap and exact UD2");
    terminal.push({kind:"trap",source_block:item.name,source_shift:sp.source_shift,machine_trap_offset:mp.trace.at(-1).offset,condition,route,relations,callee_uses:callees,source_and_machine_equal:true,exception_handler_effects_outside_model:true});
   }
  }
 }
 need(terminal.some(p=>p.kind==="ret"&&p.callee_uses.length===1)&&terminal.some(p=>p.kind==="ret"&&p.source_value.v==="0")&&terminal.some(p=>p.kind==="ret"&&p.source_value.v==="65"),"both caller return values and actual callee composition represented");
 return {entry_parameters:fun.params.map((p,i)=>({...p,symbol:initial[i]})),visited_block_states:states,substitution_nodes:budget.count,entry_to_terminal_paths:terminal,constant_excluded_paths:discarded,method:"Finite induction over all six HIA blocks: every assigned expression, branch predicate and parallel edge value is first equal for source and machine; typed simultaneous substitution composes entry values, the bound f38 result and all normal returns or checked-shift exception boundaries.",trap_scope:"All seven checked-shift operations are modeled. Trap paths are matched, not globally declared unreachable; no upstream f14/f30/f32 guard is assumed.",callee_scope:"The sole f38 call is composed using its fixed prior complete conditional theorem. Its result remains an unrestricted normalized u64 expression; only f31's own return blocks establish 0 or 65."};
}


function proveIR(parsed,ir,contract){
 const fun=clone(parsed.fun);fun.callee_contract=contract;
 const index=new Map(ir.map(i=>[i.offset,i]));
 need(index.size===331,"331 unique complete instruction starts");
 const control=verifyEntryAndEdges(fun,index),layout=frameLayout(fun),entry=prologue(fun,index);
 const blocks=fun.blocks.map(b=>blockMachine(fun,b,index));
 const covered=[...entry.trace.map(t=>t.offset),...blocks.flatMap(b=>b.instruction_offsets)].sort((a,b)=>a-b);
 need(eqx(covered,ir.map(i=>i.offset))&&new Set(covered).size===331,"complete disjoint source-block/prologue instruction partition");
 for(const b of blocks)for(const p of b.machine_paths.filter(p=>p.kind==="ret"))need(islit(p.value)&&["0","65"].includes(p.value.v),"each local normal return is the exact source constant");
 const composition=composeEntryRelations(fun,blocks);
 const observed=new Set(),edgeKey=(from,to)=>from+"->"+to;
 for(const t of entry.trace)observed.add(edgeKey(t.offset,t.end));
 for(const b of blocks){
  for(const edge of b.all_CFG_edges)observed.add(edgeKey(edge.from,edge.to));
  for(const path of b.machine_paths){
   const last=path.trace.at(-1);
   if(path.kind==="ret")observed.add(edgeKey(last.offset,"return"));
   if(path.kind==="trap")observed.add(edgeKey(last.offset,"#UD"));
   for(const call of path.callee_uses)observed.add(edgeKey(call.offset,call.target));
  }
 }
 const edges=[];
 for(const i of ir){
  const targets=i.op==="jcc"?[i.target,i.end]:i.op==="jmp"?[i.target]:i.op==="call"?[i.target,i.end]:i.op==="ret"?["return"]:i.op==="ud2"?["#UD"]:[i.end];
  for(const to of targets){
   need(observed.has(edgeKey(i.offset,to)),"complete raw CFG edge covered by full relation");
   const coverage=to==="#UD"?"architectural_trap_boundary":to==="return"?"normal_function_return":i.op==="call"&&to===i.target?"bound_callee_contract":"within_full_f31";
   edges.push({function:"f31",from:i.offset,to,coverage,...(i.op==="call"&&to===i.end?{requires_bound_callee_normal_return:true}:{})});
  }
 }
 need(edges.length===observed.size,"no additional unaccounted CFG edge");
 const flagReads=blocks.flatMap(b=>b.machine_paths.flatMap((path,pathIndex)=>path.trace.flatMap(t=>t.flags_read.map(f=>({function:"f31",block:b.name,path:pathIndex,instruction:t.offset,flag:f.flag,writer:f.writer,value:f.value})))));
 need(flagReads.length>0&&flagReads.every(f=>index.has(f.writer)),"every consumed flag has a current full-function writer");
 const calls=blocks.flatMap(b=>b.machine_paths.flatMap(p=>p.callee_uses));
 need(calls.length===2&&calls.every(c=>c.offset===57738&&c.target===70373&&c.result.b===64),"same unique selector CALL occurs on both choose branch paths");
 const completeActivation={coordinates:"relative to f31 RBP",caller_locals:[-1584,0],caller_saved_BP:[0,8],caller_incoming_return:[8,16],selector_and_nested_provider:contract.footprint.complete_helper_activation,covered_span:contract.footprint.complete_caller_and_child_activation,scope:"Includes every transitive frame and control cell, including the read-only incoming return. External regions must avoid this complete interval."};
 const writes={coordinates:"relative to f31 RBP except external output",caller_locals:[-1584,0],caller_saved_BP:[0,8],helper_and_nested_provider_activation:contract.footprint.complete_helper_activation,external_result:{region:"output",offset:0,bytes:8},scope:"Conservative transitive may-write set under normal execution. Includes CALL return slots, saved BPs and all child locals. Exception delivery after UD2 is outside the relation."};
 return {function:"f31",source_function:{byte_offset:fun.byte,bytes:Buffer.byteLength(fun.raw),parameters:fun.params,result:fun.result,effects:fun.effects},entry,layout,control,blocks,entry_relation:composition,instruction_count:331,bytes:1999,HIA_blocks:6,source_statement_count:fun.blocks.reduce((n,b)=>n+b.ops.length,0),complete_CFG_edges:edges,CFG_edge_count:edges.length,flags_read_relations:flagReads,flags_proof_scope:"This method transfers every full-f31 CF/ZF read from a current writer. Prior prefix-only and helper-only flags reports do not qualify the new suffix.",callee_contract:contract,complete_activation_memory:completeActivation,combined_may_write_footprint:writes,all_source_assignments_and_parallel_edge_values_equal:true,all_entry_to_return_or_trap_relations_equal:true,actual_CALL_argument_values_equal_source_call:true,selector_result_not_narrowed_below_u64:true,all_raw_instructions_and_edges_covered:true,checked_shift_traps_matched:true,all_traps_unreachable_claimed:false,undefined_or_forgotten_flags_observed:false,callee_effects_composed_from_fixed_prior_theorem:true,normal_return_values:["0","65"]};
}


const PRECONDITIONS=[
 "Only the complete fixed source d4de0687 and whole f31 [56698,58697) in the fixed object ee8035b0 are related. The caller starts at 56698 with two u64 values in the internal 16-byte-stride argument vector and a writable 8-byte result destination.",
 "x86-64 long mode, 64-bit address size, little-endian qwords and exactly the decoded ISA fragment; CET shadow stack is disabled. All code offsets use one immutable uniform code bias without wrap.",
 "Each instruction fetch, caller stack probe, f38/f39 probes, argument load, frame/control load or store and output store completes normally with canonical mapped accessible addresses, required permissions and lifetime. There is no arithmetic wrap in address construction or platform/alignment fault.",
 "External arguments and output are physically isolated from code and complete transitive activation [-3792,16) relative to f31 RBP. This includes the caller incoming return [8,16), not just may-write cells. Child arguments/results are exactly the separately checked disjoint frame cells; physical aliases through different virtual addresses are excluded.",
 "Within each symbolic memory region, qword offsets are multiples of 8, so modeled cells are equal or disjoint. A region base may be unaligned only under the normal-access premise. Distinct abstract regions obey the stated physical separation.",
 "No interrupt, signal, concurrent mutation, asynchronous transition, reentrant entry or entry into a function interior occurs. Full code and argument/frame ownership remain stable throughout the invocation.",
 "Every premise of the fixed prior helper result 3936f807 and its complete activation/normal-return contract is retained. It proves the same pure HIA f38 function and normal control restoration for typed u64 inputs; it does not justify narrowing its result to the private provider's u32 range.",
 "CALL installs code_bias+57743; the composed helper relation restores RBP/RSP, writes only its one parent result qword outside its own activation and returns there. Other modeled GPRs and flags are forgotten. The caller's actual result reload and all subsequent instructions are checked afresh.",
 "Checked-shift failures are matching UD2 exception boundaries. The state changes of architectural exception delivery, handlers and later execution are outside this relation. Arbitrary direct f31 inputs are not assumed to satisfy upstream f14/f30/f32 guards.",
 "The reported normal return values 0 or 65 follow from f31's own constant return blocks. This relation alone does not establish any wider scheduler, CAS, IRQ, rollback or kernel-level guarantee."
];
export function proveFullF31(source,prefixReport,suffixReport,calleeBundle){
 const parsed=parseFullF31(source),ir=normalizeDecoders(prefixReport,suffixReport);
 const contract=bindCalleeContract(parsed,calleeBundle),result=proveIR(parsed,ir,contract),controls=[];
 for(const [name,offset,edit]of[
  ["replace_boolean_OR_with_AND",58549,i=>{need(i.op==="or","control OR site");i.op="and";}],
  ["reload_wrong_selector_result_cell",57743,i=>{need(i.op==="mov"&&i.src.kind==="mem"&&i.src.displacement===-1072,"control result reload");i.src.displacement=-1088;}],
  ["replace_unsigned_suffix_shift_guard",58474,i=>{need(i.op==="jcc"&&i.cc==="b","control suffix shift guard");i.cc="e";}]
 ]){
  const altered=clone(ir),row=altered.find(i=>i.offset===offset);need(row,"synthetic control site");edit(row);
  let error=null;try{proveIR(parsed,altered,contract);}catch(e){error=String(e.message);}
  need(error!==null,"negative control must refuse "+name);controls.push({name,offset,status:"REFUSED",reason:error,scope:"Synthetic normalized metadata only; no modified binary is admitted, loaded or executed."});
 }
 return {schema:"heptakernel.ready-selector-complete-f31-block-relation.v1",status:"CONDITIONAL_FIXED_COMPLETE_F31_REFINEMENT_PASS",preconditions:PRECONDITIONS,...result,semantic_negative_controls:controls,
 proof_method:"All 331 exact caller instructions are related to six HIA blocks. The fixed prior helper proof is instantiated at the one internal CALL using the checked physical frame geometry and actual symbolic arguments; all volatile model registers/flags are cleared on return. Complete entry-to-return/trap induction uses exact source/machine assignment, condition and edge equality.",
 trust_boundary:["Whole original sources, object, decoder reports, helper/callsite results and their successful terminal records must be bound by the companion observer; declared identity strings alone are insufficient.","The independently reviewed restricted decoders supply raw instruction semantics. This method checks widths, exact integer annotations, every consumed CF/ZF value, frame/control invariants and source expression correspondence.","The stated memory, entry, isolation, machine-mode and prior helper conditions remain premises, not observed runtime facts."],
 not_proved:["Actual stack mapping, hardware entry, dynamic alias/IRQ/CAS/rollback authority, a guest boot or whole kernel behavior.","General compiler correctness or another object admitted only by a matching byte substring.","An upstream scheduler policy domain for arbitrary direct f31 inputs, or a global absence of checked-shift exceptions."],
 scope:{target_execution:0,CPU_emulation:0,concrete_CPU_test_inputs:0,object_loading:0,old_project_method_calls:0,old_decoder_calls:0,old_helper_proof_calls:0,compiler_calls:0,native_units:0,guest_boots:0,refs_written:0}};
}
