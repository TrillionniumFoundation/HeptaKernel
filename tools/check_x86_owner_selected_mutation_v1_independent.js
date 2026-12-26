(function reviewSelectedMutationIndependent(T,I){
"use strict";
const PINS={"source":{"bytes":88356,"sha256":"7a94ef6c9c7cd9e150731c4d953c7ba58f4f0f8bf40722c9880753972ec4eb45","git_blob":"5fd48d0d22791820616d90bac2c79e0609dba785","mode":420},"parent":{"bytes":80191,"sha256":"3ff3e187925fafd4daccae1e89aadb32baecf1afdd5b825c015c81f16f7093fd","git_blob":"727763b5328ddfd92fbb1a9892d16e03154e43e4","mode":420},"inverse":{"bytes":17188,"sha256":"9c55668654667914530ae8633ae48856375bb7aee28c4079b0971641b1eb729f","git_blob":"69a9920f6292457be9fd6f7b815617d06fca236a","mode":420},"abi":{"bytes":12060,"sha256":"ec3b1182c7ea92bffae9177dfd69aa5024ba24300bb8128d5484ca76b348019b","git_blob":"1567d4c767fbef8915ffd5879c38bf75b4d37a87","mode":420},"cases":{"bytes":686985,"sha256":"26dd44300e8936927f0d4a22f95e61677388d07b274c52573f6013ef12e67f43","git_blob":"141527c173856fcb1c10224031c843b0553ff970","mode":420},"parent_cases":{"bytes":445526,"sha256":"4bb57c36cad051fc92ea58b7161eaa5fc9567add0d9613c2293702abf1a416e6","git_blob":"65250147f364da82d1db58160c3ffe6100c9622d","mode":420},"model":{"bytes":8352,"sha256":"238fb732b21120d434dc56761b7a71c26e1c41cf81b758545df6f92ce9545e12","git_blob":"5cb12075fc2710cfa8e27edc6e3fdeb250b4589f","mode":420},"independent_parent_checker":{"bytes":38567,"sha256":"e1d00e9fb7b8b2ac202806aa59b508bb2787f313f010ee8ab98f12b68270e177","git_blob":"615bc61591daecd8f33f2cef60a2d5c3eb282a77","mode":420}};
let checks=0;const check=(ok,name)=>{if(!ok)throw Error("Independent f26: "+name);checks++;};
const same=(a,b)=>I.canonical(a)===I.canonical(b);
check(same(Object.keys(T).sort(),Object.keys(PINS).sort()),"exact input roles");
for(const [role,pin] of Object.entries(PINS))check(typeof T[role]==="string"&&same(I.identity(T[role]),pin),"complete input "+role);
const readSyntax=(function readSelectedMutationSyntax(s){
 const result={functions:{},order:[]},rx=/^fn (f\d+)\([^\n]*\n[\s\S]*?^end(?:\n|$)/gm;let m;
 function params(t){if(!t)return[];return t.split(",").map(x=>{const z=/^(\w+):(u64|u32|bool)$/.exec(x);if(!z)throw Error("parameter "+x);return{name:z[1],type:z[2]};});}
 while((m=rx.exec(s))){
  const raw=m[0],lines=raw.trimEnd().split("\n"),h=/^fn (f\d+)\(([^)]*)\) -> \((u64|u32|bool)\) effects\(([^)]*)\) entry\((\w+)\)$/.exec(lines[0]);
  if(!h||result.functions[h[1]])throw Error("function header");
  const f={name:h[1],raw,offset:m.index,parameters:params(h[2]),returns:h[3],effects:h[4].split(","),entry:h[5],blocks:{},blockOrder:[],calls:[]};let b;
  for(const line of lines.slice(1,-1)){
   if(!line)continue;const a=/^block (\w+)\(([^)]*)\)$/.exec(line);
   if(a){if(f.blocks[a[1]])throw Error("duplicate block");b={name:a[1],parameters:params(a[2]),lines:[],ops:[],edges:[]};f.blocks[b.name]=b;f.blockOrder.push(b.name);}
   else{
    if(!b||!/^  \S/.test(line))throw Error("block instruction");
    const x=line.trim();b.lines.push(x);const z=/^(?:(\w+):(u64|u32|bool)|(_)) = ([\w.]+)\(([^)]*)\)(?: (\{.*\}))?$/.exec(x);
    const args=t=>t?t.split(","):[];
    if(z){const op={lhs:z[1]||"_",type:z[2]||null,op:z[4],args:args(z[5]),attr:z[6]||null};b.ops.push(op);if(op.op==="call"){const c=/^\{"function":"(f\d+)"\}$/.exec(op.attr||"");if(!c)throw Error("call attr");op.function=c[1];f.calls.push({function:c[1],block:b.name,args:op.args});}}
    else{
     if(b.terminal)throw Error("multiple terminators");
     let t;
     if((t=/^branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)$/.exec(x))){b.terminal={kind:"branch",value:t[1]};b.edges=[{target:t[2],args:args(t[3])},{target:t[4],args:args(t[5])}];}
     else if((t=/^jump (\w+)\(([^)]*)\)$/.exec(x))){b.terminal={kind:"jump"};b.edges=[{target:t[1],args:args(t[2])}];}
     else if((t=/^ret\((\w+)\)$/.exec(x)))b.terminal={kind:"ret",value:t[1]};
     else throw Error("unreviewed line "+x);
    }
   }
  }
  f.localIR=f.blockOrder.reduce((n,k)=>n+f.blocks[k].lines.length,0);f.localBlocks=f.blockOrder.length;
  f.maxBlockIR=Math.max(...f.blockOrder.map(k=>f.blocks[k].lines.length));f.maxWords=Math.max(f.parameters.length,...f.blockOrder.map(k=>f.blocks[k].parameters.length));
  result.functions[f.name]=f;result.order.push(f.name);
 }
 return result;
});
const checkTypes=(function checkSelectedMutationTypes(parsed,check){
 const F=parsed.functions;
 for(const name of parsed.order){
  const f=F[name];
  check(!!f.blocks[f.entry],"entry exists "+name);
  check(JSON.stringify(f.parameters)===JSON.stringify(f.blocks[f.entry].parameters),"entry signature "+name);
  check(f.maxWords<=16,"physical16 "+name);
  for(const bn of f.blockOrder){
   const b=f.blocks[bn],env=new Map();
   for(const p of b.parameters){check(!env.has(p.name),"parameter uniqueness");env.set(p.name,p.type);}
   const type=n=>{check(env.has(n),"SSA visible "+name+"/"+bn+"/"+n);return env.get(n);};
   check(!!b.terminal&&b.lines.length===b.ops.length+1,"one terminal "+name+"/"+bn);
   check(new RegExp("^"+b.terminal.kind+"(?: |\\()").test(b.lines.at(-1)),"terminal last");
   for(const op of b.ops){
    const ts=op.args.map(type),out=t=>check(op.type===t,"result type "+op.op),numeric=t=>["u32","u64"].includes(t);
    if(op.op==="const"){
     const m=/^\{"value":(0|[1-9][0-9]*)\}$/.exec(op.attr||"");check(!!m&&ts.length===0&&numeric(op.type),"constant shape");
     check(BigInt(m[1])<(1n<<BigInt(op.type==="u64"?64:32)),"full unsigned constant");
    }else if(op.op==="call"){
     const fn=F[op.function];check(!!fn&&ts.length===fn.parameters.length,"call arity");
     ts.forEach((t,i)=>check(t===fn.parameters[i].type,"call argument type"));out(fn.returns);check(fn.effects.every(e=>f.effects.includes(e)),"call effects subset");
    }else{
     check(op.attr===null,"no undeclared intrinsic attributes");
     if(["bit.and","bit.or","int.add.wrap","int.sub.wrap"].includes(op.op)){check(ts.length===2&&numeric(ts[0])&&ts[0]===ts[1],"scalar binary types");out(ts[0]);}
     else if(["bool.and","bool.or"].includes(op.op)){check(ts.length===2&&ts.every(t=>t==="bool"),"boolean inputs");out("bool");}
     else if(/^compare\.(eq|ne|lt|le|gt|ge)$/.test(op.op)){check(ts.length===2&&ts[0]===ts[1],"comparison types");out("bool");}
     else if(op.op==="x86.atomic.cmpxchg64"){check(ts.length===3&&ts.every(t=>t==="u64"),"CAS64 inputs");out("u64");check(["privilege","atomic","read","write"].every(e=>f.effects.includes(e)),"CAS64 effects");}
     else if(op.op==="x86.fence.mfence")check(ts.length===0&&op.lhs==="_"&&op.type===null,"fence shape");
     else if(op.op==="x86.msr.read"){check(ts.length===1&&ts[0]==="u32","MSR index");out("u64");}
     else if(op.op==="x86.mmio.read32"){check(ts.length===1&&ts[0]==="u64","MMIO address");out("u32");}
     else if(op.op==="x86.rflags.read"){check(ts.length===0,"RFLAGS arity");out("u64");}
     else throw Error("Unreviewed static opcode "+op.op);
    }
    if(op.lhs!=="_"){check(!env.has(op.lhs),"single assignment "+name+"/"+bn+"/"+op.lhs);env.set(op.lhs,op.type);}
   }
   if(b.terminal.kind==="branch")check(type(b.terminal.value)==="bool","branch bool");
   if(b.terminal.kind==="ret")check(type(b.terminal.value)===f.returns,"return type");
   for(const edge of b.edges){
    check(!!f.blocks[edge.target],"CFG target");
    const ps=f.blocks[edge.target].parameters;check(ps.length===edge.args.length,"CFG arity");
    edge.args.forEach((v,i)=>check(type(v)===ps[i].type,"CFG argument type"));
   }
  }
 }
 return true;
});
const checkGraph=(function checkSelectedMutationGraph(parsed,check){
 const F=parsed.functions,cost={},active=new Set(),closureSet=new Set();
 function collect(n,path=[]){check(!path.includes(n),"acyclic reachable call graph "+n);if(closureSet.has(n))return;closureSet.add(n);for(const c of F[n].calls)collect(c.function,[...path,n]);}
 collect("f26");
 for(const name of closureSet){
  const f=F[name],seen=new Set(),path=new Set();
  function visit(n){check(!path.has(n),"acyclic CFG "+name+"/"+n);if(seen.has(n))return;path.add(n);for(const e of f.blocks[n].edges)visit(e.target);path.delete(n);seen.add(n);}
  visit(f.entry);check(seen.size===f.blockOrder.length,"all blocks reachable "+name);
 }
 function sum(n){
  if(cost[n])return cost[n];check(!active.has(n),"acyclic calls "+n);active.add(n);
  const f=F[n],children=f.calls.map(c=>sum(c.function));active.delete(n);
  return cost[n]={instructions:f.localIR+children.reduce((s,c)=>s+c.instructions,0),blocks:f.localBlocks+children.reduce((s,c)=>s+c.blocks,0),depth:1+Math.max(0,...children.map(c=>c.depth)),local_IR:f.localIR,local_blocks:f.localBlocks,call_sites:f.calls.length};
 }
 sum("f26");const closure=Object.keys(cost).sort((a,b)=>Number(a.slice(1))-Number(b.slice(1)));
 const f=F.f26,dom={};for(const n of f.blockOrder)dom[n]=new Set(n===f.entry?[n]:f.blockOrder);
 for(let changed=true;changed;){
  changed=false;
  for(const n of f.blockOrder){
   if(n===f.entry)continue;const parents=f.blockOrder.filter(p=>f.blocks[p].edges.some(e=>e.target===n));
   check(parents.length>0,"reachable predecessor "+n);
   let d=new Set(dom[parents[0]]);for(const p of parents.slice(1))d=new Set([...d].filter(x=>dom[p].has(x)));d.add(n);
   if([...d].sort().join(",")!==[...dom[n]].sort().join(",")){dom[n]=d;changed=true;}
  }
 }
 const mandatory=["registration","quiet","initial_token","select_cell","selected_slot","read_token","read_selected","geometry","snapshot","park_token","park","take_token","take","publish_token","publish","committed_token","committed_state","committed_final"];
 for(const n of mandatory)check(dom.done.has(n),"done dominated by "+n);
 const captured=f.blockOrder.flatMap(n=>f.blocks[n].ops.filter(o=>o.lhs==="selected").map(o=>({block:n,...o})));
 check(captured.length===1&&captured[0].block==="read_selected"&&captured[0].op==="x86.atomic.cmpxchg64"&&captured[0].args.join(",")==="dst,zero,zero","unique selected captured full64");
 check(f.parameters.map(p=>p.name).join(",")==="r,prior,held,current"&&f.parameters.every(p=>p.type==="u64"),"four public u64 arguments");
 for(const n of f.blockOrder)for(const e of f.blocks[n].edges){const j=f.blocks[e.target].parameters.findIndex(p=>p.name==="selected");if(j>=0)check(e.args[j]==="selected","selected exact carrier "+n+"->"+e.target);}
 check(f.blocks.done.parameters.length===1&&f.blocks.done.parameters[0].name==="selected"&&f.blocks.done.ops.length===0&&f.blocks.done.terminal.value==="selected","success returns original selected");
 for(const n of ["refusal","reject","stale","partial","committed_failure"]){
  const b=f.blocks[n];check(b.ops.length===1&&b.ops[0].op==="const"&&b.ops[0].lhs==="status"&&b.ops[0].attr==='{"value":0}'&&b.terminal.value==="status","zero-only failure leaf "+n);
 }
 check(f.blockOrder.filter(n=>f.blocks[n].terminal.kind==="ret").length===6,"all return leaves covered");
 check(f.blocks.selected_slot.ops[0].op==="compare.eq"&&f.blocks.selected_slot.ops[0].args.join(",")==="chosen,dst","actual cell equality before dereference");
 check(f.blocks.read_token.ops.map(o=>o.op).join(",")==="x86.fence.mfence,x86.atomic.cmpxchg64,compare.eq"&&f.blocks.read_token.ops[1].args.join(",")==="e,held,held","held exact sample before selected read");
 check(f.blocks.geometry.ops.filter(o=>o.op==="call").map(o=>o.function+"("+o.args.join(",")+")").join(";")==="f9(current,st);f9(selected,dt)","both complete frame geometries");
 check(!closure.some(n=>["f2","f19","f21","f25"].includes(n)),"no old66 block or acquire/wrapped-f25");
 check(closure.every(n=>Math.max(...F[n].blockOrder.map(b=>F[n].blocks[b].ops.length))<=64),"all reachable assignment blocks at most64");
 check(F.f2.blocks.start.ops.length===66&&F.f2.blocks.start.lines.length===67,"old f2 66 assignments plus terminator retained outside closure");
 check(cost.f26.instructions===1132&&cost.f26.blocks===183&&cost.f26.depth===4,"independent1132/183/4 sum");
 check(cost.f26.instructions<=65536&&cost.f26.blocks<=8192,"unchanged global budget");
 check(f.localIR===139&&f.localBlocks===29&&f.maxBlockIR===13&&Math.max(...f.blockOrder.map(n=>f.blocks[n].ops.length))===12&&f.maxWords===10,"new entry exact shape");
 const f4=F.f4;
 check(f4.blocks.choose.lines.at(-1)==="branch even chosen_b(sb) chosen_a(sa)"&&f4.blocks.chosen_a.terminal.value==="ra"&&f4.blocks.chosen_b.terminal.value==="rb","old f4 returns opposite slot address");
 check(f.blocks.start.lines.some(x=>x==='last:u64 = const() {"value":18446744073709551613}'),"full-u64 UMAX-minus2 source literal");
 check(f.blocks.start.lines.some(x=>x==="prior_ok:bool = compare.le(prior,last)")&&f.blocks.start.lines.some(x=>x==="held_hi:bool = compare.le(held,last)"),"prior and held bounded before memory");
 check(f.blocks.committed_state.lines.some(x=>x==="next:u64 = int.add.wrap(prior,one)"),"single bounded successor");
 return {closure,cost,done_dominators:[...dom.done].sort(),entry_shape:{functions:parsed.order.length,local_IR:f.localIR,blocks:f.localBlocks,max_block_IR_including_terminator:f.maxBlockIR,max_block_assignments:12,max_block_words:f.maxWords},unchanged_unreachable_f2_start:{assignments:66,IR_including_terminator:67},scope:"All-block/all-call-site conservative sums after independent acyclic CFG/call-graph checks; not native code size or measured execution."};
});
const original=readSyntax(T.parent),parsed=readSyntax(T.source),inverse=JSON.parse(T.inverse),abi=JSON.parse(T.abi),cases=JSON.parse(T.cases),parentCases=JSON.parse(T.parent_cases);
check(original.order.length===26&&parsed.order.length===27,"26+1 functions");
check(parsed.order.join(",")===original.order.concat("f26").join(","),"only append f26");
const retained=original.order.map(name=>{check(original.functions[name].raw===parsed.functions[name].raw,"whole preserved "+name);return{name,identity:I.identity(original.functions[name].raw)};});
check(T.source.split("\n")[0]===T.parent.split("\n")[0],"same kernel-tlb profile");
check(T.source.split("\n")[1]===T.parent.split("\n")[1].replace(/\)$/,""+",f26)"),"only new export");
check(inverse.edits.length===2&&inverse.local_f25_derivation.edits.length===31,"2 full+31 local edits");
function apply(text,edits,label){
 const states=[];let now=text;
 for(let n=0;n<edits.length;n++){
  const e=edits[n],prior=now;check(Number.isSafeInteger(e.offset)&&e.offset>=0&&e.offset<=now.length,"edit offset "+label);
  check(now.slice(e.offset,e.offset+e.before.length)===e.before,"exact old span "+label+"/"+n);
  if(e.before==="")check(e.offset===now.length,"append offset exact");
  now=now.slice(0,e.offset)+e.after+now.slice(e.offset+e.before.length);
  states.push({ordinal:n,offset:e.offset,offset_utf8_bytes:I.utf8(prior.slice(0,e.offset)).length,before:I.identity(prior),after:I.identity(now)});
 }
 const forward=now;
 for(let n=edits.length-1;n>=0;n--){
  const e=edits[n];check(now.slice(e.offset,e.offset+e.after.length)===e.after,"exact inverse span "+label+"/"+n);
  now=now.slice(0,e.offset)+e.before+now.slice(e.offset+e.after.length);check(same(I.identity(now),states[n].before),"whole inverse state "+label+"/"+n);
 }
 check(now===text,"whole inverse original "+label);return{forward,states};
}
const whole=apply(T.parent,inverse.edits,"whole"),local=apply(original.functions.f25.raw,inverse.local_f25_derivation.edits,"local");
check(whole.forward===T.source,"complete whole forward");
check(local.forward===parsed.functions.f26.raw,"complete f25->f26 forward");
check(same(I.identity(original.functions.f25.raw),inverse.local_f25_derivation.parent_body)&&same(I.identity(parsed.functions.f26.raw),inverse.local_f25_derivation.child_body),"whole function identities");
const beforeTypes=checks;checkTypes(parsed,check);const typeChecks=checks-beforeTypes;
const beforeGraph=checks,graph=checkGraph(parsed,check),graphChecks=checks-beforeGraph;
check(abi.entry.physical_words===4&&abi.entry.arguments.map(x=>x.name).join(",")==="r,prior,held,current","ABI four carriers");
check(same(abi.bounds.conservative_entry_cost,{instructions:1132,blocks:183,depth:4}),"ABI exact conservative bound");
check(abi.bounds.instruction_fuel===65536&&abi.bounds.block_fuel===8192&&abi.bounds.frames===4&&abi.bounds.compiler_parameter_limit===16,"original limits");
check(abi.bounds.source_bytes===I.identity(T.source).bytes&&abi.bounds.source_bytes_limit===131072,"source byte cap");
check(abi.lease.entry_does_not_acquire&&abi.lease.entry_does_not_advance_epoch&&abi.lease.entry_does_not_release,"lease obligations explicit");
check(abi.return_contract.zero.includes("publication")&&abi.return_contract.zero.includes("quarantine"),"zero after publication contract explicit");
check(T.independent_parent_checker.includes("function independentMutationEvent(c)"),"independent parent manual reference retained without evaluation");
const eventModel=eval(T.model);
check(cases.cases.length===380&&parentCases.cases.length===314,"fixed380 and parent314");
const fields=["arguments","registration_words","triad_words","epoch_value","hardware","perturbations"];
for(let n=0;n<314;n++){
 const c=cases.cases[n],p=parentCases.cases[n];
 check(c.origin.parent_ordinal===n&&c.origin.parent_id===p.id&&c.id==="parent:"+p.id,"parent ordinal/id "+n);
 check(c.origin.removed_selected_argument===p.arguments[4]&&c.arguments.length===4&&same(c.arguments,p.arguments.slice(0,4)),"remove only fifth carrier "+n);
 for(const f of fields.slice(1))check(same(c[f],p[f]),"whole retained input "+n+"/"+f);
 check(c.classification===p.classification,"retained class "+n);
}
const classCounts={},causeCounts={},results=[],summaries=[],external=[];
let functionalComparisons=0,frameReturns=0,publishedZero=0,partialZero=0;
for(let n=0;n<cases.cases.length;n++){
 const c=cases.cases[n],r=eventModel(c);results.push(r);
 classCounts[c.classification]=(classCounts[c.classification]||0)+1;causeCounts[r.internal_cause_u64]=(causeCounts[r.internal_cause_u64]||0)+1;
 for(const [field,value] of Object.entries(c.expected)){if(field==="reference_scope")continue;check(same(r[field],value),"independent functional "+n+"/"+field);functionalComparisons++;}
 check(r.returned_frame_u64==="0"||r.returned_frame_u64===r.selected_frame_observed,"return retained capture "+n);
 if(r.returned_frame_u64!=="0"){frameReturns++;check(r.publication_by_call&&r.parked_by_call&&r.taken_by_call,"successful mutation stages "+n);check(BigInt(r.returned_frame_u64)%16n===0n&&BigInt(r.returned_frame_u64)<(1n<<30n),"full return frame bound "+n);}
 if(r.publication_by_call&&r.returned_frame_u64==="0"){publishedZero++;check(r.internal_cause_u64==="14","postpublication zero classified "+n);}
 if(r.internal_cause_u64==="13"){partialZero++;check(r.returned_frame_u64==="0","partial always zero "+n);}
 check(same(r.registration_words,c.registration_words),"registration immutable "+n);
 check(r.used_perturbations.length+r.unreached_perturbations.length===(c.perturbations||[]).length,"all hooks accounted "+n);
 const sameValueOutside=r.events.filter(e=>e.kind==="RMW"&&e.matched&&!e.value_changed&&!e.observed_held).length;
 const summary={ordinal:n,id:c.id,classification:c.classification,input_identity:I.identity(I.canonical(c)),returned_frame_u64:r.returned_frame_u64,selected_frame_observed:r.selected_frame_observed,internal_cause_u64:r.internal_cause_u64,epoch_value:r.epoch_value,triad_words:r.triad_words,publication_by_call:r.publication_by_call,parked_by_call:r.parked_by_call,taken_by_call:r.taken_by_call,park_undone_by_call:r.park_undone_by_call,changed_value_CAS:r.changed_value_CAS,modeled_RMW_operations:r.modeled_RMW_operations,matched_same_value_RMW:r.matched_same_value_RMW,same_value_RMW_outside_observed_held:sameValueOutside,own_value_changes_outside_observed_held:r.own_writes_outside_observed_held,used_perturbations:r.used_perturbations,unreached_perturbations:r.unreached_perturbations,event_sequence_identity:I.identity(I.canonical(r.events))};
 summaries.push(summary);if(c.classification.includes("external-counterexample")||(r.publication_by_call&&r.returned_frame_u64==="0"))external.push(summary);
}
check(frameReturns===165&&cases.cases.length-frameReturns===215,"165 frames215 zeros");
check(publishedZero===6&&partialZero===12,"published and partial zero cases retained");
check(same(classCounts,{stable:281,interference:28,"external-counterexample":5,"stable-new":49,"selection-interference":11,"external-counterexample-new":6}),"all380 classification counts");
const named=id=>{const n=cases.cases.findIndex(c=>c.id===id);check(n>=0,"named case exists "+id);return{input:cases.cases[n],output:results[n]};};
let x=named("new:selected-must-not-be-rereplaced");check(x.output.returned_frame_u64==="0"&&x.output.selected_frame_observed==="2096976"&&x.output.triad_words[1]==="2096992","no replacement by later slot value");
x=named("new:return-original-not-current-slot");check(x.output.returned_frame_u64==="2096992"&&x.output.triad_words[1]==="2096976","success returns original captured value after external slot change");
x=named("new:token-read-gap-zero");check(x.output.events.some(e=>e.kind==="RMW"&&e.label==="read_selected"&&e.matched&&!e.value_changed&&!e.observed_held&&e.requires_RW),"same-value CAS remains RW across external lease gap");
x=named("new:full-owner-not-low32");check(x.output.returned_frame_u64==="0"&&x.output.selected_frame_observed===null,"full owner equality prevents selected read");
x=named("full-generation:8");check(x.output.returned_frame_u64!=="0"&&x.output.triad_words[2]==="18446744073709551614","max predecessor has bounded successor");
for(const id of ["full-generation:9","full-generation:10"]){x=named(id);check(x.output.returned_frame_u64==="0"&&x.output.modeled_RMW_operations===0,"exhaustion rejected before modeled memory "+id);}
return{
 schema:"heptakernel.owner-selected-mutation.independent-peer.v1",status:"STATIC_FINITE_DATA_PASS_NO_SUBJECT_EXECUTION",
 input_identities:PINS,
 summary:{checks,type_and_SSA_checks:typeChecks,CFG_cost_and_value_flow_checks:graphChecks,functional_field_comparisons:functionalComparisons,parent_functions_preserved:26,new_functions:1,whole_edits:2,local_edits:31,cases:380,parent_inputs:314,new_inputs:66,frame_returns:frameReturns,zero_returns:215,partial_zero:partialZero,published_zero:publishedZero,conservative_IR:1132,conservative_blocks:183,frames:4,source_bytes:88356,public_u64_words:4,author_checker_runs:0,author_model_runs:0,subject_executions:0,H:0,main:0},
 retained_functions:retained,whole_inverse_states:whole.states,local_inverse_states:local.states,
 static_graph:graph,classification_counts:classCounts,internal_model_cause_counts:causeCounts,case_summaries:summaries,counterexamples_and_published_zero:external,
 conclusions:{
  entry:"Four full-u64 inputs R/prior/held/current. The same captured selected frame is returned only at done; every ordinary failure leaf returns zero.",
  cell_vs_frame:"f4 returns the parity-derived slot address. Equality precedes exact held check and selected CAS read. The returned value is the frame word, never the cell address.",
  state_on_zero:"No zero-writes promise. Park/undo, partial transfer and own publication can precede zero. The caller must quarantine; retry/release/reset/reclamation is not authorized.",
  CAS_reads:"CMPXCHG64 sampling requires RW memory and carries read/write effects, including matched0→0. Changed-value counts are not write-effect counts.",
  concurrency:"Finite external perturbations retain post-sample changes and forbidden epoch-reset counterexamples. The protocol is cooperative; no cross-address atomic snapshot, NMI/SMP/DMA exclusion or after-return stability is proved.",
  cost:"Conservative whole-block and call-site sums are valid over the independently checked acyclic13-function f26 closure. Old f2 has66 assignments+1 terminator and is outside that closure; no whole-file ordinary-VM qualification is claimed.",
  model:"Own BigInt event model only. Immutable registration validation/platform sampling are coalesced; event identities are reproducible data, not HIA instructions or physical observations.",
  boundary:"No source modification, assembly/compiler/Python/HIA/VM/native/guest/hardware/producer/default/main activity. Parent independent checker source was read but not evaluated."
 },
 checker_development_notes:["The initial peer acyclicity assertion included the unchanged looping f13 outside the f26 closure; it was narrowed to the actual closure.","Per-block assignment counts and IR counts including terminators are reported separately. These corrections changed only this unpublished peer checker."]
};
})
