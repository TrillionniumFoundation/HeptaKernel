(function reviewOwnerF2SplitIndependent(T,I){
"use strict";
const PINS={"parent":{"bytes":88356,"sha256":"7a94ef6c9c7cd9e150731c4d953c7ba58f4f0f8bf40722c9880753972ec4eb45","git_blob":"5fd48d0d22791820616d90bac2c79e0609dba785","mode":420},"source":{"bytes":88614,"sha256":"9fee6753e091718e40d56ce727108f54870287ffa94cb140b5a607c91f465c6c","git_blob":"f7b0e623f1bcf5caca6ec70c18674f7872d6ff70","mode":420},"inverse":{"bytes":1913,"sha256":"f218f4fd9abf6271c134617d16850320f3886ffd1daf418481258b6bc9be8e7d","git_blob":"b60a8b8c899a524d354e01013abe12ff9400ee86","mode":420},"author_inert":{"bytes":1772,"sha256":"2294e8a3f71da5654fc86e56a55ef5ec64eaf7444db616d46494c39d7b25ff1c","git_blob":"bd041ac7da1c9f03ac7fb3068a1ae414275813ec","mode":420}};
let checks=0;const check=(ok,n)=>{if(!ok)throw Error("Independent f2 split: "+n);checks++;};
const same=(a,b)=>I.canonical(a)===I.canonical(b);
check(same(Object.keys(T).sort(),Object.keys(PINS).sort()),"exact roles");
for(const [role,pin] of Object.entries(PINS))check(typeof T[role]==="string"&&same(I.identity(T[role]),pin),"whole input "+role);
const syntax=(function readSelectedMutationSyntax(s){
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
}),types=(function checkSelectedMutationTypes(parsed,check){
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
const p=syntax(T.parent),s=syntax(T.source),inv=JSON.parse(T.inverse);
check(p.order.length===27&&s.order.length===27&&same(p.order,s.order),"same27 functions");
check(T.parent.slice(0,T.parent.indexOf("fn f0("))===T.source.slice(0,T.source.indexOf("fn f0(")),"header profile exports identical");
check(inv.edits.length===1&&inv.edits[0].before==="","exact single insertion");
check(same(inv.parent,PINS.parent)&&same(inv.candidate,PINS.source),"inverse complete identities");
const e=inv.edits[0],at=e.offset_bytes;
check(Number.isSafeInteger(at)&&at>=0&&I.utf8(T.parent.slice(0,at)).length===at,"ASCII byte coordinate");
check(T.parent.slice(0,at)+e.after+T.parent.slice(at)===T.source,"complete forward");
check(T.source.slice(at,at+e.after.length)===e.after&&T.source.slice(0,at)+T.source.slice(at+e.after.length)===T.parent,"complete reverse");
check(I.utf8(e.after).length===258&&PINS.source.bytes-PINS.parent.bytes===258,"only258 inserted bytes");
check(T.parent.slice(0,at).endsWith("  topok:bool = bool.and(ss0,dd0)\n"),"split immediately after topok");
check(e.after.split("\n").filter(Boolean).length===2&&e.after.startsWith("  jump split_geometry(")&&e.after.includes("\nblock split_geometry("),"only jump and block declaration");
const retained=[];
for(const name of p.order)if(name!=="f2"){check(p.functions[name].raw===s.functions[name].raw,"whole original function "+name);retained.push({name,identity:I.identity(p.functions[name].raw)});}
const a=p.functions.f2,b=s.functions.f2;
check(a.raw.split("\n")[0]===b.raw.split("\n")[0],"f2 signature and effects preserved");
check(same(b.blockOrder,[a.blockOrder[0],"split_geometry",...a.blockOrder.slice(1)]),"only one local block added");
const relative=at-a.offset;
check(a.raw.slice(0,relative)+e.after+a.raw.slice(relative)===b.raw,"whole f2 forward");
check(b.raw.slice(0,relative)+b.raw.slice(relative+e.after.length)===a.raw,"exact flattened f2 raw bytes");
for(const block of a.blockOrder.slice(1))check(same(a.blocks[block],b.blocks[block]),"unchanged successor block "+block);
check(b.blocks.start.terminal.kind==="jump"&&b.blocks.start.edges.length===1&&b.blocks.start.edges[0].target==="split_geometry","single unconditional edge");
const first=b.blocks.start,second=b.blocks.split_geometry,edge=first.edges[0];
check(first.ops.length===12&&second.ops.length===54&&a.blocks.start.ops.length===66,"12+54 assignment split");
check(same(first.ops.concat(second.ops),a.blocks.start.ops),"all original definitions in exact order");
check(same(second.terminal,a.blocks.start.terminal)&&same(second.edges,a.blocks.start.edges),"original branch and both targets unchanged");
const prefixEnv=new Map(first.parameters.map(x=>[x.name,x.type]));
for(const op of first.ops){check(op.lhs!=="_"&&!prefixEnv.has(op.lhs),"pure prefix SSA definition");prefixEnv.set(op.lhs,op.type);}
const locals=new Set(),free=new Set(),externalUses=[];
for(let n=0;n<second.ops.length;n++){
 const op=second.ops[n];
 for(let j=0;j<op.args.length;j++)if(!locals.has(op.args[j])){free.add(op.args[j]);externalUses.push({instruction:n,operand:j,name:op.args[j],type:prefixEnv.get(op.args[j])});}
 if(op.lhs!=="_")locals.add(op.lhs);
}
for(const arg of [second.terminal.value,...second.edges.flatMap(x=>x.args)].filter(Boolean))if(!locals.has(arg)){free.add(arg);externalUses.push({instruction:"terminator",name:arg,type:prefixEnv.get(arg)});}
check(second.parameters.length===12&&edge.args.length===12&&free.size===12,"exact12 live values");
check(same([...free].sort(),second.parameters.map(x=>x.name).sort()),"all and only live values passed");
const bindings=second.parameters.map((q,n)=>{
 check(edge.args[n]===q.name&&prefixEnv.has(q.name)&&prefixEnv.get(q.name)===q.type,"identity positional binding "+q.name);
 return{position:n,name:q.name,type:q.type,argument:edge.args[n],external_uses:externalUses.filter(x=>x.name===q.name).length};
});
check(same(second.parameters,inv.parameters),"inverse records actual parameters");
check(bindings.filter(x=>x.type==="bool").length===1&&bindings.at(-1).name==="topok"&&bindings.at(-1).type==="bool","eleven u64 plus topok bool");
for(const use of externalUses)check(use.type!==undefined,"all cross-block uses resolved "+use.name);
const beforeTypes=checks;types(s,check);const typeChecks=checks-beforeTypes;
const blocks=[];
for(const name of s.order){
 const f=s.functions[name];
 check(f.maxWords<=16,"whole-unit physical16 "+name);
 for(const bn of f.blockOrder){const v=f.blocks[bn];check(v.ops.length<=64,"whole-unit assignment64 "+name+"/"+bn);blocks.push({function:name,block:bn,assignments:v.ops.length,IR_including_terminator:v.lines.length,physical_words:v.parameters.length});}
 check(same(p.functions[name].calls,f.calls),"call sites and order unchanged "+name);
}
const callers=s.order.filter(name=>s.functions[name].calls.some(c=>c.function==="f2"));
check(callers.length===0,"no internal caller of f2");
const f2CFG={};
for(const name of b.blockOrder)f2CFG[name]=b.blocks[name].edges.map(x=>x.target);
const seen=new Set(),visiting=new Set();
function dfs(n){check(!visiting.has(n),"f2 CFG acyclic");if(seen.has(n))return;visiting.add(n);for(const d of f2CFG[n])dfs(d);visiting.delete(n);seen.add(n);}
dfs(b.entry);check(seen.size===b.blockOrder.length,"f2 blocks all reachable");
check(first.edges[0].args.join(",")===second.parameters.map(x=>x.name).join(","),"contracted CFG identity substitution");
function cost(tree,name,stack=[]){
 check(!stack.includes(name),"cost call graph acyclic");
 const f=tree.functions[name],child=f.calls.map(x=>cost(tree,x.function,[...stack,name]));
 return{instructions:f.localIR+child.reduce((n,x)=>n+x.instructions,0),blocks:f.localBlocks+child.reduce((n,x)=>n+x.blocks,0),depth:1+Math.max(0,...child.map(x=>x.depth))};
}
const oldCost=cost(p,"f2"),newCost=cost(s,"f2");
check(newCost.instructions===oldCost.instructions+1&&newCost.blocks===oldCost.blocks+1&&newCost.depth===oldCost.depth,"only one jump/block cost");
check(s.functions.f26.raw===p.functions.f26.raw,"f26 unchanged exact body");
const p26=cost(p,"f26"),n26=cost(s,"f26");
check(same(p26,n26)&&n26.instructions===1132&&n26.blocks===183&&n26.depth===4,"f26 closure unchanged1132/183/4");
const total=x=>({functions:x.order.length,blocks:x.order.reduce((n,k)=>n+x.functions[k].localBlocks,0),IR:x.order.reduce((n,k)=>n+x.functions[k].localIR,0),max_assignments:Math.max(...x.order.flatMap(k=>x.functions[k].blockOrder.map(n=>x.functions[k].blocks[n].ops.length))),max_physical_words:Math.max(...x.order.map(k=>x.functions[k].maxWords))});
const parentTotal=total(p),candidateTotal=total(s);
check(candidateTotal.IR===parentTotal.IR+1&&candidateTotal.blocks===parentTotal.blocks+1,"whole unit only extra control edge");
check(candidateTotal.max_assignments===54&&candidateTotal.max_physical_words===12,"whole unit54/12 maxima");
check(newCost.instructions<=65536&&newCost.blocks<=8192&&newCost.depth<=4,"original global limits retained");
check(T.author_inert.includes("function splitOwnerF2Start(parent,I)")&&!T.author_inert.includes("h_process"),"author retained as inert text");
return{
 schema:"heptakernel.owner-f2-block-split.independent-review.v1",status:"STATIC_STRUCTURE_PASS_NO_SUBJECT_EXECUTION",
 input_identities:PINS,
 summary:{checks,type_SSA_checks:typeChecks,functions:27,complete_other_functions_preserved:26,source_bytes:PINS.source.bytes,inserted_bytes:258,inserted_jumps:1,inserted_blocks:1,transferred_live_values:12,cross_block_uses:externalUses.length,new_memory_or_effect_operations:0,old_f2_assignment_block:66,new_f2_assignment_blocks:[12,54],whole_unit_max_assignments:54,whole_unit_max_physical_words:12,author_runs:0,parent21427_replays:0,subject_executions:0,H:0,main:0},
 parent_totals:parentTotal,candidate_totals:candidateTotal,
 complete_inverse:{offset_bytes:at,exact_insertion:e.after,parent_identity:PINS.parent,candidate_identity:PINS.source,flattened_f2_identity:I.identity(a.raw),new_f2_identity:I.identity(b.raw),full_forward_reverse:true},
 exact_live_bindings:bindings,all_cross_block_uses:externalUses,retained_functions:retained,
 new_f2_CFG:f2CFG,cost:{parent_f2:oldCost,new_f2:newCost,unchanged_f26:n26,method:"Conservative sum of every IR line and every call site over the acyclic f2/f26 closures. The added jump consumes one IR and one block; no new callee or parameter widening."},
 all_unit_blocks:blocks,
 conclusions:{
  equivalence:"Delete the sole inserted jump/declaration to obtain every original f2 byte. Positional identity bindings carry precisely the12 live prefix values into the unchanged suffix. Original side-effect order, branch condition and all successor blocks are retained.",
  structure:"The previous66-assignment f2.start blocker is removed; every block in the complete27-function source is now at most54 assignments and every scalar parameter list at most12 physical words.",
  unaffected_closures:"No function calls f2; every other function and call site remains exact. f26's1132/183/4 bound is unchanged.",
  boundaries:"This is pure text/type/SSA/CFG and integer cost analysis. It is not execution of the author, compiler, parser, HIA/VM, native or guest subject. No physical/IRQ provenance, publication, deployment or runtime qualification is created.",
  source_changes_by_peer:0
 }
};
})
