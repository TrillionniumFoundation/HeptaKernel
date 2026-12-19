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


const WITNESS={
 f12:{entry:22013,end:23664,full_end:25073,call:23659,frame:2224,scratch:-2224,result_temp:-1712,blocks:{start:22105,decode:22816,check:23147,choose:23603},exits:{invalid:24993},call_block:"choose",expected_parameters:5},
 f10:{entry:25073,end:27052,full_end:27612,call:27047,frame:1808,scratch:-1808,result_temp:-1296,blocks:{start:25179,topology:25669,idlemode:26102,runningmode:26315,checkblock:26696,preempt:26909},exits:{blockpath:27446,invalid:27572},call_block:"preempt",expected_parameters:6},
 f31:{entry:56698,end:57743,full_end:58697,call:57738,frame:1584,scratch:-1584,result_temp:-1072,blocks:{start:56748,choose:57682},exits:{invalid:58657},call_block:"choose",expected_parameters:2}
};
const widthOf=t=>t==="u64"?64:t==="u32"?32:1;
function parsePrefixHIA(source){
 need(typeof source==="string"&&source.length===85613&&/^[\x00-\x7f]*$/.test(source),"bounded complete ASCII source");
 const whole=sourceFunctions(source),selected=[];
 for(const name of Object.keys(WITNESS)){
  const original=whole.find(f=>f.name===name);need(original,"selected complete function");
  const f=bodyData(original),w=WITNESS[name];
  need(f.entry==="start"&&f.result==="u64"&&f.params.length===w.expected_parameters&&f.params.every(p=>p.type==="u64"),"caller entry ABI");
  need(eqx(f.blocks.slice(0,Object.keys(w.blocks).length).map(b=>b.name),Object.keys(w.blocks)),"complete prefix source block order");
  f.variables=f.order;f.slot=Object.fromEntries(f.order.map(x=>[x.name,x]));
  f.selected_blocks=f.blocks.filter(b=>Object.hasOwn(w.blocks,b.name));
  for(const name of Object.keys(w.exits))need(f.blocks.some(b=>b.name===name),"named exit source block");
  let calls=0;
  for(const b of f.selected_blocks){
   let stop=false;const retained=[];
   for(const op of b.ops){
    need(!stop,"no source operations visited after boundary");
    const o={...op,attrs:op.attributes};
    need(o.name&&["const","compare.lt","compare.le","compare.eq","compare.ne","bool.and","bit.and","int.sub.wrap","int.shr.checked","int.shl.checked","call"].includes(o.op),"pure prefix source operation");
    if(o.op==="const"){
     const m=/^\{"value":([0-9]+)\}$/.exec(o.attrs||"");
     need(m&&o.args.length===0&&o.type==="u64","exact unsigned decimal constant");
     o.value=BigInt(m[1]).toString();need(BigInt(o.value)<=U64,"u64 constant");
    }else if(o.op==="call"){
     need(b.name===w.call_block&&o.attrs==='{"function":"f38"}'&&o.args.length===3&&o.type==="u64","sole selector boundary ABI");
     calls++;stop=true;
    }else need(o.attrs===null,"no unmodeled source attribute");
    retained.push(o);if(stop)break;
   }
   b.prefix_ops=retained;
   if(b.name===w.call_block)need(stop,"boundary block must reach selector call");
   else need(!stop&&retained.length===b.ops.length,"complete pure nonboundary block");
  }
  need(calls===1,"exactly one source call boundary per prefix");
  selected.push(f);
 }
 return selected;
}
function blockSpec(fun,block){
 const env=new Map(block.params.map(v=>[v.name,variable(fun.name+"."+block.name+"."+v.name,widthOf(v.type))]));
 const type=new Map(block.params.map(v=>[v.name,v.type]));
 let ps=[],assigned=[];const paths=[];
 for(const op of block.prefix_ops){
  const a=op.args.map(n=>{need(env.has(n),"HIA live operand");return env.get(n);}),types=op.args.map(n=>type.get(n));let value;
  if(op.op==="call"){
   need(types.length===3&&types.every(t=>t==="u64")&&op.type==="u64","three u64 boundary operands");
   paths.push({kind:"call_boundary",condition:ps,callee:"f38",args:a,assigned,source_call:op.name});
   return {values:Object.fromEntries(env),paths,boundary_call:op};
  }
  if(op.op==="const")value=lit(op.value);
  else if(op.op.startsWith("compare.")){
   const relation=op.op.slice(8);
   need(a.length===2&&types[0]===types[1]&&["u64","u32","bool"].includes(types[0])&&op.type==="bool","typed compare operands");
   need(types[0]!=="bool"||["eq","ne"].includes(relation),"only equality on source booleans");
   value=cmp(relation,...a);
  }else if(op.op==="bool.and"){
   need(a.length===2&&types.every(t=>t==="bool")&&op.type==="bool","boolean AND types");value=band(...a);
  }else if(op.op==="bit.and"){
   need(a.length===2&&types.every(t=>t==="u64")&&op.type==="u64","bit AND types");value=band(...a);
  }else if(op.op==="int.sub.wrap"){
   need(a.length===2&&types.every(t=>t==="u64")&&op.type==="u64","wrapping subtraction types");value=arith("sub",64,...a);
  }else if(op.op==="int.shr.checked"||op.op==="int.shl.checked"){
   need(a.length===2&&types.every(t=>t==="u64")&&op.type==="u64","checked shift types");
   const guard=cmp("lt",a[1],lit(64));
   paths.push({kind:"trap",condition:pred(ps,not(guard)),assigned:clone(assigned),source_shift:op.name});
   ps=pred(ps,guard);value=shift(op.op.includes(".shr.")?"shr":"shl",...a);
  }else throw Error("unsupported prefix operation");
  need(value.b<=widthOf(op.type),"source expression range");
  env.set(op.name,value);type.set(op.name,op.type);assigned.push({name:op.name,offset:fun.slot[op.name].offset,value});
 }
 const term=block.term;
 need(term.kind==="branch"||term.kind==="jump","nonboundary prefix ends in a source edge");
 if(term.kind==="jump")paths.push({kind:"goto",condition:ps,target:term.target,args:term.args.map(x=>env.get(x)),assigned});
 else for(const [edge,cond]of[[term.yes,env.get(term.value)],[term.no,not(env.get(term.value))]])
  paths.push({kind:"goto",condition:pred(ps,cond),target:edge.target,args:edge.args.map(x=>env.get(x)),assigned:clone(assigned)});
 return {values:Object.fromEntries(env),paths,boundary_call:null};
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
  need(p.region!=="output","no external result write in a pre-CALL prefix");
  s.mem[memkey(p)]=value;s.writes.push({address:p,width:64});effect.memory_writes.push({address:p,width:64,value});
  if(block&&p.region==="frame"){const local=block.ops.find(x=>fun.slot[x.name].offset===p.offset);if(local)s.assigned.push({name:local.name,offset:p.offset,value});}
}
function requiredFlag(s,name,effect){const f=s.flags[name];need(f&&f.k!=="unobserved_flag","defined observed flag "+name);need(Number.isSafeInteger(s.flag_writers[name]),"known in-block flag writer");effect.flags_read.push({flag:name,value:f,writer:s.flag_writers[name]});return f;}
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
  }else if(["and","add","sub"].includes(ins.op)){
    need(ins.dst.kind==="reg"&&ins.dst.width===64,"64-bit fragment ALU");const a=R(ins.dst),b=R(ins.src);let v;
    if(isptr(a)){
      need(ins.op==="sub"&&ins.dst.name==="rsp"&&islit(b)&&phase==="prologue"&&BigInt(b.v)===BigInt(w.frame),"only stack allocation pointer arithmetic");
      v=ptr(a.region,a.offset-Number(b.v));flags(s,{k:"unobserved_flag",name:"allocation_CF",b:1},{k:"unobserved_flag",name:"allocation_ZF",b:1},ins.offset,e);
    }else{
      v=ins.op==="and"?band(a,b):arith(ins.op,64,a,b);
      const cf=ins.op==="and"?zero():ins.op==="sub"?cmp("lt",a,b):bool("carry_add64",a,b);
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
  else if(ins.op==="ud2")control={kind:"trap"};
  else if(ins.op==="call"){
    need(block?.name===w.call_block&&ins.offset===w.call&&ins.target===70373&&ins.end===w.end,"exact selector CALL boundary");
    liveBlockInvariant(s,fun);
    need(eqx(s.regs.rdi,ptr("frame",w.scratch))&&eqx(s.regs.rsi,ptr("frame",w.result_temp))&&eqx(s.regs.rsp,ptr("frame",-w.frame)),"CALL ABI register relation");
    const args=[0,16,32].map(d=>{const p=ptr("frame",w.scratch+d),v=s.mem[memkey(p)];need(v&&!isptr(v)&&v.b<=64,"initialized CALL u64 argument");return v;});
    e.boundary_interface={callee:"f38",target:70373,normal_return_continuation:ins.end,arguments:args,argument_cells:[0,16,32].map(d=>({offset:w.scratch+d,bytes:8})),result_cell:{offset:w.result_temp,bytes:8},effect_phase:"Before CALL executes. Target/control encoding and ABI values are checked; neither CALL stack effects nor callee instructions are transferred here."};
    control={kind:"call_boundary",callee:"f38",args,source_call:"pick",target:70373,continuation:ins.end};
  }else throw Error("unmodeled pre-CALL instruction "+ins.op);
  for(const access of [...e.memory_reads,...e.memory_writes]){need(access.width===64,"qword footprint width");memkey(access.address);}
  s.trace.push(e);return control;
}
function liveBlockInvariant(s,fun){
  const w=WITNESS[fun.name];
  need(!s.left&&!s.returned&&eqx(s.regs.rbp,ptr("frame",0))&&eqx(s.regs.rsp,ptr("frame",-w.frame)),"live block frame registers preserved");
  need(eqx(s.mem["frame:-8"],ptr("output",0))&&eqx(s.mem["frame:0"],ptr("caller_bp",0))&&eqx(s.mem["frame:8"],ptr("return_ip",0)),"live block output and saved-control cells preserved");
  need(s.writes.every(x=>x.address.region!=="output"),"no result write before a return path");
}



function pathSignature(p){
 return {kind:p.kind,condition:p.condition,...(p.kind==="goto"?{target:p.target,args:p.args}:p.kind==="call_boundary"?{callee:p.callee,args:p.args,source_call:p.source_call}:{}),assigned:p.assigned};
}
function blockMachine(fun,block,index){
 const w=WITNESS[fun.name],names=Object.keys(w.blocks),start=w.blocks[block.name],next=names.indexOf(block.name)+1,end=next<names.length?w.blocks[names[next]]:w.end;
 const boundary=new Map(Object.entries({...w.blocks,...w.exits}).map(([name,pc])=>[pc,name]));
 const queue=[{pc:start,state:stateFor(fun,block),visited:[]}],paths=[],edges=[];let steps=0;
 const finish=(s,data)=>paths.push({...data,condition:s.condition,assigned:s.assigned,trace:s.trace,writes:s.writes,guard_lemmas:s.guard_lemmas,live_frame_invariant_checked:true});
 while(queue.length){
  let {pc,state:s,visited}=queue.pop();
  for(;;){
   need(++steps<6000,"finite block relation traversal");
   if(visited.length&&boundary.has(pc)){
    liveBlockInvariant(s,fun);
    const target=boundary.get(pc),dst=fun.blocks.find(x=>x.name===target);
    need(dst,"known complete source boundary block");
    const args=dst.params.map(v=>{const x=s.mem["frame:"+fun.slot[v.name].offset];need(x&&!isptr(x),"initialized outgoing block parameter");return x;});
    finish(s,{kind:"goto",target,args,target_offset:pc,coverage:Object.hasOwn(w.blocks,target)?"internal_block":"outside_prefix_block_interface"});break;
   }
   need(pc>=start&&pc<end&&!visited.includes(pc),"acyclic instructions remain within one declared source block");
   const ins=index.get(pc);need(ins&&ins.end<=end,"complete instruction within block interval");
   visited=[...visited,pc];const control=abstractInstruction(s,ins,fun,block);
   if(control?.kind==="conditional"){
    for(const [target,c]of[[control.yes,control.condition],[control.no,not(control.condition)]]){
     const branch=clone(s);branch.condition=pred(branch.condition,c);
     edges.push({from:pc,to:target,condition:c,path_condition:branch.condition});
     queue.push({pc:target,state:branch,visited});
    }break;
   }
   if(control?.kind==="jump"){edges.push({from:pc,to:control.target,condition:one(),path_condition:s.condition});pc=control.target;continue;}
   if(control?.kind==="trap"){
    liveBlockInvariant(s,fun);finish(s,{kind:"trap",trap_offset:pc});edges.push({from:pc,to:"#UD",condition:one(),path_condition:s.condition});break;
   }
   if(control?.kind==="call_boundary"){
    liveBlockInvariant(s,fun);
    finish(s,{kind:"call_boundary",callee:control.callee,args:control.args,source_call:control.source_call,call_offset:pc,callee_target:control.target,normal_return_continuation:control.continuation,call_effects_transferred:false});
    edges.push({from:pc,to:control.target,kind:"callee_interface",condition:one(),path_condition:s.condition},{from:pc,to:control.continuation,kind:"unfollowed_normal_return_continuation",requires_normal_callee_return:true,condition:one(),path_condition:s.condition});break;
   }
   need(control===null,"only modeled prefix controls");
   edges.push({from:pc,to:ins.end,condition:one(),path_condition:s.condition});pc=ins.end;
  }
 }
 const spec=blockSpec(fun,block),used=new Set(),matches=[];
 need(paths.length===spec.paths.length,"complete path count "+fun.name+"."+block.name);
 for(let i=0;i<paths.length;i++){
  const p=paths[i],at=spec.paths.findIndex((expected,j)=>!used.has(j)&&eqx(pathSignature(p),pathSignature(expected)));
  need(at>=0,"exact symbolic assignments/predicates/edge values "+fun.name+"."+block.name+" "+JSON.stringify(pathSignature(p)));
  used.add(at);matches.push({machine_path:i,source_path:at,all_assignment_values_equal:true,all_predicates_equal:true,all_edge_or_call_arguments_equal:true});
 }
 const covered=[...new Set(paths.flatMap(p=>p.trace.map(t=>t.offset)))].sort((a,b)=>a-b),expected=[...index.values()].filter(i=>i.offset>=start&&i.offset<end).map(i=>i.offset);
 need(eqx(covered,expected),"all raw instruction bytes in source block covered");
 return {name:block.name,start,end,typed_parameters:block.params.map(v=>({...v,slot:fun.slot[v.name].offset})),source_operations:block.prefix_ops,source_terminator:spec.boundary_call?{kind:"call_boundary",operation:spec.boundary_call}:block.term,source_paths:spec.paths,machine_paths:paths,all_matches:matches,all_CFG_edges:edges,instruction_offsets:covered,instruction_count:covered.length};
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
  return {entry:w.entry,end:pc,frame_bytes:w.frame,argument_stride_bytes:16,result_slot_bytes_written:0,call_result_bytes_expected:8,trace:s.trace,probe_reads:probes,instruction_count:steps};
}

function frameLayout(fun){
  const w=WITNESS[fun.name],ranges=fun.variables.map(x=>({kind:"value",name:x.name,low:x.offset,high:x.offset+8,type:x.type}));
  ranges.push({kind:"saved_output",low:-8,high:0});const maxParams=Math.max(...fun.blocks.map(b=>b.params.length),3);
  for(let i=0;i<maxParams;i++)ranges.push({kind:"scratch",low:w.scratch+i*16,high:w.scratch+i*16+8});
  ranges.push({kind:"callee_result",low:w.result_temp,high:w.result_temp+8});
  for(const a of ranges)need(a.low>=-w.frame&&a.high<=0&&a.low%8===0&&a.high===a.low+8,"aligned disjoint qword frame interval");
  for(let i=0;i<ranges.length;i++)for(let j=i+1;j<ranges.length;j++)need(ranges[i].high<=ranges[j].low||ranges[j].high<=ranges[i].low,"disjoint frame cells");
  return {frame_bytes:w.frame,ranges,saved_BP:{low:0,high:8},return_address:{low:8,high:16},external_arguments_and_result_disjoint_from_complete_caller_and_child_activation:"Required precondition, not discovered runtime authority."};
}

function verifyEntryAndEdges(fun,index){
 const w=WITNESS[fun.name],rows=[...index.values()].filter(i=>i.offset>=w.entry&&i.offset<w.end),prev=new Map(rows.map(i=>[i.offset,[]]));
 const targets=i=>i.op==="jcc"?[i.target,i.end]:i.op==="jmp"?[i.target]:["call","ud2"].includes(i.op)?[]:[i.end];
 const boundaries=new Set([...Object.values(w.blocks),...Object.values(w.exits)]);
 for(const i of rows)for(const to of targets(i)){
  if(prev.has(to))prev.get(to).push(i.offset);
  else need(Object.values(w.exits).includes(to),"non-CALL external branch is an explicit source interface");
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
 need(rows.filter(i=>i.op==="call").length===1&&rows.at(-1).offset===w.call&&rows.at(-1).op==="call","sole final call boundary");
 return {entry:w.entry,prologue_instruction_offsets:prologue.map(i=>i.offset),source_start:w.blocks.start,no_internal_entry_or_prologue_reentry:true,no_cross_block_interior_branch:true,external_block_interfaces:Object.entries(w.exits).map(([source_block,offset])=>({source_block,offset,following_code_semantics_proved:false})),predecessors:Object.fromEntries([...prev].filter(([at])=>at<=w.blocks.start))};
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



function normalizeDecoder(report){
 need(report.schema==="heptakernel.ready-selector-three-caller-prefix-data-decode.v1"&&report.status==="FIXED_PREFIX_RAW_DECODE_AND_EXPLICIT_LISTING_JOIN_PASS"&&report.complete_postreads_equal===true,"fixed prefix decoder completion");
 need(report.inputs.object.git_blob==="ee8035b0ebab314f02a2bfa7f262f80721dd24bd"&&report.inputs.source.git_blob==="d4de068775008199b30699cd89f756220d5b8f6a","fixed object/source decoder binding");
 need(report.instruction_count===760&&report.prefix_bytes===4675&&Array.isArray(report.instructions)&&report.instructions.length===760,"full fixed prefix counts");
 const out=[];
 for(const name of Object.keys(WITNESS)){
  const w=WITNESS[name],rows=report.instructions.filter(r=>r.prefix===name),decl=report.prefixes.find(r=>r.name===name);
  need(decl&&decl.start===w.entry&&decl.end===w.end&&decl.call===w.call&&decl.frame===w.frame&&decl.full_end===w.full_end,"prefix endpoints and frame");
  let next=w.entry;
  for(const r of rows){
   need(r.text_offset===next&&r.next_offset===r.text_offset+r.size&&r.size>=1&&r.size<=15&&/^(?:[0-9a-f]{2})+$/.test(r.raw_hex)&&r.raw_hex.length===r.size*2,"continuous complete prefix instruction bytes");
   need(r.operand_order==="semantic destination/lhs first"&&r.encoding.legacy_prefixes.length===0,"fixed encoding subset");
   need(r.encoding.rex===null||r.encoding.rex.byte===72&&r.encoding.rex.W===1&&r.encoding.rex.R===0&&r.encoding.rex.X===0&&r.encoding.rex.B===0,"exact REX subset");
   const x={prefix:name,offset:r.text_offset,end:r.next_offset,size:r.size,raw_hex:r.raw_hex,op:r.mnemonic};
   if(["mov","movabs","movzbl","lea","cmp","test","and","add","sub","shr","shl"].includes(r.mnemonic)){
    need(r.operands.length===2,"two explicit operands");x.dst=operand(r.operands[0]);x.src=operand(r.operands[1]);
    if(r.mnemonic==="movabs")x.op="mov";if(r.mnemonic==="movzbl")x.op="movzx";
    if(x.op!=="movzx"&&x.op!=="lea"&&x.src.kind==="reg")need(x.src.width===x.dst.width||["shl","shr"].includes(x.op)&&x.src.width===8,"matching operand widths");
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
    need(r.mnemonic==="ud2"&&r.operands.length===0&&r.control.kind==="trap"&&r.control.trap==="#UD","only selected zero operand terminal");
   }
   const expected=x.op==="setcc"||x.op==="jcc"?(x.cc==="b"?["CF"]:x.cc==="be"?["CF","ZF"]:["ZF"]):[];
   need(eqx([...r.flags.read].sort(),expected.sort()),"complete explicit flags-read annotation");
   out.push(x);next=r.next_offset;
  }
  need(next===w.end&&rows.length===decl.instructions,"complete prefix decoded extent");
 }
 need(out.length===760&&out.filter(i=>i.op==="call").length===3&&out.filter(i=>i.op==="ud2").length===9,"all prefixes, CALLs and UD2 sites");
 const starts=new Set(out.map(i=>i.offset));
 for(const i of out)if(i.target!==undefined){
  const w=WITNESS[i.prefix];
  if(i.op==="call")need(i.offset===w.call&&i.target===70373,"only final selector CALL");
  else need(starts.has(i.target)&&i.target>=w.entry&&i.target<w.end||Object.values(w.exits).includes(i.target),"same-prefix instruction or explicit exit target");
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
 if(expr.k==="sub64")return arith("sub",64,...a);
 if(expr.k==="shr64"||expr.k==="shl64"){
  if(islit(a[1])&&BigInt(a[1].v)>=64n)return {...clone(expr),a};
  return shift(expr.k==="shr64"?"shr":"shl",...a);
 }
 if(expr.k==="low")return low(a[0],expr.n);
 throw Error("unsupported composed expression "+expr.k);
}
function composeEntryRelations(fun,blocks){
 const w=WITNESS[fun.name],byName=new Map(blocks.map(b=>[b.name,b]));
 const initial=fun.params.map(v=>variable(fun.name+".entry."+v.name,widthOf(v.type)));
 const queue=[{name:"start",args:initial,condition:[],route:[],relations:[]}],terminal=[],discarded=[];let states=0;
 const budget={count:0};
 while(queue.length){
  const item=queue.pop();need(++states<=128&&!item.route.includes(item.name),"finite acyclic source-prefix composition");
  const proof=byName.get(item.name),source=fun.blocks.find(b=>b.name===item.name);
  need(proof&&source&&item.args.length===source.params.length,"complete source block interface");
  const bindings=Object.fromEntries(source.params.map((p,i)=>[fun.name+"."+item.name+"."+p.name,item.args[i]]));
  for(const match of proof.all_matches){
   const sp=proof.source_paths[match.source_path],mp=proof.machine_paths[match.machine_path];
   need(eqx(pathSignature(sp),pathSignature(mp)),"block correspondence remains exact at composition");
   const sourceCondition=sp.condition.map(x=>substituteExpression(x,bindings,budget)),machineCondition=mp.condition.map(x=>substituteExpression(x,bindings,budget));
   need(eqx(sourceCondition,machineCondition),"equal instantiated branch predicates");
   let condition=clone(item.condition);for(const c of sourceCondition)condition=pred(condition,c);
   const route=[...item.route,item.name],relations=[...item.relations,{block:item.name,source_path:match.source_path,machine_path:match.machine_path,parameter_bindings:bindings}];
   if(condition.some(x=>islit(x)&&x.v==="0")){
    discarded.push({route,kind:sp.kind,condition,reason:"A literal false or exact predicate/complement contradiction excludes this composed path. All local raw instructions were still checked."});continue;
   }
   let args=null;
   if(sp.args){
    args=sp.args.map(x=>substituteExpression(x,bindings,budget));
    need(eqx(args,mp.args.map(x=>substituteExpression(x,bindings,budget))),"equal instantiated machine/source interface values");
   }
   if(sp.kind==="goto"&&Object.hasOwn(w.blocks,sp.target))queue.push({name:sp.target,args,condition,route,relations});
   else terminal.push({kind:sp.kind==="goto"?"outside_prefix_source_interface":sp.kind,source_block:item.name,...(sp.kind==="goto"?{target_source_block:sp.target,target_offset:w.exits[sp.target],source_arguments:args,machine_frame_arguments:clone(args),later_body_semantics_proved:false}:sp.kind==="call_boundary"?{callee:"f38",call_offset:w.call,callee_target:70373,source_arguments:args,machine_call_arguments:clone(args),source_call:sp.source_call,CALL_or_callee_effects_transferred:false}:{trap:"#UD",source_shift:sp.source_shift||null,machine_trap_offset:mp.trap_offset}),condition,route,relations,all_prefix_value_and_condition_relations_equal:true});
  }
 }
 need(terminal.some(p=>p.kind==="call_boundary"),"at least one symbolic route reaches the intended CALL interface");
 return {entry_parameters:fun.params.map((p,i)=>({...p,symbol:initial[i]})),visited_block_states:states,substitution_nodes:budget.count,entry_to_boundary_paths:terminal,constant_excluded_paths:discarded,method:"Induction over the complete acyclic prefix CFG: the checked prologue establishes the start parameters; every checked block preserves the frame/control invariant and transfers exactly equal source/machine edge parameters. Equal expression substitution then connects entry variables to each exit or CALL boundary.",reachable_traps_claim:"Trap paths are matched rather than globally claimed unreachable. No upstream guard is assumed by this all-u64 local-entry relation."};
}


function proveIR(functions,ir){
 const index=new Map(ir.map(i=>[i.offset,i])),proofs=[];
 need(index.size===760,"760 unique instruction starts");
 for(const fun of functions){
  const w=WITNESS[fun.name],control=verifyEntryAndEdges(fun,index),layout=frameLayout(fun),entry=prologue(fun,index);
  const blocks=fun.selected_blocks.map(b=>blockMachine(fun,b,index));
  const covered=[...entry.trace.map(t=>t.offset),...blocks.flatMap(b=>b.instruction_offsets)].sort((a,b)=>a-b),expected=ir.filter(i=>i.prefix===fun.name).map(i=>i.offset);
  need(eqx(covered,expected)&&new Set(covered).size===covered.length,"complete disjoint source-block/prologue instruction partition");
  const composition=composeEntryRelations(fun,blocks);
  proofs.push({name:fun.name,source_function:{byte_offset:fun.byte,bytes:Buffer.byteLength(fun.raw),parameters:fun.params,result:fun.result,effects:fun.effects},entry,layout,control,blocks,entry_relation:composition,instruction_count:covered.length,source_operations_before_CALL:fun.selected_blocks.reduce((n,b)=>n+b.prefix_ops.filter(op=>op.op!=="call").length,0),required_complete_activation_if_callee_is_later_composed:{coordinates:"relative to caller RBP",caller_locals:[-w.frame,0],caller_saved_BP:[0,8],caller_incoming_return:[8,16],selector_and_nested_provider:[-w.frame-2208,-w.frame],covered_span:[-w.frame-2208,16],scope:"The present prefix stops before CALL. The child interval and call effects are established only by the separately frozen callsite ABI/helper refinement contracts."}});
 }
 const observed=new Set(),edgeKey=(from,to)=>from+"->"+to;
 for(const proof of proofs){
  for(const t of proof.entry.trace)observed.add(edgeKey(t.offset,t.end));
  for(const b of proof.blocks)for(const edge of b.all_CFG_edges)observed.add(edgeKey(edge.from,edge.to));
 }
 const edges=[];
 for(const i of ir){
  const targets=i.op==="jcc"?[i.target,i.end]:i.op==="jmp"?[i.target]:i.op==="call"?[i.target,i.end]:i.op==="ud2"?["#UD"]:[i.end];
  for(const to of targets){
   need(observed.has(edgeKey(i.offset,to)),"complete raw CFG edge covered by local relation");
   const w=WITNESS[i.prefix];
   const coverage=to==="#UD"?"architectural_trap":i.op==="call"&&to===i.target?"callee_interface_not_followed":i.op==="call"?"normal_return_continuation_not_followed":to>=w.entry&&to<w.end?"within_prefix":"outside_prefix_source_interface";
   edges.push({prefix:i.prefix,from:i.offset,to,coverage,...(i.op==="call"&&to===i.end?{requires_callee_normal_return:true}:{})});
  }
 }
 need(edges.length===observed.size,"no additional unaccounted CFG edge");
 const flagReads=proofs.flatMap(p=>p.blocks.flatMap(b=>b.machine_paths.flatMap((path,pathIndex)=>path.trace.flatMap(t=>t.flags_read.map(f=>({function:p.name,block:b.name,path:pathIndex,instruction:t.offset,flag:f.flag,writer:f.writer,value:f.value}))))));
 need(flagReads.length>0&&flagReads.every(f=>index.has(f.writer)),"every observed flag has a modeled raw writer");
 return {functions:proofs,instruction_count:760,bytes:4675,HIA_blocks:12,complete_CFG_edges:edges,CFG_edge_count:edges.length,flags_read_relations:flagReads,all_source_assignments_and_parallel_edge_values_equal:true,all_three_entry_to_CALL_argument_relations_equal:true,all_raw_instructions_and_edges_covered:true,checked_shift_traps_matched:true,all_traps_unreachable_claimed:false,undefined_or_forgotten_flags_observed:false,CALL_or_callee_effects_transferred:false};
}
const PRECONDITIONS=[
 "Only the complete fixed source d4de0687 and exact three byte prefixes of fixed object ee8035b0 are related. Each analysis begins at the stated caller entry with correctly typed u64 values in the internal argument vector.",
 "x86-64 long mode, 64-bit address size, the decoded ISA fragment, little-endian qword memory, and CET shadow stack disabled. Code offsets share one immutable code bias without wrap.",
 "Each instruction fetch, actual caller stack probe, argument load and frame store completes normally: the addresses are canonical, mapped with required access and lifetime, and there is no address wrap or platform/alignment fault.",
 "External caller argument qwords at 16-byte stride and the external result destination are physically isolated from code and the entire caller activation/control interval [-F,16), including saved BP and read-only incoming return. If the separate helper theorem is composed, isolation extends to the entire transitive interval [-F-2208,16), not just the may-write footprint. Physical aliases through different virtual addresses are excluded.",
 "Within each symbolic region, qword offsets are multiples of 8; distinct 8-byte cells do not partially overlap. A region base may itself be unaligned only when all accesses complete normally. Physical cross-region separation remains an explicit premise.",
 "There is no interrupt, signal, concurrent memory mutation, reentrant entry or other asynchronous transition. Outside-prefix code does not enter a prefix interior during this invocation.",
 "The proof stops before executing each final CALL. Its target, future normal-return continuation and pre-CALL ABI values are checked, but callee instructions, CALL control-stack writes and return effects require the separately fixed callsite ABI and helper proof contracts.",
 "Each outside-prefix block name denotes the declared interface at the explicit target offset. This method verifies its outgoing argument cells and edge predicates, not the semantics of code after that boundary.",
 "Checked-shift failures are preserved as matching #UD boundaries. In particular this proof does not assume arbitrary direct f31 inputs satisfy an upstream guard, nor assume every f10 selector argument tuple lies inside the helper valid domain."
];
export function proveCallerPrefixes(source,decoderReport){
 const functions=parsePrefixHIA(source),ir=normalizeDecoder(decoderReport),result=proveIR(clone(functions),ir),controls=[];
 for(const [name,offset,edit]of[
  ["substitute_wrong_f12_CALL_argument",23603,i=>{need(i.src.kind==="mem"&&i.src.displacement===-928,"control source slot");i.src.displacement=-880;}],
  ["invert_f31_boolean_equality",57391,i=>{need(i.op==="setcc"&&i.cc==="e","control boolean equality");i.cc="ne";}],
  ["replace_unsigned_checked_shift_guard",23182,i=>{need(i.op==="jcc"&&i.cc==="b","control shift guard");i.cc="e";}]
 ]){
  const altered=clone(ir),row=altered.find(i=>i.offset===offset);need(row,"synthetic negative-control site");edit(row);
  let error=null;try{proveIR(clone(functions),altered);}catch(e){error=String(e.message);}
  need(error!==null,"negative control must refuse "+name);controls.push({name,offset,status:"REFUSED",reason:error,scope:"Synthetic normalized metadata only. No altered binary is admitted, loaded or executed."});
 }
 return {schema:"heptakernel.ready-selector-caller-prefix-block-relation.v1",status:"CONDITIONAL_FIXED_PREFIX_ENTRY_TO_CALL_REFINEMENT_PASS",preconditions:PRECONDITIONS,...result,semantic_negative_controls:controls,proof_method:"Complete fixed raw records are transferred into symbolic bit-vector expressions per HIA block, with exact source assignment, flags predicate and parallel-edge comparison. A finite acyclic induction composes entry variables through these equal block interfaces to every explicit prefix exit and the three CALL boundaries.",trust_boundary:["Whole input bytes are bound by the companion observer; merely matching declared Git IDs is insufficient.","The separately reviewed restricted decoder supplies raw encoding semantics; this checker independently verifies operand integer annotations, type/width constraints and the explicit ISA transfer projection.","The listed memory, entry, isolation and machine-mode assumptions are premises, not observed runtime facts."],not_proved:["Semantics of later caller blocks, callee execution in this method, actual CAS/IRQ/rollback or full caller behavior.","Concrete memory mappings, physical aliases, privileges, lifetimes, asynchronous state or runtime authority.","A global all-kernel guarantee, a general compiler theorem, or equivalence of another object with a matching substring."],scope:{target_execution:0,CPU_emulation:0,concrete_CPU_test_inputs:0,object_loading:0,old_project_method_calls:0,old_decoder_calls:0,compiler_calls:0,native_units:0,guest_boots:0,refs_written:0}};
}
