// SPDX-License-Identifier: MIT
// New fixed f11 pre-atomic static block relation. No CPU emulation or target entry.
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
const WITNESS={f11:{entry:18083,end:20002,frame:1712,scratch:-1712,atomic:19811,atomic_end:19816,alignment_test:19790,alignment_trap:19795,
 blocks:{start:18175,decode:18869,compensate:19524,success:19879,invalid:19922,stale:19962}}};
const ACTIVE_BLOCKS=["start","decode","compensate","invalid"];
const widthOf=t=>t==="u64"?64:t==="u32"?32:1;
function blockEnd(name){const w=WITNESS.f11,names=Object.keys(w.blocks),i=names.indexOf(name);need(i>=0,"known source block");return name==="compensate"?w.atomic_end:i+1<names.length?w.blocks[names[i+1]]:w.end;}
function inProofScope(pc){const w=WITNESS.f11;return pc>=w.entry&&pc<w.atomic_end||pc>=w.blocks.invalid&&pc<w.blocks.stale;}
function parseF11BeforeAtomic(source){
 need(typeof source==="string"&&source.length===85613&&/^[\x00-\x7f]*$/.test(source),"complete fixed ASCII source");
 const whole=sourceFunctions(source),original=whole.find(f=>f.name==="f11");need(original,"complete f11 source");const f=bodyData(original);
 need(f.entry==="start"&&f.result==="u64"&&eqx(f.effects,["privilege","atomic","read","write","trap"])&&eqx(f.params,["slot","before","count","depart","chosen"].map(name=>({name,type:"u64"}))),"complete f11 declaration");
 need(eqx(f.blocks.map(b=>b.name),Object.keys(WITNESS.f11.blocks)),"all six source blocks parsed");
 f.variables=f.order;f.slot=Object.fromEntries(f.order.map(v=>[v.name,v]));
 need(f.variables.length===70&&f.slot.addr.offset===-816&&f.slot.afterword.offset===-1040&&f.slot.rollbackword.offset===-1056,"complete source slot assignment and atomic value slots");
 let shifts=0,atomics=0,fences=0;
 for(const b of f.blocks){
  b.ops=b.ops.map(op=>{
   const x={...op,attrs:op.attributes};
   need(["const","compare.lt","compare.le","compare.eq","compare.ne","bool.and","bit.and","bit.xor","bit.or","int.add.wrap","int.shr.checked","int.shl.checked","x86.atomic.cmpxchg64","x86.fence.mfence"].includes(x.op),"complete fixed f11 operation inventory; no source CALL");
   if(x.op==="const"){
    const m=/^\{"value":([0-9]+)\}$/.exec(x.attrs||"");
    need(m&&x.args.length===0&&x.type==="u64","exact unsigned decimal constant");
    x.value=BigInt(m[1]).toString();need(BigInt(x.value)<=U64,"u64 constant range");
   }else{
    need(x.attrs===null,"no unmodeled operation attribute");
    if(x.op==="x86.atomic.cmpxchg64"){need(b.name==="compensate"&&x.name==="seen"&&x.type==="u64"&&eqx(x.args,["addr","afterword","rollbackword"]),"exact source atomic boundary");atomics++;}
    if(x.op==="x86.fence.mfence"){need(b.name==="success"&&x.name===null&&x.type===null&&x.args.length===0,"exact source post-boundary fence");fences++;}
   }
   if(x.op==="int.shr.checked"||x.op==="int.shl.checked")shifts++;
   return x;
  });
 }
 need(shifts===6&&atomics===1&&fences===1,"complete source operation counts");
 f.complete_blocks=clone(f.blocks);
 f.blocks=f.blocks.filter(b=>ACTIVE_BLOCKS.includes(b.name)).map(b=>{
  if(b.name!=="compensate")return b;
  const boundary=b.ops.findIndex(x=>x.op==="x86.atomic.cmpxchg64");
  need(boundary===11&&b.ops.length===13&&eqx(b.term,{kind:"branch",value:"match",yes:{target:"success",args:[]},no:{target:"stale",args:[]}}),"exact source prefix and post-atomic tail");
  return {...b,ops:b.ops.slice(0,boundary),term:{kind:"atomic_boundary",operation:"x86.atomic.cmpxchg64",args:["addr","afterword","rollbackword"]},original_atomic_operation:b.ops[boundary],unrelated_post_atomic_operations:b.ops.slice(boundary+1),original_terminator:b.term};
 });
 need(eqx(f.blocks.map(b=>b.name),ACTIVE_BLOCKS),"four source blocks before atomic or rejecting it");
 return {fun:f};
}
function blockPremises(fun,block){
 return block?.name==="compensate"?[cmp("eq",band(variable(fun.name+".compensate.addr",64),lit(7)),zero())]:[];
}
function deriveTrueConjunct(condition,wanted){
 if(islit(wanted)&&wanted.v==="1")return {rule:"true_literal"};
 const visit=(x,route)=>{
  if(eqx(x,wanted))return {rule:"positive_conjunct",route};
  if(x.k==="bool_and"){for(let i=0;i<2;i++){const found=visit(x.a[i],[...route,i]);if(found)return found;}}
  return null;
 };
 for(let i=0;i<condition.length;i++){const found=visit(condition[i],[i]);if(found)return {...found,condition:clone(condition[i]),derived:clone(wanted)};}
 return null;
}

function blockSpec(fun,block){
  const env=new Map(block.params.map(v=>[v.name,variable(fun.name+"."+block.name+"."+v.name,widthOf(v.type))]));
  const type=new Map(block.params.map(v=>[v.name,v.type]));
  let ps=blockPremises(fun,block),assigned=[];const paths=[];
  for(const op of block.ops){
    const a=op.args.map(n=>{need(env.has(n),"HIA live operand");return env.get(n);}),types=op.args.map(n=>type.get(n));let value;
    if(op.op==="const")value=lit(op.value);
    else if(op.op.startsWith("compare.")){
      need(a.length===2&&types[0]===types[1]&&["u64","u32","bool"].includes(types[0])&&op.type==="bool","compare types");
      need(types[0]!=="bool"||["compare.eq","compare.ne"].includes(op.op),"only boolean equality");
      value=cmp(op.op.slice(8),...a);
    }else if(op.op==="bool.and"||op.op==="bool.or"){
      need(a.length===2&&types.every(t=>t==="bool")&&op.type==="bool","bool types");value=op.op==="bool.and"?band(...a):bor(...a);
    }else if(["bit.and","bit.or","bit.xor"].includes(op.op)){
      need(a.length===2&&types.every(t=>t===op.type)&&op.type==="u64","u64 bit operation types");value=op.op==="bit.and"?band(...a):op.op==="bit.or"?bor(...a):bxor(...a);
    }else if(op.op==="int.add.wrap"||op.op==="int.sub.wrap"){
      need(a.length===2&&types.every(t=>t===op.type)&&["u32","u64"].includes(op.type),"wrapping arithmetic types");
      value=arith(op.op.includes(".add.")?"add":"sub",widthOf(op.type),...a);
    }else if(op.op==="int.shr.checked"||op.op==="int.shl.checked"){
      need(a.length===2&&types.every(t=>t==="u64")&&op.type==="u64","checked shift types");
      const guard=cmp("lt",a[1],lit(64));
      paths.push({kind:"trap",condition:pred(ps,not(guard)),assigned:clone(assigned),source_shift:op.name});
      ps=pred(ps,guard);value=shift(op.op.includes(".shr.")?"shr":"shl",...a);
    }else throw Error("unsupported source op");
    need(value.b<=widthOf(op.type),"source expression range");
    env.set(op.name,value);type.set(op.name,op.type);assigned.push({name:op.name,offset:fun.slot[op.name].offset,value});
  }
  const term=block.term;
  if(term.kind==="atomic_boundary"){
    const args=term.args.map(x=>env.get(x));need(term.operation==="x86.atomic.cmpxchg64"&&args.length===3&&args.every(x=>x&&!isptr(x)&&x.b<=64),"three exact source atomic arguments");
    paths.push({kind:"atomic_boundary",condition:ps,args,assigned,source_operation:term.operation});
  }else if(term.kind==="ret")paths.push({kind:"ret",condition:ps,value:env.get(term.value),assigned});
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
  const w=WITNESS[fun.name],s={regs:{rbp:ptr("frame",0),rsp:ptr("frame",-w.frame)},mem:{},condition:block?blockPremises(fun,block):[],assigned:[],writes:[],trace:[],flags:{CF:null,ZF:null},flag_writers:{CF:null,ZF:null},guard_lemmas:[],left:false,returned:false};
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
  }else if(["and","or","xor","add","sub"].includes(ins.op)){
    need(ins.dst.kind==="reg"&&ins.dst.width===64,"64-bit fragment ALU");const a=R(ins.dst),b=R(ins.src);let v;
    if(isptr(a)){
      need(ins.op==="sub"&&ins.dst.name==="rsp"&&islit(b)&&phase==="prologue"&&BigInt(b.v)===BigInt(w.frame),"only stack allocation pointer arithmetic");
      v=ptr(a.region,a.offset-Number(b.v));flags(s,{k:"unobserved_flag",name:"allocation_CF",b:1},{k:"unobserved_flag",name:"allocation_ZF",b:1},ins.offset,e);
    }else{
      v=ins.op==="and"?band(a,b):ins.op==="or"?bor(a,b):ins.op==="xor"?bxor(a,b):arith(ins.op,64,a,b);
      const cf=["and","or","xor"].includes(ins.op)?zero():ins.op==="sub"?cmp("lt",a,b):bool("carry_add64",a,b);
      flags(s,cf,cmp("eq",v,zero()),ins.offset,e);
    }W(ins.dst,v);
  }else if(ins.op==="cmp"||ins.op==="test"){
    need(ins.dst.width===64||ins.op==="test"&&ins.offset===w.alignment_test&&ins.dst.kind==="reg"&&ins.dst.name==="rdx"&&ins.dst.width===8&&ins.src.kind==="imm"&&ins.src.value==="7","fixed 64-bit comparisons or exact TEST DL,7");
    const a=R(ins.dst),b=R(ins.src);
    if(ins.dst.width===8){
      const full=getreg(s,{kind:"reg",name:"rdx",width:64}),masked=band(a,b);
      need(!isptr(full)&&eqx(masked,band(full,lit(7))),"low8 address mask preserves exactly the bottom three bits");
      e.low8_alignment_lemma={full_address:full,low_byte:a,mask:b,masked,full_width_masked:band(full,lit(7)),rule:"For every u64 a, (low8(a) & 7) = (a & 7). This is a value identity, not a memory accessibility premise."};
    }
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
  else if(ins.op==="cmpxchg"){
    need(fun.name==="f11"&&block?.name==="compensate"&&ins.offset===w.atomic&&ins.end===w.atomic_end&&ins.raw_hex==="f0480fb10a","one exact atomic instruction boundary");
    need(eqx(ins.dst,{kind:"mem",base:"rdx",index:null,scale:1,address_width:64,displacement:0,width:64})&&eqx(ins.src,{kind:"reg",name:"rcx",width:64}),"exact effective-address and desired-value operands");
    liveBlockInvariant(s,fun);
    const args=["rdx","rax","rcx"].map(name=>getreg(s,{kind:"reg",name,width:64}));
    need(args.every(x=>!isptr(x)&&x.b<=64),"three initialized u64 pre-atomic register values");
    const expectedCell=ptr("frame",fun.slot.afterword.offset),desiredCell=ptr("frame",fun.slot.rollbackword.offset),addressCell=ptr("frame",fun.slot.addr.offset);
    need(eqx(s.mem[memkey(addressCell)],args[0])&&eqx(s.mem[memkey(expectedCell)],args[1])&&eqx(s.mem[memkey(desiredCell)],args[2]),"atomic argument registers equal the preserved source address/expected/desired qword cells");
    const preserved={RBP:clone(s.regs.rbp),RSP:clone(s.regs.rsp),saved_output_pointer:{address:ptr("frame",-8),value:clone(s.mem["frame:-8"])},saved_RBP:{address:ptr("frame",0),value:clone(s.mem["frame:0"])},incoming_return_address:{address:ptr("frame",8),value:clone(s.mem["frame:8"])},
      address_cell:{address:addressCell,value:clone(args[0])},expected_cell:{address:expectedCell,value:clone(args[1])},desired_cell:{address:desiredCell,value:clone(args[2])},
      no_external_output_write:true,no_prospective_atomic_target_access:true,other_frame_cells:"Only block-entry parameter cells and cells explicitly written by the shown trace are assigned symbolic values; no unlisted value is assumed."};
    e.atomic_preinstruction_boundary={source_operation:"x86.atomic.cmpxchg64",argument_registers:["rdx","rax","rcx"],argument_values:args,preserved_frame_and_control:preserved,LOCK_instruction_transferred:false,target_memory_read_or_written:false,atomic_or_fence_semantics_adopted:false};
    control={kind:"atomic_boundary",args};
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
  const w=WITNESS[fun.name],start=w.blocks[block.name],end=blockEnd(block.name);
  const boundary=new Map(ACTIVE_BLOCKS.map(name=>[w.blocks[name],name]));
  const queue=[{pc:start,state:stateFor(fun,block),visited:[]}],paths=[],edges=[];let steps=0;
  while(queue.length){
    const item=queue.pop();let {pc,state:s,visited}=item;
    for(;;){
      need(++steps<2400,"finite block relation traversal");
      if(visited.length&&boundary.has(pc)){
        liveBlockInvariant(s,fun);
        const target=boundary.get(pc),dst=fun.blocks.find(x=>x.name===target);need(dst,"active source successor");
        const args=dst.params.map(v=>{const x=s.mem["frame:"+fun.slot[v.name].offset];need(x&&!isptr(x),"initialized outgoing block value");return x;});
        paths.push({kind:"goto",target,args,condition:s.condition,assigned:s.assigned,trace:s.trace,writes:s.writes,guard_lemmas:s.guard_lemmas});break;
      }
      need(pc>=start&&pc<end&&!visited.includes(pc),"only acyclic within-block instruction paths");
      const ins=index.get(pc);need(ins&&ins.end<=end,"whole instruction in selected HIA block range");
      visited=[...visited,pc];const control=abstractInstruction(s,ins,fun,block);
      if(control?.kind==="conditional"){
        for(const [target,c] of [[control.yes,control.condition],[control.no,not(control.condition)]]){
          const branch=clone(s);branch.condition=pred(branch.condition,c);
          edges.push({from:pc,to:target,condition:c,path_condition:branch.condition});
          queue.push({pc:target,state:branch,visited});
        }break;
      }
      if(control?.kind==="jump"){edges.push({from:pc,to:control.target,condition:one(),path_condition:s.condition});pc=control.target;continue;}
      if(["ret","trap","atomic_boundary"].includes(control?.kind)){
        if(control.kind!=="ret")liveBlockInvariant(s,fun);
        else {
          need(eqx(s.regs.rbp,ptr("caller_bp",0))&&eqx(s.regs.rsp,ptr("frame",16)),"return frame/register relation");
          need(s.writes.filter(x=>x.address.region==="output").length===1&&eqx(s.mem["frame:-8"],ptr("output",0)),"single qword result write and stable output pointer");
        }
        paths.push({kind:control.kind,...(control.kind==="ret"?{value:control.value}:control.kind==="atomic_boundary"?{args:control.args}:{}),condition:s.condition,assigned:s.assigned,trace:s.trace,writes:s.writes,guard_lemmas:s.guard_lemmas});break;
      }
      edges.push({from:pc,to:ins.end,condition:one(),path_condition:s.condition});pc=ins.end;
    }
  }
  const spec=blockSpec(fun,block),used=new Set(),matches=[],extra=[];
  const signature=p=>({kind:p.kind,condition:p.condition,...(p.kind==="goto"?{target:p.target,args:p.args}:p.kind==="ret"?{value:p.value}:p.kind==="atomic_boundary"?{args:p.args}:{}),assigned:p.assigned});
  for(let i=0;i<paths.length;i++){
    const p=paths[i],last=p.trace.at(-1);
    if(block.name==="compensate"&&p.kind==="trap"&&last.offset===w.alignment_trap){
      need(p.condition.some(x=>islit(x)&&x.v==="0")&&blockPremises(fun,block).length===1,"alignment failure is impossible under the explicitly discharged source-block invariant");
      extra.push({machine_path:i,kind:"alignment_trap",offset:w.alignment_trap,condition:p.condition,required_entry_premise:blockPremises(fun,block)[0],status:"LOCALLY_IMPOSSIBLE_UNDER_ENTRY_INVARIANT",global_entry_discharge_required:true});continue;
    }
    const at=spec.paths.findIndex((expected,j)=>!used.has(j)&&eqx(signature(p),signature(expected)));
    need(at>=0,"whole symbolic path/assignment relation "+fun.name+"."+block.name+" "+JSON.stringify(signature(p)));
    used.add(at);matches.push({machine_path:i,source_path:at,kind:p.kind,condition:p.condition,all_assignment_values_equal:true,all_edge_arguments_return_or_atomic_arguments_equal:true});
  }
  need(used.size===spec.paths.length&&paths.length===spec.paths.length+extra.length&&extra.length===(block.name==="compensate"?1:0),"complete source and extra architectural path inventory");
  const covered=[...new Set(paths.flatMap(p=>p.trace.map(x=>x.offset)))].sort((a,b)=>a-b),expected=[...index.values()].filter(i=>i.offset>=start&&i.offset<end).map(i=>i.offset);
  need(eqx(covered,expected),"all selected block instruction bytes covered");
  return {name:block.name,start,end,typed_parameters:block.params.map(v=>({...v,slot:fun.slot[v.name].offset})),entry_invariants:blockPremises(fun,block),source_operations:block.ops,source_terminator:block.term,source_paths:spec.paths,machine_paths:paths,all_matches:matches,extra_architectural_paths:extra,all_CFG_edges:edges,instruction_offsets:covered,instruction_count:covered.length,atomic_boundary_instruction_count:covered.includes(w.atomic)?1:0};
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
  ranges.push({kind:"saved_output",low:-8,high:0});const maxParams=Math.max(...fun.blocks.map(b=>b.params.length));
  need(maxParams===5,"five parallel-copy scratch cells");
  for(let i=0;i<maxParams;i++)ranges.push({kind:"scratch",low:w.scratch+i*16,high:w.scratch+i*16+8});
  for(const a of ranges)need(a.low>=-w.frame&&a.high<=0&&a.low%8===0&&a.high===a.low+8,"aligned disjoint qword frame interval");
  for(let i=0;i<ranges.length;i++)for(let j=i+1;j<ranges.length;j++)need(ranges[i].high<=ranges[j].low||ranges[j].high<=ranges[i].low,"all source, saved-output and parallel-copy qword cells disjoint");
  return {frame_bytes:w.frame,ranges,unnamed_gap:{low:-16,high:-8,used_as_a_source_value:false},saved_BP:{low:0,high:8},return_address:{low:8,high:16},external_arguments_and_result_disjoint_from_complete_activation_and_control:"Required precondition, not discovered runtime authority."};
}

function verifyEntryAndEdges(fun,index){
 const w=WITNESS[fun.name],all=[...index.values()],rows=all.filter(i=>inProofScope(i.offset)),outside=all.filter(i=>!inProofScope(i.offset)),prev=new Map(rows.map(i=>[i.offset,[]]));
 const normalTargets=i=>i.op==="jcc"?[i.target,i.end]:i.op==="jmp"?[i.target]:["ret","ud2"].includes(i.op)?[]:[i.end];
 const cutTargets=i=>i.offset===w.atomic?[]:normalTargets(i),boundaries=new Set(ACTIVE_BLOCKS.map(name=>w.blocks[name]));
 for(const i of rows)for(const to of cutTargets(i)){
  need(prev.has(to),"pre-atomic path cannot enter unmodeled post-atomic instructions");
  prev.get(to).push(i.offset);
  const srcBlock=Object.entries(w.blocks).filter(([,at])=>at<=i.offset).at(-1);
  if(srcBlock&&to>=w.blocks.start){
   const dstBlock=Object.entries(w.blocks).filter(([,at])=>at<=to).at(-1);
   need(srcBlock[0]===dstBlock[0]||boundaries.has(to),"no branch into another source block interior");
  }
 }
 for(const i of outside)for(const to of normalTargets(i))need(!prev.has(to),"post-atomic instructions have no edge into the analyzed prefix/invalid blocks");
 const prologue=rows.filter(i=>i.offset<w.blocks.start);
 need(prologue.length>0&&eqx(prev.get(w.entry),[]),"unique external entry has no internal predecessor");
 for(let i=1;i<prologue.length;i++)need(eqx(prev.get(prologue[i].offset),[prologue[i-1].offset]),"linear prologue without interior entry");
 need(eqx(prev.get(w.blocks.start),[prologue.at(-1).offset]),"start invariant receives only complete prologue");
 need(all.every(i=>i.op!=="call"),"complete f11 has no CALL instruction or callee premise");
 need(index.get(w.atomic)?.op==="cmpxchg"&&index.get(w.atomic).end===w.atomic_end,"exact atomic boundary");
 need(rows.filter(i=>i.op==="ret").length===1&&index.get(19961)?.op==="ret","one analyzed invalid return");
 return {entry:w.entry,prologue_instruction_offsets:prologue.map(i=>i.offset),source_start:w.blocks.start,no_internal_entry_or_prologue_reentry:true,no_cross_block_interior_branch:true,
  no_pre_boundary_edge_enters_post_boundary_code:true,no_post_boundary_edge_reenters_proof_scope:true,callee_interface:null,
  atomic_preinstruction_cut:{from:w.atomic,next_encoding:w.atomic_end,transfer_of_instruction:false},
  selected_instruction_offsets:rows.map(i=>i.offset),excluded_post_atomic_instruction_offsets:outside.map(i=>i.offset),predecessors:Object.fromEntries([...prev].filter(([at])=>at<=w.blocks.start))};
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
 need(report.schema==="heptakernel.ready-selector-f11-full-data-decode.v1"&&report.status==="FIXED_F11_FULL_RAW_DECODE_AND_SAVED_LISTING_JOIN_PASS"&&report.complete_postreads_equal===true,"new complete f11 decoder observation");
 need(report.instruction_count===334&&report.instructions.length===334&&report.interval.start===18083&&report.interval.end===20002&&report.interval.bytes===1919,"complete full-function raw inventory");
 need(report.method.git_blob==="c7ef7a67c520923963621590a006937a3cc18cc8"&&report.inputs.object.git_blob==="ee8035b0ebab314f02a2bfa7f262f80721dd24bd"&&report.inputs.source.git_blob==="d4de068775008199b30699cd89f756220d5b8f6a","same complete object/source and new decoder source binding");
 need(report.source_binding.name==="f11"&&eqx(report.source_binding.complete_machine_interval,[18083,20002])&&report.source_binding.source_byte_offset===22640&&report.source_binding.whole_function_identity.git_blob==="8bba145527f2972924150e4f396132d20e67c4b9"&&report.source_binding.saved_frame_allocation===1712,"complete fixed source/function interval binding");
 const out=[];let next=WITNESS.f11.entry;
 for(const r of report.instructions){
  need(r.function==="f11"&&r.text_offset===next&&r.next_offset===r.text_offset+r.size&&r.size>=1&&r.size<=15&&/^(?:[0-9a-f]{2})+$/.test(r.raw_hex)&&r.raw_hex.length===r.size*2,"continuous complete function instruction bytes");
  need(r.operand_order==="semantic destination/lhs first"&&eqx(r.encoding.legacy_prefixes,r.text_offset===19811?["f0"]:[]),"exact singleton LOCK prefix and otherwise none");
  need(r.encoding.rex===null||r.encoding.rex.byte===72&&r.encoding.rex.W===1&&r.encoding.rex.R===0&&r.encoding.rex.X===0&&r.encoding.rex.B===0,"exact REX subset");
  const x={function:"f11",offset:r.text_offset,end:r.next_offset,size:r.size,raw_hex:r.raw_hex,op:r.mnemonic};
  if(["mov","movabs","movzbl","lea","cmp","test","and","or","xor","add","sub","shr","shl","cmpxchg"].includes(r.mnemonic)){
   need(r.operands.length===2,"two explicit operands");x.dst=operand(r.operands[0]);x.src=operand(r.operands[1]);
   if(r.mnemonic==="movabs")x.op="mov";if(r.mnemonic==="movzbl")x.op="movzx";
   if(x.op!=="movzx"&&x.op!=="lea"&&x.src.kind==="reg")need(x.src.width===x.dst.width||["shl","shr"].includes(x.op)&&x.src.width===8,"matching operand widths");
   if(x.op==="or"||x.op==="xor"){
    need((x.op==="or"&&[19562,19749,19773].includes(x.offset)&&x.raw_hex==="4809c8"||x.op==="xor"&&x.offset===19538&&x.raw_hex==="4831c8")&&eqx(x.dst,{kind:"reg",name:"rax",width:64})&&eqx(x.src,{kind:"reg",name:"rcx",width:64})&&r.flags.constant.CF===0&&r.flags.constant.OF===0&&r.flags.undefined.includes("AF"),"exact u64 OR/XOR and flags");
   }
   if(x.op==="test"&&x.dst.width===8){
    need(x.offset===19790&&x.raw_hex==="f6c207"&&eqx(x.dst,{kind:"reg",name:"rdx",width:8})&&x.src.kind==="imm"&&x.src.value==="7"&&r.operands[1].operation_width===8&&r.operands[1].interpretation==="bit_pattern"&&r.flags.constant.CF===0&&r.flags.constant.OF===0,"sole exact TEST DL,7");
   }
   if(x.op==="cmpxchg"){
    need(x.offset===19811&&x.raw_hex==="f0480fb10a"&&x.end===19816&&eqx(x.dst,{kind:"mem",base:"rdx",index:null,scale:1,address_width:64,displacement:0,width:64})&&eqx(x.src,{kind:"reg",name:"rcx",width:64}),"exact LOCK encoded operand boundary");
    const accumulator=r.implicit_operands;need(accumulator.length===1&&accumulator[0].kind==="register"&&accumulator[0].parent==="rax"&&accumulator[0].width===64&&accumulator[0].bit_offset===0&&accumulator[0].access==="conditional_read_write","exact implicit accumulator annotation; no effect semantics adopted");
   }
  }else if(["setb","setbe","sete","setne"].includes(r.mnemonic)){
   need(r.operands.length===1,"SETcc operand count");x.op="setcc";x.cc=r.mnemonic.slice(3);x.dst=operand(r.operands[0]);
  }else if(["je","jb","jmp"].includes(r.mnemonic)){
   need(r.operands.length===1&&r.operands[0].kind==="relative_target","relative control operand");
   const rel=r.operands[0],disp=immediateValue(rel.encoding);
   need([8,32].includes(rel.encoding.encoded_width)&&Number.isSafeInteger(Number(disp.value)),"exact signed relative displacement, including short JE");
   need(r.control.target===rel.text_offset&&r.control.target===r.next_offset+Number(disp.value),"relative control arithmetic");x.target=r.control.target;
   if(r.mnemonic==="je"||r.mnemonic==="jb"){x.op="jcc";x.cc=r.mnemonic.slice(1);need(r.control.kind==="conditional_branch"&&r.control.fallthrough===r.next_offset,"conditional fallthrough");}
   else need(r.control.kind==="direct_jump","relative control kind");
   if(x.offset===19793)need(x.op==="jcc"&&x.cc==="e"&&x.size===2&&x.raw_hex==="7402"&&x.target===19797,"short JE over exact alignment UD2");
  }else if(r.mnemonic==="push"){
   need(r.operands.length===1&&r.stack_effect.rsp_change===-8,"PUSH operand");x.src=operand(r.operands[0]);
  }else{
   need(["leave","ret","ud2","mfence"].includes(r.mnemonic)&&r.operands.length===0,"fixed zero-operand operation; no CALL");
   if(r.mnemonic==="ud2")need(r.control.kind==="trap"&&r.control.trap==="#UD","UD2 annotation");
   if(r.mnemonic==="ret")need(r.control.kind==="return","RET annotation");
   if(r.mnemonic==="mfence")need(x.offset===19879&&x.raw_hex==="0faef0","post-boundary fence inventory only");
  }
  const expected=x.op==="setcc"||x.op==="jcc"?(x.cc==="b"?["CF"]:x.cc==="be"?["CF","ZF"]:["ZF"]):[];
  need(eqx([...r.flags.read].sort(),expected.sort()),"complete explicit flags-read annotation");
  out.push(x);next=r.next_offset;
 }
 need(next===WITNESS.f11.end&&out.length===334&&out.reduce((n,r)=>n+r.size,0)===1919,"complete decoded f11 extent");
 for(const [op,count] of [["call",0],["ud2",7],["leave",3],["ret",3],["or",3],["xor",1],["cmpxchg",1],["mfence",1]])need(out.filter(i=>i.op===op).length===count,"complete "+op+" instruction inventory");
 const starts=new Set(out.map(i=>i.offset));
 for(const i of out)if(i.target!==undefined)need(starts.has(i.target),"complete function branch reaches an exact instruction start");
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
 throw Error("unsupported composed expression "+expr.k);
}
function pathSignature(p){return {kind:p.kind,condition:p.condition,...(p.kind==="goto"?{target:p.target,args:p.args}:p.kind==="ret"?{value:p.value}:p.kind==="atomic_boundary"?{args:p.args}:{}),assigned:p.assigned};}
function composeEntryRelations(fun,blocks){
 const byName=new Map(blocks.map(b=>[b.name,b]));
 const initial=fun.params.map(v=>variable(fun.name+".entry."+v.name,widthOf(v.type)));
 const queue=[{name:"start",args:initial,condition:[],route:[],relations:[]}],terminal=[],discarded=[],invariants=[];let states=0;
 const budget={count:0};
 while(queue.length){
  const item=queue.pop();need(++states<=64&&!item.route.includes(item.name),"finite acyclic source CFG before atomic operation");
  const proof=byName.get(item.name),source=fun.blocks.find(b=>b.name===item.name);
  need(proof&&source&&item.args.length===source.params.length,"complete source block interface");
  const bindings=Object.fromEntries(source.params.map((p,i)=>[fun.name+"."+item.name+"."+p.name,item.args[i]]));
  const sub=x=>substituteExpression(x,bindings,budget),discharges=[];
  for(const premise of proof.entry_invariants){
   const wanted=sub(premise),derivation=deriveTrueConjunct(item.condition,wanted);
   need(derivation,"local block premise must follow from the actual complete entry path, never an assumed aligned pointer");
   discharges.push({local:premise,entry_expression:wanted,derivation});
  }
  if(discharges.length)invariants.push({block:item.name,route:[...item.route,item.name],proofs:discharges,extra_architectural_paths:proof.extra_architectural_paths,scope:"All omitted alignment-failure paths are false under these derived predicates. No mapping or memory authority is inferred."});
  for(const match of proof.all_matches){
   const sp=proof.source_paths[match.source_path],mp=proof.machine_paths[match.machine_path];
   need(eqx(pathSignature(sp),pathSignature(mp)),"block correspondence remains exact at composition");
   const sourceCondition=sp.condition.map(sub),machineCondition=mp.condition.map(sub);
   need(eqx(sourceCondition,machineCondition),"equal instantiated branch predicates");
   let condition=clone(item.condition);for(const c of sourceCondition)condition=pred(condition,c);
   const route=[...item.route,item.name];
   const assignments=sp.assigned.map(x=>({...x,value:sub(x.value)})),machineAssignments=mp.assigned.map(x=>({...x,value:sub(x.value)}));
   need(eqx(assignments,machineAssignments),"equal instantiated complete source assignments");
   const relations=[...item.relations,{block:item.name,source_path:match.source_path,machine_path:match.machine_path,parameter_bindings:bindings,instantiated_assignments:assignments,entry_invariant_discharge:discharges}];
   if(condition.some(x=>islit(x)&&x.v==="0")){
    discarded.push({route,kind:sp.kind,condition,reason:"Only literal false or exact predicate/complement contradiction excludes this composed path. All raw local paths remain checked."});continue;
   }
   if(sp.kind==="goto"){
    const args=sp.args.map(sub);need(eqx(args,mp.args.map(sub)),"equal instantiated parallel edge arguments");
    queue.push({name:sp.target,args,condition,route,relations});
   }else if(sp.kind==="ret"){
    const value=sub(sp.value);need(eqx(value,sub(mp.value))&&islit(value)&&value.v==="65"&&item.name==="invalid","normal pre-atomic rejection returns exactly 65");
    terminal.push({kind:"ret",source_block:item.name,source_value:value,machine_result_qword:clone(value),condition,route,relations,source_and_machine_equal:true,atomic_operations:0,fence_operations:0,callee_calls:0,original_RBP_RSP_and_return_address_restored:true});
   }else if(sp.kind==="atomic_boundary"){
    const args=sp.args.map(sub),actual=mp.args.map(sub),last=mp.trace.at(-1),cut=last.atomic_preinstruction_boundary;
    need(eqx(args,actual)&&args.length===3&&cut?.LOCK_instruction_transferred===false,"same three pre-atomic arguments without transferring LOCK");
    const [address,before,count,depart,chosen]=initial,B=band(before,lit(4294967295)),G=shift("shr",before,lit(32)),departBit=shift("shl",one(),depart),chosenBit=shift("shl",one(),chosen);
    const removed=bxor(B,chosenBit),swapped=bor(removed,departBit);
    const expected=bor(shift("shl",arith("add",64,G,one()),lit(32)),swapped),desired=bor(shift("shl",arith("add",64,G,lit(2)),lit(32)),B);
    need(eqx(args,[address,expected,desired])&&eqx(route,["start","decode","compensate"]),"complete address/expected/desired algebra at actual RDX/RAX/RCX");
    const aligned=cmp("eq",band(address,lit(7)),zero()),derivation=deriveTrueConjunct(condition,aligned);
    need(derivation&&discharges.length===1,"alignment follows from actual source entry guard and phi substitutions");
    const saved=cut.preserved_frame_and_control;
    need(eqx(saved.RBP,ptr("frame",0))&&eqx(saved.RSP,ptr("frame",-1712))&&eqx(saved.saved_output_pointer,{address:ptr("frame",-8),value:ptr("output",0)})&&eqx(saved.saved_RBP,{address:ptr("frame",0),value:ptr("caller_bp",0)})&&eqx(saved.incoming_return_address,{address:ptr("frame",8),value:ptr("return_ip",0)}),"pre-atomic saved frame/control interface");
    need(eqx(saved.address_cell.address,ptr("frame",-816))&&eqx(saved.expected_cell.address,ptr("frame",-1040))&&eqx(saved.desired_cell.address,ptr("frame",-1056)),"actual persistent source cells");
    need(eqx(sub(saved.address_cell.value),address)&&eqx(sub(saved.expected_cell.value),expected)&&eqx(sub(saved.desired_cell.value),desired),"persistent cells equal instantiated source values");
    const preserved={...clone(saved),address_cell:{address:clone(saved.address_cell.address),value:address},expected_cell:{address:clone(saved.expected_cell.address),value:expected},desired_cell:{address:clone(saved.desired_cell.address),value:desired}};
    terminal.push({kind:"atomic_boundary",offset:19811,source_block:item.name,source_operation:sp.source_operation,source_arguments:args,machine_argument_registers:{RDX:actual[0],RAX:actual[1],RCX:actual[2]},preserved_frame_and_control:preserved,condition,route,relations,source_and_machine_equal:true,entry_address_is_unchanged:true,alignment_guard_derived:derivation,algebra:{low_bitmap:B,generation:G,depart_bit:departBit,chosen_bit:chosenBit,removed,swapped,expected,desired},atomic_operations_transferred:0,target_memory_accessed:false,mapping_or_permission_established:false,callee_calls:0});
   }else{
    need(sp.kind==="trap"&&mp.trace.at(-1).op==="ud2"&&mp.trace.at(-1).offset!==19795,"matched source checked shift and exact UD2");
    terminal.push({kind:"trap",source_block:item.name,source_shift:sp.source_shift,machine_trap_offset:mp.trace.at(-1).offset,condition,route,relations,source_and_machine_equal:true,atomic_operations:0,callee_calls:0,exception_handler_effects_outside_model:true});
   }
  }
 }
 need(terminal.filter(p=>p.kind==="ret").length===2,"both source guard rejection routes represented");
 need(terminal.filter(p=>p.kind==="atomic_boundary").length===1&&invariants.length===1,"single atomic-boundary route and entry-derived alignment discharge");
 return {entry_parameters:fun.params.map((p,i)=>({...p,symbol:initial[i]})),visited_block_states:states,substitution_nodes:budget.count,entry_to_terminal_paths:terminal,constant_excluded_paths:discarded,derived_block_invariants:invariants,
  method:"Finite induction over four pre-atomic/rejection HIA blocks after local equality of every assignment, condition and parallel edge value. Compensate's alignment invariant is separately derived from the positive start.valid conjunction under actual typed phi substitution. The source atomic operation and exact machine LOCK remain untransferred boundaries.",
  trap_scope:"Six source checked shifts retain matching trap predicates. Extra machine alignment UD2 19795 is locally false under an invariant proved on the entry route. Other unsatisfiable domain predicates may remain conservative; no global source-shift elimination is claimed here.",
  callee_scope:"The complete f11 source and all 334 decoded instructions have no CALL. No helper theorem, callee summary or narrower return range is assumed."};
}

function proveIR(parsed,ir){
 const fun=clone(parsed.fun),index=new Map(ir.map(i=>[i.offset,i]));
 need(index.size===334,"334 unique complete f11 instruction starts");
 const control=verifyEntryAndEdges(fun,index),layout=frameLayout(fun),entry=prologue(fun,index);
 const blocks=fun.blocks.map(b=>blockMachine(fun,b,index));
 const selected=ir.filter(i=>inProofScope(i.offset)),excluded=ir.filter(i=>!inProofScope(i.offset));
 const covered=[...entry.trace.map(t=>t.offset),...blocks.flatMap(b=>b.instruction_offsets)].sort((a,b)=>a-b);
 need(selected.length===307&&selected.reduce((n,i)=>n+i.size,0)===1773&&excluded.length===27&&excluded.reduce((n,i)=>n+i.size,0)===146,"complete decoded pre-boundary and post-boundary inventory");
 need(eqx(covered,selected.map(i=>i.offset))&&new Set(covered).size===307,"complete disjoint selected block/prologue instruction partition");
 for(const b of blocks)for(const p of b.machine_paths.filter(p=>p.kind==="ret"))need(islit(p.value)&&p.value.v==="65","only pre-atomic invalid return transferred");
 const composition=composeEntryRelations(fun,blocks);
 const observed=new Set(),edgeKey=(from,to)=>from+"->"+to;
 for(const t of entry.trace)observed.add(edgeKey(t.offset,t.end));
 for(const b of blocks){
  for(const edge of b.all_CFG_edges)observed.add(edgeKey(edge.from,edge.to));
  for(const path of b.machine_paths){
   const last=path.trace.at(-1);
   if(path.kind==="ret")observed.add(edgeKey(last.offset,"return"));
   if(path.kind==="trap")observed.add(edgeKey(last.offset,"#UD"));
   if(path.kind==="atomic_boundary")observed.add(edgeKey(last.offset,"pre_LOCK_boundary"));
  }
 }
 const edges=[];
 for(const i of selected){
  const targets=i.offset===WITNESS.f11.atomic?["pre_LOCK_boundary"]:i.op==="jcc"?[i.target,i.end]:i.op==="jmp"?[i.target]:i.op==="ret"?["return"]:i.op==="ud2"?["#UD"]:[i.end];
  for(const to of targets){
   need(observed.has(edgeKey(i.offset,to)),"every selected raw CFG edge or boundary covered");
   const coverage=to==="pre_LOCK_boundary"?"untransferred_atomic_instruction":to==="#UD"?"architectural_trap_boundary":to==="return"?"normal_invalid_return":"within_selected_f11_scope";
   edges.push({function:"f11",from:i.offset,to,coverage});
  }
 }
 need(edges.length===observed.size,"no unaccounted selected CFG edge");
 const flagReads=blocks.flatMap(b=>b.machine_paths.flatMap((path,pathIndex)=>path.trace.flatMap(t=>t.flags_read.map(f=>({function:"f11",block:b.name,path:pathIndex,instruction:t.offset,flag:f.flag,writer:f.writer,value:f.value})))));
 need(flagReads.length>0&&flagReads.every(f=>index.has(f.writer)),"every consumed CF/ZF has a current function writer");
 need(ir.every(i=>i.op!=="call"),"no callee effect or normal-return premise");
 const atomic=blocks.flatMap(b=>b.machine_paths).filter(p=>p.kind==="atomic_boundary");
 need(atomic.length===1&&atomic[0].trace.at(-1).atomic_preinstruction_boundary.LOCK_instruction_transferred===false,"one local atomic pre-state and no atomic transfer");
 const extra=blocks.flatMap(b=>b.extra_architectural_paths);
 need(extra.length===1&&extra[0].offset===19795&&composition.derived_block_invariants.length===1,"alignment-only architectural exit discharged on the entry route");
 const completeActivation={coordinates:"relative to f11 RBP",function_locals:[-1712,0],saved_BP:[0,8],incoming_return:[8,16],nested_activations:[],covered_span:[-1712,16],scope:"Every frame/control cell, including read-only incoming return. Separate actual mapping and isolation premises remain required."};
 const writes={coordinates:"relative to f11 RBP except external output",function_locals:[-1712,0],saved_BP:[0,8],external_result:{region:"output",offset:0,bytes:8,only_on_invalid_return:true},atomic_target_written:false,scope:"Conservative pre-boundary may-write footprint; no LOCK or fence instruction effect is part of this theorem."};
 return {function:"f11",source_function:{byte_offset:fun.byte,bytes:Buffer.byteLength(fun.raw),parameters:fun.params,result:fun.result,effects:fun.effects},entry,layout,control,blocks,entry_relation:composition,
  full_decoded_instruction_count:334,full_function_bytes:1919,selected_instruction_count:307,selected_bytes:1773,transferred_instruction_count:306,transferred_bytes:1768,
  boundary_instructions:[{offset:19811,bytes:5,raw_hex:"f0480fb10a",status:"DECODED_BUT_NOT_TRANSFERRED"}],
  excluded_post_atomic_instructions:excluded.map(i=>({offset:i.offset,end:i.end,raw_hex:i.raw_hex,op:i.op})),
  HIA_blocks:4,full_source_blocks:6,source_statement_count:fun.blocks.reduce((n,b)=>n+b.ops.length,0),
  complete_selected_CFG_edges:edges,CFG_edge_count:edges.length,flags_read_relations:flagReads,
  flags_proof_scope:"All CF/ZF consumed before atomic or on invalid return are transferred from current writers. No flags produced by CMPXCHG are observed or modeled.",
  callee_contract:null,complete_activation_memory:completeActivation,combined_may_write_footprint:writes,
  all_selected_source_assignments_and_parallel_edges_equal:true,all_entry_to_atomic_return_or_source_trap_relations_equal:true,
  no_source_or_machine_CALL:true,persistent_expected_word_and_saved_control_bound:true,
  atomic_address_expected_desired_registers_equal_source_arguments:true,alignment_rejection_excluded_by_derived_source_guard:true,
  target_pointer_mapping_or_permission_assumed_from_numeric_guard:false,
  all_selected_instruction_bytes_and_edges_accounted:true,checked_shift_traps_matched:true,all_source_traps_unreachable_claimed:false,
  undefined_or_forgotten_flags_observed:false,normal_return_values_before_atomic:["65"],
  post_atomic_return_values_not_qualified:["0","66"],atomic_memory_or_fence_effects_qualified:false};
}

const PRECONDITIONS=[
 "The fixed whole HIA source d4de0687 and complete decoded f11 [18083,20002) in object ee8035b0 are bound. Only entry-to-LOCK-preinstruction and pre-atomic invalid-return paths are related. The five u64 arguments are at offsets 0,16,32,48,64 of the internal vector; exactly 40 payload bytes are read, and the intervening padding is not claimed read.",
 "x86-64 long mode, 64-bit address size, little-endian qwords and the exact decoded ISA fragment; CET shadow stack is disabled. Code uses a single immutable uniform bias without address wrap.",
 "Instruction fetches, the one stack probe, argument/frame/control loads/stores and any invalid-return output store complete normally at accessible canonical addresses with required permissions and lifetime. There is no address arithmetic wrap or platform/alignment fault for these accesses.",
 "External argument and result regions are physically isolated from code and the complete activation [-1712,16) relative to f11 RBP, including the read-only incoming return [8,16). Distinct abstract regions have no physical aliases. No child activation or callee result region is involved.",
 "Each modeled qword cell has an offset divisible by 8 within its region, so cells are equal or disjoint. A region base may be unaligned only under the normal-access premise. The five argument payload cells contain u64 values.",
 "No interrupt, signal, concurrent mutation, asynchronous entry, reentrancy or entry into a function interior occurs. Code and all modeled argument/frame ownership remain stable until the boundary or return. This strong noninterference premise does not establish SMP or concurrent caller behavior.",
 "The complete f11 source and machine interval contain no CALL. No helper theorem, callee summary, primitive execution or assumptions about a later CMPXCHG return value are imported into this prefix relation.",
 "The source numeric slot guard establishes no target mapping or access authority. No memory read/write at the prospective atomic target is performed or assumed by this preinstruction theorem. Any continuation through LOCK CMPXCHG needs a separate normal memory/atomic/fault contract.",
 "Six source checked-shift failures remain matching UD2 boundaries. Extra machine alignment UD2 19795 is excluded using an explicitly derived source invariant and the exact low8 mask identity. Exception delivery/handlers remain outside the relation.",
 "The only transferred return is source invalid's 65. Source success 0, stale 66, CMPXCHG effects and MFENCE ordering lie after the cut and are not proved here.",
 "At the pre-LOCK boundary the expected word persists in frame[-1040,-1032), the desired word in frame[-1056,-1048), and the address in frame[-816,-808), while RBP/RSP, output pointer, saved BP and incoming return remain preserved. These symbolic cells do not constitute an observation of mapped runtime memory."
];
export function proveF11BeforeAtomic(source,decoderReport){
 const parsed=parseF11BeforeAtomic(source),ir=normalizeDecoder(decoderReport),result=proveIR(parsed,ir),controls=[];
 for(const [name,offset,edit]of[
  ["replace_remove_XOR_with_OR",19538,i=>{need(i.op==="xor","control XOR site");i.op="or";}],
  ["load_bitmap_instead_of_atomic_address",19783,i=>{need(i.op==="mov"&&i.dst.name==="rdx"&&i.src.kind==="mem"&&i.src.displacement===-816,"control address load");i.src.displacement=-832;}],
  ["load_desired_word_instead_of_expected_word",19797,i=>{need(i.op==="mov"&&i.dst.name==="rax"&&i.src.kind==="mem"&&i.src.displacement===-1040,"control expected load");i.src.displacement=-1056;}]
 ]){
  const altered=clone(ir),row=altered.find(i=>i.offset===offset);need(row,"synthetic control site");edit(row);
  let error=null;try{proveIR(parsed,altered);}catch(e){error=String(e.message);}
  need(error!==null,"negative control must refuse "+name);controls.push({name,offset,status:"REFUSED",reason:error,scope:"Synthetic normalized metadata only; no modified binary is admitted or entered."});
 }
 return {schema:"heptakernel.ready-selector-f11-pre-atomic-block-relation.v1",status:"CONDITIONAL_FIXED_F11_PRE_ATOMIC_REFINEMENT_PASS",preconditions:PRECONDITIONS,...result,semantic_negative_controls:controls,
 proof_method:"Full-source parsing, exact selected-byte coverage, four local block relations and typed entry induction establish invalid 65 or the precise pre-LOCK RDX/RAX/RCX source arguments and persistent expected-word/control cells. A derived alignment invariant accounts for the one extra architectural UD2 path. There are no source or machine calls.",
 trust_boundary:["A companion observer must pin all complete source/object/decoder bytes and original terminal records, including the exact original report, full stdout and stderr. Declared identity text alone is insufficient.","The restricted raw decoder provides the instruction records; this method independently transfers all consumed CF/ZF and exact widths, verifies frame/control invariants, and matches source expressions.","Memory accessibility, physical isolation and entry/mode conditions remain stated premises, not runtime observations."],
 not_proved:["CMPXCHG behavior, atomicity, hardware memory-order effects or MFENCE ordering; no atomic instruction is transferred.","Actual target-address mapping, permissions or absence of aliases inferred from the source's numerical check.","Post-atomic returns 0/66, any broader scheduler/rollback guarantee, runtime IRQ authority, guest boot or whole-kernel correctness.","General compiler correctness or transfer to other functions/objects by a byte substring."],
 scope:{target_execution:0,CPU_emulation:0,concrete_CPU_test_inputs:0,object_loading:0,old_project_method_calls:0,old_decoder_calls:0,old_helper_proof_calls:0,compiler_calls:0,native_units:0,guest_boots:0,refs_written:0}};
}
