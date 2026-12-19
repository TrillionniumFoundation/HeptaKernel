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
function parseHIA(source){
  need(typeof source==="string"&&source.length<100000&&/^[\x00-\x7f]*$/.test(source),"bounded ASCII source");
  const first=source.indexOf("\nfn f38(");need(first>=0,"f38 whole definition");
  const pair=source.slice(first+1);
  const lines=pair.trimEnd().split("\n"),functions=[];let f=null,b=null;
  for(const line of lines){
    let m;
    if((m=/^fn (f38|f39)\(([^)]*)\) -> \((u64|u32)\) effects\(trap\) entry\(start\)$/.exec(line))){
      need(!f,"nested function");f={name:m[1],params:parseParams(m[2]),result:m[3],blocks:[],variables:[]};functions.push(f);b=null;continue;
    }
    if(line==="end"){need(f&&b&&b.term,"function end");f=null;b=null;continue;}
    need(f,"trailing/non-function source");
    if((m=/^block ([a-z_]+)\(([^)]*)\)$/.exec(line))){
      need(!b||b.term,"terminated prior block");b={name:m[1],params:parseParams(m[2]),ops:[],term:null};f.blocks.push(b);continue;
    }
    need(b&&!b.term,"statement within unterminated block");
    if((m=/^  ([A-Za-z_]\w*):(u64|u32|bool) = ([a-z.]+)\(([^)]*)\)(?: (\{.*\}))?$/.exec(line))){
      const op={name:m[1],type:m[2],op:m[3],args:m[4]?m[4].split(","):[],attrs:m[5]||null};
      need(["const","compare.lt","compare.le","compare.eq","compare.ne","bool.and","int.shr.checked","int.shl.checked","int.add.wrap","int.sub.wrap","bit.and","call","int.cast"].includes(op.op),"supported HIA operation");
      if(op.op==="const"){const a=/^\{"value":([0-9]+)\}$/.exec(op.attrs||"");need(a&&op.args.length===0,"decimal constant");op.value=BigInt(a[1]).toString();need(BigInt(op.value)<(1n<<BigInt(op.type==="u32"?32:64)),"typed constant range");}
      else if(op.op==="call")need(op.attrs==='{"function":"f39"}'&&op.args.length===1&&op.type==="u32","sole typed f39 call");
      else if(op.op==="int.cast")need(op.attrs==='{"mode":"wrap"}'&&op.args.length===1&&op.type==="u64","sole widening cast");
      else need(op.attrs===null,"no extra operator attribute");
      b.ops.push(op);continue;
    }
    if((m=/^  branch ([A-Za-z_]\w*) ([a-z_]+)\(([^)]*)\) ([a-z_]+)\(([^)]*)\)$/.exec(line))){b.term={kind:"branch",value:m[1],yes:{target:m[2],args:m[3]?m[3].split(","):[]},no:{target:m[4],args:m[5]?m[5].split(","):[]}};continue;}
    if((m=/^  jump ([a-z_]+)\(([^)]*)\)$/.exec(line))){b.term={kind:"jump",target:m[1],args:m[2]?m[2].split(","):[]};continue;}
    if((m=/^  ret\(([A-Za-z_]\w*)\)$/.exec(line))){b.term={kind:"ret",value:m[1]};continue;}
    throw Error("unparsed source line "+line);
  }
  need(!f&&functions.length===2&&functions[0].name==="f38"&&functions[1].name==="f39","exact two functions");
  for(const fun of functions){
    const map=new Map();let offset=-32;
    const add=v=>{need(!map.has(v.name),"unique SSA name "+v.name);const r={...v,offset};offset-=16;map.set(v.name,r);fun.variables.push(r);};
    fun.params.forEach(add);
    for(const block of fun.blocks){for(const v of block.params){if(block.name==="start"){need(map.get(v.name)?.type===v.type,"entry argument mapping");}else add(v);}block.ops.forEach(add);}
    fun.slot=Object.fromEntries(fun.variables.map(v=>[v.name,v]));need(fun.blocks[0].name==="start","start block");
    for(const block of fun.blocks){
      const live=new Map(block.params.map(v=>[v.name,v.type]));
      for(const op of block.ops){need(op.args.every(a=>live.has(a)),"block-local operands");live.set(op.name,op.type);}
      const term=block.term;need(term,"terminated block");
      if(term.kind==="ret")need(live.get(term.value)===fun.result,"return ABI");
      else{
        if(term.kind==="branch")need(live.get(term.value)==="bool","branch ABI");
        for(const edge of term.kind==="branch"?[term.yes,term.no]:[term]){
          const dst=fun.blocks.find(x=>x.name===edge.target);need(dst&&dst.params.length===edge.args.length,"block arity");
          edge.args.forEach((a,i)=>need(live.get(a)===dst.params[i].type,"block argument type"));
        }
      }
    }
  }
  need(functions[0].blocks.length===9&&functions[1].blocks.length===4,"thirteen blocks");
  return functions;
}
const WITNESS={
 f38:{entry:0x112e5,end:0x118f4,frame:0x560,scratch:-0x560,result_temp:-0x360,blocks:{start:0x11325,width:0x11447,checkbits:0x1151c,begin:0x115bd,after_cursor:0x1163e,tail:0x116db,choose:0x117e6,idle:0x118a4,invalid:0x118cc}},
 f39:{entry:0x118f4,end:0x11ab3,frame:0x320,scratch:-0x320,blocks:{start:0x11918,scan:0x11966,advance:0x11a03,result:0x11a9c}}
};

const widthOf=t=>t==="u64"?64:t==="u32"?32:1;
function blockSpec(fun,block){
  const env=new Map(block.params.map(v=>[v.name,variable(fun.name+"."+block.name+"."+v.name,widthOf(v.type))]));
  const type=new Map(block.params.map(v=>[v.name,v.type]));
  let ps=[],assigned=[];const paths=[];
  for(const op of block.ops){
    const a=op.args.map(n=>{need(env.has(n),"HIA live operand");return env.get(n);}),types=op.args.map(n=>type.get(n));let value;
    if(op.op==="const")value=lit(op.value);
    else if(op.op.startsWith("compare.")){
      need(a.length===2&&types[0]===types[1]&&["u64","u32"].includes(types[0])&&op.type==="bool","compare types");
      value=cmp(op.op.slice(8),...a);
    }else if(op.op==="bool.and"){
      need(a.length===2&&types.every(t=>t==="bool")&&op.type==="bool","bool types");value=band(...a);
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
      need(fun.name==="f38"&&types.length===1&&types[0]==="u64"&&op.type==="u32","callee source ABI");value={k:"call_f39",a,b:32};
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
  const w=WITNESS[fun.name],s={regs:{rbp:ptr("frame",0),rsp:ptr("frame",-w.frame)},mem:{},condition:[],assigned:[],writes:[],trace:[],flags:{CF:null,ZF:null},guard_lemmas:[],callee_uses:[],left:false,returned:false};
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
function requiredFlag(s,name,effect){const f=s.flags[name];need(f&&f.k!=="unobserved_flag","defined observed flag "+name);effect.flags_read.push({flag:name,value:f});return f;}
function condition(s,cc,effect){
  if(cc==="b")return requiredFlag(s,"CF",effect);
  if(cc==="be")return not(band(not(requiredFlag(s,"CF",effect)),not(requiredFlag(s,"ZF",effect))));
  if(cc==="e")return requiredFlag(s,"ZF",effect);
  if(cc==="ne")return not(requiredFlag(s,"ZF",effect));
  throw Error("unsupported condition "+cc);
}
function flags(s,cf,zf,offset,effect){s.flags={CF:cf,ZF:zf};effect.flags_written={CF:cf,ZF:zf,other_flags:"Not observed in this fragment; no preservation claim."};effect.flags_source=offset;}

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
    need(fun.callee_summary_ready===true&&fun.name==="f38"&&block?.name==="choose"&&ins.target===WITNESS.f39.entry,"sole exact previously-proved f39 call");
    need(eqx(s.regs.rdi,ptr("frame",w.scratch))&&eqx(s.regs.rsi,ptr("frame",w.result_temp)),"private call vector pointers");
    need(eqx(s.regs.rsp,ptr("frame",-w.frame)),"SP before private call");
    const arg=s.mem["frame:"+w.scratch];need(arg&&!isptr(arg)&&arg.b<=64,"initialized u64 call argument");
    const value={k:"call_f39",a:[arg],b:32};s.mem["frame:"+w.result_temp]=value;
    e.memory_reads.push({address:ptr("frame",w.scratch),width:64,value:arg});e.memory_writes.push({address:ptr("frame",w.result_temp),width:64,value});
    for(const r of ["rax","rcx","rdx","rdi","rsi"])s.regs[r]={k:"unknown_reg",name:"after_f39_"+r,b:64};
    s.flags={CF:null,ZF:null};s.callee_uses.push({offset:ins.offset,target:ins.target,arg,result:value,summary:"Previously checked f39 HIA refinement and normalized u32 return; disjoint private child frame.",image_address_relation:{callee_entry:"code_bias + "+ins.target,return_address:"code_bias + "+ins.end,instantiation:"The f39 saved return-address invariant is instantiated with this normal CALL return address."}});e.callee_summary=s.callee_uses.at(-1);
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
    used.add(at);matches.push({source_path:at,kind:p.kind,condition:p.condition,all_assignment_values_equal:true,all_edge_arguments_or_return_equal:true});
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
  return {entry:w.entry,end:pc,frame_bytes:w.frame,argument_stride_bytes:16,result_slot_bytes_written:8,trace:s.trace,probe_reads:probes,instruction_count:steps};
}

function frameLayout(fun){
  const w=WITNESS[fun.name],ranges=fun.variables.map(x=>({kind:"value",name:x.name,low:x.offset,high:x.offset+8,type:x.type}));
  ranges.push({kind:"saved_output",low:-8,high:0});const maxParams=Math.max(...fun.blocks.map(b=>b.params.length),fun.name==="f38"?1:0);
  for(let i=0;i<maxParams;i++)ranges.push({kind:"scratch",low:w.scratch+i*16,high:w.scratch+i*16+8});
  if(fun.name==="f38")ranges.push({kind:"callee_result",low:w.result_temp,high:w.result_temp+8});
  for(const a of ranges)need(a.low>=-w.frame&&a.high<=0&&a.low%8===0&&a.high===a.low+8,"aligned disjoint qword frame interval");
  for(let i=0;i<ranges.length;i++)for(let j=i+1;j<ranges.length;j++)need(ranges[i].high<=ranges[j].low||ranges[j].high<=ranges[i].low,"disjoint frame cells");
  return {frame_bytes:w.frame,ranges,saved_BP:{low:0,high:8},return_address:{low:8,high:16},external_arguments_and_result_disjoint_from_callee_frame_and_control:"Required precondition, not discovered runtime authority."};
}
function f39LoopLemma(fun){
  need(fun.name==="f39","provider lemma");
  const block=n=>fun.blocks.find(x=>x.name===n),start=block("start"),scan=block("scan"),advance=block("advance"),result=block("result");
  need(start.ops.length===1&&start.ops[0].op==="const"&&start.ops[0].type==="u32"&&start.ops[0].value==="0","zero loop count");
  need(eqx(start.term,{kind:"jump",target:"scan",args:["word","initial_count"]}),"loop initialization");
  need(scan.ops.length===2&&scan.ops[0].op==="const"&&scan.ops[0].value==="0"&&scan.ops[1].op==="compare.eq"&&eqx(scan.ops[1].args,["remaining","zero"]),"zero termination condition");
  need(eqx(scan.term,{kind:"branch",value:"finished",yes:{target:"result",args:["count"]},no:{target:"advance",args:["remaining","count"]}}),"loop exit/advance edges");
  need(advance.ops.length===4&&advance.ops[0].op==="const"&&advance.ops[0].value==="1"&&advance.ops[1].op==="const"&&advance.ops[1].value==="1","unit loop constants");
  need(advance.ops[2].op==="int.shr.checked"&&eqx(advance.ops[2].args,["shift_word","shift_one"])&&advance.ops[3].op==="int.add.wrap"&&advance.ops[3].type==="u32"&&eqx(advance.ops[3].args,["old_count","count_one"]),"exact loop recurrence");
  need(eqx(advance.term,{kind:"jump",target:"scan",args:["next_word","next_count"]})&&result.ops.length===0&&eqx(result.term,{kind:"ret",value:"answer"}),"loop backedge and result");
  return {status:"STRUCTURAL_PREMISES_FOR_INDUCTION_CHECKED",invariant:"After i advances: remaining=floor(input_word/2^i), count=i modulo 2^32.",well_founded_rank:"For positive unsigned remaining, floor(remaining/2)<remaining; equivalently its bit length decreases by one.",maximum_advances:64,return_range:[0,64],normalized_output_bits:32,argument:"Unsigned input has at most 64 bits. Scan exits exactly at remaining=0. Count begins at 0 and increments once per advance, so it never reaches the u32 wrap point. The independently checked machine block relation preserves this recurrence and its parallel moves.",proof_kind:"Checked structural recurrence plus explicit integer induction; not concrete CPU execution or input sampling."};
}

const fullRange=b=>[0n,(1n<<BigInt(b))-1n];
function interval(x,bounds){
  if(islit(x))return [BigInt(x.v),BigInt(x.v)];
  if(x.k==="var"){need(bounds[x.name],"interval parameter");return bounds[x.name];}
  if(x.k==="call_f39")return [0n,64n];
  const args=(x.a||[]).map(a=>interval(a,bounds));
  if(x.k==="not")return [1n-args[0][1],1n-args[0][0]];
  if(x.k==="bool_and")return [args[0][0]&args[1][0],args[0][1]&args[1][1]];
  if(["lt","le","eq"].includes(x.k)){
    const [a,b]=args;let yes=false,no=false;
    if(x.k==="lt"){yes=a[1]<b[0];no=a[0]>=b[1];}
    if(x.k==="le"){yes=a[1]<=b[0];no=a[0]>b[1];}
    if(x.k==="eq"){yes=a[0]===a[1]&&b[0]===b[1]&&a[0]===b[0];no=a[1]<b[0]||b[1]<a[0];}
    return yes?[1n,1n]:no?[0n,0n]:[0n,1n];
  }
  if(x.k==="add64"||x.k==="add32"){
    const n=x.k==="add64"?64:32,max=(1n<<BigInt(n))-1n,lo=args[0][0]+args[1][0],hi=args[0][1]+args[1][1];
    return hi<=max?[lo,hi]:fullRange(n);
  }
  if(x.k==="sub64"||x.k==="sub32"){
    const n=x.k==="sub64"?64:32,lo=args[0][0]-args[1][1],hi=args[0][1]-args[1][0];
    return lo>=0n?[lo,hi]:fullRange(n);
  }
  if(x.k==="low")return args[0][1]<(1n<<BigInt(x.n))?args[0]:fullRange(x.n);
  if(x.k==="and64")return [0n,args[0][1]<args[1][1]?args[0][1]:args[1][1]];
  if(x.k==="shr64"||x.k==="shl64"){
    const [a,c]=args;need(c[0]>=0n&&c[1]<64n,"abstract shift proven range");
    if(x.k==="shr64")return [a[0]>>c[1],a[1]>>c[0]];
    const hi=a[1]<<c[1];return hi<=U64?[a[0]<<c[0],hi]:fullRange(64);
  }
  throw Error("unmodeled interval expression "+x.k);
}
function narrow(bounds,x,lo,hi){
  if(x.k!=="var")return true;const before=bounds[x.name];
  const next=[before[0]>lo?before[0]:lo,before[1]<hi?before[1]:hi];bounds[x.name]=next;return next[0]<=next[1];
}
function refine(bounds,x,truth=true){
  const v=interval(x,bounds);if(truth&&v[1]===0n||!truth&&v[0]===1n)return false;
  if(truth&&v[0]===1n||!truth&&v[1]===0n)return true;
  if(x.k==="not")return refine(bounds,x.a[0],!truth);
  if(x.k==="bool_and"&&truth)return refine(bounds,x.a[0],true)&&refine(bounds,x.a[1],true);
  if(!["lt","le","eq"].includes(x.k))return true;
  const [a,b]=x.a,ra=interval(a,bounds),rb=interval(b,bounds);let ok=true;
  if(x.k==="lt"&&truth)ok=narrow(bounds,a,0n,rb[1]-1n)&&narrow(bounds,b,ra[0]+1n,U64);
  if(x.k==="lt"&&!truth)ok=narrow(bounds,a,rb[0],U64)&&narrow(bounds,b,0n,ra[1]);
  if(x.k==="le"&&truth)ok=narrow(bounds,a,0n,rb[1])&&narrow(bounds,b,ra[0],U64);
  if(x.k==="le"&&!truth)ok=narrow(bounds,a,rb[0]+1n,U64)&&narrow(bounds,b,0n,ra[1]-1n);
  if(x.k==="eq"&&truth)ok=narrow(bounds,a,rb[0],rb[1])&&narrow(bounds,b,ra[0],ra[1]);
  if(x.k==="eq"&&!truth){
    if(rb[0]===rb[1]){const k=rb[0];if(ra[0]===k)ok=narrow(bounds,a,k+1n,U64);else if(ra[1]===k)ok=narrow(bounds,a,0n,k-1n);}
    if(ok&&ra[0]===ra[1]){const k=ra[0];if(rb[0]===k)ok=narrow(bounds,b,k+1n,U64);else if(rb[1]===k)ok=narrow(bounds,b,0n,k-1n);}
  }return ok;
}
function shiftUnreachability(fun){
  need(fun.name==="f38","acyclic selector interval proof");
  const queue=[{name:"start",args:fun.params.map(v=>fullRange(widthOf(v.type))),route:[]}],checks=[],routes=[];let visited=0;
  while(queue.length){
    const item=queue.pop();need(++visited<=64&&!item.route.includes(item.name),"bounded acyclic source interval paths");
    const block=fun.blocks.find(b=>b.name===item.name),spec=blockSpec(fun,block),bounds={};
    block.params.forEach((p,i)=>bounds[fun.name+"."+block.name+"."+p.name]=item.args[i]);
    for(const op of block.ops.filter(x=>x.op==="int.shr.checked"||x.op==="int.shl.checked")){
      const range=interval(spec.values[op.args[1]],bounds);
      need(range[0]>=0n&&range[1]<64n,"all-entry checked-shift range "+block.name+"."+op.name);
      checks.push({block:block.name,operation:op.name,route:[...item.route,item.name],count_interval:range.map(String),trap_edge_unreachable:true});
    }
    for(const p of spec.paths){
      const next=clone(bounds);let possible=true;
      for(const c of p.condition)if(!refine(next,c,true)){possible=false;break;}
      if(!possible){routes.push({route:[...item.route,item.name],kind:p.kind,reason:"path predicate impossible under propagated intervals"});continue;}
      need(p.kind!=="trap","no possible source checked-shift trap");
      if(p.kind==="goto")queue.push({name:p.target,args:p.args.map(a=>interval(a,next)),route:[...item.route,item.name]});
      else routes.push({route:[...item.route,item.name],kind:"ret",return_interval:interval(p.value,next).map(String)});
    }
  }
  need(new Set(checks.map(x=>x.block+"."+x.operation)).size===2,"both selector shifts covered");
  return {status:"ENTRY_INTERVALS_EXCLUDE_BOTH_F38_SHIFT_TRAPS",entry_domain:"All three parameters range over every u64 value.",checked_shift_instances:checks,conservative_paths:routes,visited_source_block_states:visited,provider_shift:{count_interval:["1","1"],trap_edge_unreachable:true,reason:"f39.advance uses the exact constant one; loop recurrence checked separately."}};
}

function exactInteger(x){
  if(typeof x==="bigint")return x;
  need(typeof x==="number"&&Number.isSafeInteger(x),"exact integer annotation");return BigInt(x);
}
export function parseLosslessIntegerJSON(raw){
  need(typeof raw==="string"&&raw.length<=1048576,"bounded fixed integer JSON");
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
  need(report.schema==="heptakernel.ready-helper-restricted-x86-data-decode.v1"&&report.status==="FIXED_BYTE_DECODE_AND_LISTING_JOIN_PASS"&&report.complete_postreads_equal===true,"fixed decoder completion shape");
  need(report.inputs.object.git_blob==="ee8035b0ebab314f02a2bfa7f262f80721dd24bd"&&report.inputs.source.git_blob==="d4de068775008199b30699cd89f756220d5b8f6a","exact object/source report binding");
  const rows=report.instructions;need(Array.isArray(rows)&&rows.length===328,"328 instructions");
  const out=[];let next=70373;
  for(const r of rows){
    need(r.text_offset===next&&r.next_offset===r.text_offset+r.size&&r.size>=1&&r.size<=15&&/^(?:[0-9a-f]{2})+$/.test(r.raw_hex)&&r.raw_hex.length===r.size*2,"continuous decoded bytes");
    need(r.operand_order==="semantic destination/lhs first"&&r.encoding.legacy_prefixes.length===0,"fixed encoding profile");
    need(r.encoding.rex===null||r.encoding.rex.byte===72&&r.encoding.rex.W===1&&r.encoding.rex.R===0&&r.encoding.rex.X===0&&r.encoding.rex.B===0,"exact REX subset");
    const x={offset:r.text_offset,end:r.next_offset,size:r.size,raw_hex:r.raw_hex,op:r.mnemonic};
    const two=["mov","movabs","movzbl","lea","cmp","test","and","add","sub","shr","shl"];
    if(two.includes(r.mnemonic)){
      need(r.operands.length===2,"two explicit operands");x.dst=operand(r.operands[0]);x.src=operand(r.operands[1]);
      if(r.mnemonic==="movabs")x.op="mov";if(r.mnemonic==="movzbl")x.op="movzx";
      if(x.op!=="movzx"&&x.op!=="lea"&&x.src.kind==="reg")need(x.src.width===x.dst.width||["shl","shr"].includes(x.op)&&x.src.width===8,"matching operand widths");
    }else if(["setb","setbe","sete","setne"].includes(r.mnemonic)){
      need(r.operands.length===1,"set operand count");x.op="setcc";x.cc=r.mnemonic.slice(3);x.dst=operand(r.operands[0]);
    }else if(["je","jb","jmp","call"].includes(r.mnemonic)){
      need(r.operands.length===1&&r.operands[0].kind==="relative_target","relative control operand");
      const rel=r.operands[0],disp=immediateValue(rel.encoding);
      need([8,32].includes(rel.encoding.encoded_width)&&Number.isSafeInteger(Number(disp.value)),"bounded signed relative displacement");
      need(r.control.target===rel.text_offset&&r.control.target===r.next_offset+Number(disp.value),"relative target arithmetic");x.target=r.control.target;
      if(r.mnemonic==="je"||r.mnemonic==="jb"){x.op="jcc";x.cc=r.mnemonic.slice(1);need(r.control.kind==="conditional_branch"&&r.control.fallthrough===r.next_offset,"conditional fallthrough");}
      else need(r.control.kind===(r.mnemonic==="call"?"direct_call":"direct_jump"),"control kind");
    }else if(r.mnemonic==="push"){
      need(r.operands.length===1&&r.stack_effect.rsp_change===-8,"push shape");x.src=operand(r.operands[0]);
    }else {
      need(["leave","ret","ud2"].includes(r.mnemonic)&&r.operands.length===0,"zero operand fragment op");
      if(r.mnemonic==="ud2")need(r.control.kind==="trap"&&r.control.trap==="#UD","UD2 trap annotation");
    }
    const expectedFlags=x.op==="setcc"||x.op==="jcc"?(x.cc==="b"?["CF"]:x.cc==="be"?["CF","ZF"]:["ZF"]):[];
    need(eqx([...r.flags.read].sort(),expectedFlags.sort()),"explicit flags-read metadata");
    out.push(x);next=r.next_offset;
  }
  need(next===72371&&out.filter(x=>x.offset<71924).length===255&&out.filter(x=>x.offset>=71924).length===73,"two complete function intervals");
  const starts=new Set(out.map(x=>x.offset));for(const i of out)if(i.target!==undefined)need(starts.has(i.target),"control target instruction boundary");
  need(out.filter(x=>x.op==="call").length===1&&out.filter(x=>x.op==="ud2").length===3,"one call and three checked trap sites");
  return out;
}

function proveIR(functions,ir){
  const index=new Map(ir.map(x=>[x.offset,x])),proofs=[];
  need(index.size===328,"unique full instruction index");
  for(const name of ["f39","f38"]){
    const fun=functions.find(x=>x.name===name);need(fun,"function present");
    need(fun.result===(name==="f39"?"u32":"u64"),"result type");
    if(name==="f39")need(eqx(fun.params,[{name:"word",type:"u64"}]),"provider parameters");
    else{
      need(eqx(fun.params,[{name:"ready",type:"u64"},{name:"count",type:"u64"},{name:"current",type:"u64"}]),"selector parameters");
      need(proofs[0].name==="f39"&&proofs[0].all_returns_normalized_bits===32,"callee proof dependency");
      fun.callee_summary_ready=true;
    }
    need(eqx(fun.blocks.map(x=>x.name),Object.keys(WITNESS[name].blocks)),"all source block witnesses");
    const layout=frameLayout(fun),entry=prologue(fun,index),blocks=fun.blocks.map(b=>blockMachine(fun,b,index));
    for(const block of blocks)for(const p of block.machine_paths.filter(p=>p.kind==="ret"))need(p.value.b<=widthOf(fun.result),"return word normalization");
    const covered=[...entry.trace.map(x=>x.offset),...blocks.flatMap(x=>x.instruction_offsets)].sort((a,b)=>a-b),expected=ir.filter(x=>x.offset>=WITNESS[name].entry&&x.offset<WITNESS[name].end).map(x=>x.offset);
    need(eqx(covered,expected)&&new Set(covered).size===covered.length,"whole function instruction partition");
    proofs.push({name,entry,layout,blocks,all_returns_normalized_bits:widthOf(fun.result),instruction_count:covered.length,source_statement_count:fun.blocks.reduce((n,b)=>n+b.ops.length,0),...(name==="f39"?{loop_lemma:f39LoopLemma(fun)}:{trap_unreachability:shiftUnreachability(fun)})});
  }
  const proofOffsets=proofs.flatMap(p=>[...p.entry.trace.map(x=>x.offset),...p.blocks.flatMap(b=>b.instruction_offsets)]).sort((a,b)=>a-b);
  need(eqx(proofOffsets,ir.map(x=>x.offset)),"every raw decoded instruction has a semantic relation");
  const edgeKey=(a,b)=>a+"->"+b,observed=new Set(),expected=[];
  for(const p of proofs){
    for(const t of p.entry.trace)observed.add(edgeKey(t.offset,t.end));
    for(const b of p.blocks){
      b.all_CFG_edges.forEach(e=>observed.add(edgeKey(e.from,e.to)));
      for(const path of b.machine_paths){
        const last=path.trace.at(-1);
        if(path.kind==="ret")observed.add(edgeKey(last.offset,"return"));
        if(path.kind==="trap")observed.add(edgeKey(last.offset,"#UD"));
        path.callee_uses.forEach(c=>observed.add(edgeKey(c.offset,c.target)));
      }
    }
  }
  for(const i of ir){
    const targets=i.op==="jcc"?[i.target,i.end]:i.op==="jmp"?[i.target]:i.op==="call"?[i.target,i.end]:i.op==="ret"?["return"]:i.op==="ud2"?["#UD"]:[i.end];
    for(const target of targets){const k=edgeKey(i.offset,target);need(observed.has(k),"every raw CFG edge observed in block relation "+k);expected.push({from:i.offset,to:target});}
  }
  need(observed.size===expected.length,"no additional unaccounted control edge");
  const child={parent_frame_bytes:WITNESS.f38.frame,child_frame_bytes:WITNESS.f39.frame,return_slot:[-1384,-1376],saved_parent_BP:[-1392,-1384],child_frame:[-2192,-1392],argument:[-1376,-1368],result:[-864,-856]};
  need(child.return_slot[0]===-WITNESS.f38.frame-8&&child.saved_parent_BP[0]===-WITNESS.f38.frame-16&&child.child_frame[0]===-WITNESS.f38.frame-16-WITNESS.f39.frame,"computed nested frame coordinates");
  const areas=[child.return_slot,child.saved_parent_BP,child.child_frame,child.argument,child.result];
  for(let i=0;i<areas.length;i++)for(let j=i+1;j<areas.length;j++)need(areas[i][1]<=areas[j][0]||areas[j][1]<=areas[i][0],"all nested active regions disjoint");
  return {functions:proofs,instruction_count:328,bytes:1998,HIA_blocks:13,complete_CFG_edges:expected,CFG_edge_count:expected.length,internal_call_memory_geometry:child,complete_activation_memory:{f38_and_nested_f39:{coordinates:"relative to f38 RBP",parent_locals:[-1376,0],parent_saved_BP:[0,8],parent_incoming_return:[8,16],nested_CALL_return:child.return_slot,nested_saved_parent_BP:child.saved_parent_BP,nested_f39_locals:child.child_frame,covered_span:[-2192,16]},standalone_f39:{coordinates:"relative to f39 RBP",locals:[-800,0],saved_BP:[0,8],incoming_return:[8,16],covered_span:[-800,16]},scope:"Every activation/control byte, including read-only incoming return cells. External argument/result regions must be disjoint from this complete set, not merely from the write footprint."},combined_may_write_footprint:{coordinates:"relative to f38 RBP except external output",parent_locals:[-1376,0],parent_saved_BP:[0,8],nested_CALL_return:child.return_slot,nested_saved_parent_BP:child.saved_parent_BP,nested_f39_locals:child.child_frame,nested_result:child.result,external_result:{region:"output",offset:0,bytes:8},scope:"Conservative complete transitive footprint. Child frame and control-cell writes are included, not inferred absent from the caller-only write list."},all_source_assignments_and_parallel_edge_values_equal:true,all_return_values_normalized:true,all_shift_trap_edges_unreachable_from_typed_function_entry:true,undefined_or_forgotten_flags_observed:false};
}
const PRECONDITIONS=[
 "Exactly the fixed object bytes and the fixed HIA pair are related; no other compiler output or caller is covered.",
 "x86-64 long mode, 64-bit address size, the decoded ISA fragment, little-endian qword memory, and CET shadow stack disabled.",
 "A single immutable executable code mapping supplies every text offset at code_bias+offset, without wrap; near relative branches and CALL/RET use that uniform bias.",
 "All code, argument, result, stack, saved-BP and return-address accesses complete normally: mapped and permitted, canonical addresses, required physical lifetimes, no address wrap, no alignment or platform fault.",
 "External argument qwords (16-byte stride) and the 8-byte result destination are mutually disjoint and do not alias code or any byte of complete_activation_memory, including the parent incoming return [8,16), parent saved BP [0,8), parent locals, nested CALL return, nested saved parent BP and child locals. The standalone f39 contract likewise protects its entire frame, saved BP [0,8) and incoming return [8,16). Ranges are relative to the stated frame base. This isolation includes aliases through another virtual mapping and is stronger than nonoverlap with the may-write set.",
 "Within each symbolic region every qword offset is a multiple of 8; equal cells coincide and unequal 8-byte cells cannot partially overlap. A region base need not itself be aligned if accesses complete normally; cross-region physical isolation remains a separate premise.",
 "The complete local stack allocation, including the bottom qword read by each probe, is accessible. Parent scratch, parent result, nested return address, saved BP and child frame occupy the checked nonoverlapping ranges.",
 "No interrupt, signal, reentrant invocation, concurrent memory modification or other asynchronous state transition interferes with the two functions.",
 "The initial return address is valid for a normal near RET. Only RBP, RSP, the result qword and normal control return are related; caller-saved registers and arithmetic flags are not promised preserved."
];
export function proveBlockRelations(source,decoderReport){
  const functions=parseHIA(source),ir=normalizeDecoder(decoderReport),result=proveIR(clone(functions),ir),controls=[];
  for(const [name,offset,edit] of [
    ["remove_u32_zero_extension",0x11a56,i=>{i.dst.width=64;i.src.width=64;}],
    ["replace_unsigned_shift_guard_with_equality",0x1152e,i=>{i.cc="e";}],
    ["read_wrong_parallel_backedge_value",0x11a6d,i=>{i.src.displacement=-0xc0;}]
  ]){
    const altered=clone(ir),row=altered.find(i=>i.offset===offset);need(row,"synthetic control site");edit(row);
    let error=null;try{proveIR(clone(functions),altered);}catch(e){error=String(e.message);}
    need(error!==null,"semantic negative control must refuse "+name);
    controls.push({name,offset,status:"REFUSED",reason:error,scope:"Synthetic normalized instruction metadata only; not an admitted binary and never executed as CPU code."});
  }
  return {schema:"heptakernel.ready-helper-machine-block-relation.v1",status:"CONDITIONAL_FIXED_FRAGMENT_BLOCK_REFINEMENT_PASS",preconditions:PRECONDITIONS,...result,semantic_negative_controls:controls,proof_method:"Finite static transfer of symbolic bit-vector expressions per HIA block; exact operation values and all parallel-copy edge arguments compared, with checked loop induction and conservative source interval propagation.",trust_boundary:["The separately reviewed fixed byte decoder and its complete byte/report identity binding.","The explicit ISA projection implemented here and its algebraic normalization rules.","The listed memory/ABI/execution-mode assumptions are premises, not observed runtime facts."],not_proved:["Concrete runtime mapping, ownership, permissions, lifetime, nonaliasing or CET state.","Caller CAS/IRQ/concurrency/rollback semantics or a whole kernel path.","General compiler correctness or another binary sharing a byte substring."],scope:{target_execution:0,CPU_emulation:0,concrete_CPU_test_inputs:0,object_loading:0,old_project_method_calls:0,compiler_calls:0,native_units:0,guest_boots:0,refs_written:0}};
}
