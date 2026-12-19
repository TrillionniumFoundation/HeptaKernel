// SPDX-License-Identifier: MIT
// Fresh finite source/byte/ABI join; no target execution or old-method imports.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import {fileURLToPath} from "node:url";
const ROOT="/tmp/heptakernel-8180-ready-selector-calls-r-01",OUT=path.join(ROOT,"data-03");
const INPUT_ROOT="/tmp/heptakernel-8180-next-nine-stack-data-peer-01/inputs";
const pins={
 new_source:{file:INPUT_ROOT+"/new-source.hepta",bytes:85613,sha256:"60b55b74d0330d67d837aba12d56fc651db9f0a47efa36b9615c05b99ebb5bd5",git_blob:"d4de068775008199b30699cd89f756220d5b8f6a"},
 old_source:{file:INPUT_ROOT+"/old-source.hepta",bytes:85613,sha256:"3cee9d0d4aaf031b1029504c0a446bb6299e4964e01f37218a9c18c9d4fcf1b7",git_blob:"5830f63c108abc299d63ced1e45cbdebade3f0fe"},
 listing:{file:INPUT_ROOT+"/old-disassembly.stdout",bytes:656037,sha256:"d5b3a2b55b23eeac6e7a8f148c3985fc69b654cc0c24f8e4985b52a769018cb4",git_blob:"7ff647b8a6260fb63f47725ada246aca29d72e99"},
 old_object:{file:INPUT_ROOT+"/old-object.data",bytes:73120,sha256:"e940a498c0ec37bfcd4875f2ab25d9e08d6bdac2770fa255b83653571c69a4a4",git_blob:"8bf6013c3dcbc8e5db53f79d1e816caa570f180c"},
 new_object:{file:INPUT_ROOT+"/new-object-1.data",bytes:73120,sha256:"8f2cc2c0af594f5cbaa94295727ee11fff6535a9dc777e892f02469a4f417469",git_blob:"ee8035b0ebab314f02a2bfa7f262f80721dd24bd"},
 old_frames:{file:INPUT_ROOT+"/old-static-stack-report.json",bytes:58133,sha256:"9b3eb58fcfca9d7607e450a9a801d495b35540b99c28c425ab4c839b29f55a8d",git_blob:"243bf7c490398088552959bbbdbca61bfc45ce20"},
 helper_relation:{file:"/tmp/heptakernel-8180-ready-machine-map-r-01/data-02/proof-result.json",bytes:1449511,sha256:"c3b28cada7eabeefe9b39441064987e37681c09dec1a6e912be7923629a0f12e",git_blob:"3936f807a7b4217057fb47cd8006eef3a29215f6"},
 helper_original:{file:ROOT+"/helper-original-executions.json",bytes:8985,sha256:"b128695ea9b59de0d07e8ce8ac4e6adcac3537e81a7b2cac75b29f9bcffb9420",git_blob:"cf9fac7904fca5dc6b6f699a2ff9001b709271a6"}
};
const SITES=[
 {name:"f12",entry:22013,end:25073,F:2224,block:"choose",block_start:23603,call:23659,old_target:"f13",old_address:20002},
 {name:"f10",entry:25073,end:27612,F:1808,block:"preempt",block_start:26909,call:27047,old_target:"f13",old_address:20002},
 {name:"f31",entry:56698,end:58697,F:1584,block:"choose",block_start:57682,call:57738,old_target:"f27",old_address:45881}
];
const need=(x,why)=>{if(!x)throw Error(why);};
const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
const id=b=>({bytes:b.length,sha256:crypto.createHash("sha256").update(b).digest("hex"),git_blob:crypto.createHash("sha1").update(Buffer.from("blob "+b.length+"\0")).update(b).digest("hex")});
function noLinks(file){
 need(path.isAbsolute(file)&&path.normalize(file)===file,"normalized absolute input");let current="/";const parts=file.split("/").filter(Boolean);
 for(let i=0;i<parts.length;i++){current=path.join(current,parts[i]);const st=fs.lstatSync(current,{bigint:true});need(!st.isSymbolicLink(),"no symlink");if(i+1<parts.length)need(st.isDirectory(),"directory component");}
}
const state=s=>Object.fromEntries(["dev","ino","mode","size","mtimeNs","ctimeNs","nlink"].map(k=>[k,s[k].toString()]));
function read(file,pin=null){
 noLinks(file);const fd=fs.openSync(file,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);
 try{const before=fs.fstatSync(fd,{bigint:true});need(before.isFile()&&before.size>0n&&before.size<=2097152n,"bounded regular input");const bytes=fs.readFileSync(fd),after=fs.fstatSync(fd,{bigint:true}),named=fs.lstatSync(file,{bigint:true});need(same(state(before),state(after))&&same(state(before),state(named))&&BigInt(bytes.length)===before.size,"stable whole input");const identity=id(bytes);if(pin)for(const k of["bytes","sha256","git_blob"])need(identity[k]===pin[k],"whole input "+k);return {file,bytes,identity,state:state(before)};}finally{fs.closeSync(fd);}
}
const ascii=r=>{need(r.bytes.every(x=>x<128),"ASCII input");return r.bytes.toString("ascii");};
function save(file,value){
 const bytes=Buffer.from(JSON.stringify(value,null,2)+"\n");need(bytes.length<=4194304,"bounded new result");const fd=fs.openSync(file,fs.constants.O_WRONLY|fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_NOFOLLOW,0o600);
 try{fs.writeFileSync(fd,bytes);fs.fsyncSync(fd);}finally{fs.closeSync(fd);}need(fs.readFileSync(file).equals(bytes),"complete output readback");return id(bytes);
}

const params=raw=>raw===""?[]:raw.split(",").map(s=>{const m=/^([A-Za-z_]\w*):(u64|u32|bool)$/.exec(s);need(m,"typed source parameter");return {name:m[1],type:m[2]};});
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
function listingRows(raw,oldText){
 const rows=[];for(const line of raw.split("\n")){const m=/^\s*([0-9a-f]+):\s*((?:[0-9a-f]{2}(?:\s+|$))+)\s*([a-z][a-z0-9.]*)\s*(.*)$/.exec(line);if(m)rows.push({at:parseInt(m[1],16),hex:m[2].replace(/\s+/g,""),mnemonic:m[3],operands:m[4],original_line:line});}
 need(rows.length===12069,"complete saved listing count");let end=0;
 for(const r of rows){const bytes=Buffer.from(r.hex,"hex");need(r.at===end&&bytes.length>0&&bytes.length<=15,"continuous saved listing");end+=bytes.length;need(bytes.equals(oldText.subarray(r.at,end)),"all listing raw bytes match original object");}
 need(end===oldText.length,"entire original text covered");return rows;
}

const GPR=["rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi"];
const reg=(i,width)=>({kind:"register",name:GPR[i],width});
function decode(text,start,limit){
 let p=start,lock=false,rex=false;const writes=[],reads=[],mem=[];
 const take=()=>{need(p<limit,"instruction within fixed function");return text[p++];};
 const signed=n=>{need(p+n<=limit,"signed immediate extent");const x=n===1?text.readInt8(p):text.readInt32LE(p);p+=n;return x;};
 const unsigned64=()=>{need(p+8<=limit,"imm64 extent");const x=text.readBigUInt64LE(p);p+=8;return x.toString();};
 if(text[p]===0xf0){lock=true;p++;}if(text[p]===0x48){rex=true;p++;}
 const width=rex?64:32,opcode=take();let op=null,dst=null,src=null,control="fallthrough",target=null,cc=null,implicit=null;
 function modrm(bits){
  const b=take(),mod=b>>6,ri=(b>>3)&7,rm=b&7;let operand;
  if(mod===3)operand=reg(rm,bits);
  else{
   let base=GPR[rm],index=null,scale=1,disp=0;
   if(rm===4){const sib=take();scale=1<<(sib>>6);const ix=(sib>>3)&7,bs=sib&7;index=ix===4?null:GPR[ix];base=GPR[bs];need(!(mod===0&&bs===5),"no absolute SIB form");}
   need(!(mod===0&&rm===5),"no RIP-relative form in caller fragment");
   if(mod===1)disp=signed(1);if(mod===2)disp=signed(4);
   operand={kind:"memory",base,index,scale,displacement:disp,width:bits};mem.push(operand);
  }
  return {mod,ri,rm,operand,register:reg(ri,bits)};
 }
 const write=o=>{if(o.kind==="register")writes.push(o.name);};
 if(opcode===0x55){need(!lock&&!rex,"push encoding");op="push";src=reg(5,64);writes.push("rsp");implicit="push_saved_BP";}
 else if(opcode===0xc9){need(!lock&&!rex,"leave encoding");op="leave";writes.push("rbp","rsp");implicit="leave";}
 else if(opcode===0xc3){need(!lock&&!rex,"ret encoding");op="ret";writes.push("rsp");control="return";}
 else if(opcode===0xe8||opcode===0xe9||opcode===0xeb){
  need(!lock&&!rex,"relative control prefix");const d=signed(opcode===0xeb?1:4);target=p+d;op=opcode===0xe8?"call":"jmp";control=opcode===0xe8?"call":"jump";if(op==="call"){writes.push("rsp");implicit="normal_callee_return_required";}
 }else if(opcode===0x72||opcode===0x74){
  need(!lock&&!rex,"short conditional prefix");const d=signed(1);target=p+d;op=opcode===0x72?"jb":"je";control="conditional";cc=opcode===0x72?"b":"e";
 }else if(opcode>=0xb8&&opcode<=0xbf){
  need(rex&&!lock,"exact imm64 MOV");op="movabs";dst=reg(opcode-0xb8,64);src={kind:"immediate",value:unsigned64(),width:64};write(dst);
 }else if([0x89,0x8b,0x8d,0x21,0x09,0x31,0x01,0x29,0x39,0x85].includes(opcode)){
  need(!lock,"ordinary instruction without LOCK");const m=modrm(width);
  if(opcode===0x89){op="mov";dst=m.operand;src=m.register;write(dst);}
  else if(opcode===0x8b){op="mov";dst=m.register;src=m.operand;write(dst);}
  else if(opcode===0x8d){need(m.mod!==3&&rex,"LEA memory qword");op="lea";dst=m.register;src=m.operand;write(dst);}
  else {op=({33:"and",9:"or",49:"xor",1:"add",41:"sub",57:"cmp",133:"test"})[opcode];need(m.mod===3,"register ALU fragment");dst=m.operand;src=m.register;if(!["cmp","test"].includes(op))write(dst);}
 }else if(opcode===0x81||opcode===0x83){
  need(!lock,"group immediate prefix");const m=modrm(width),value=signed(opcode===0x81?4:1);need(m.mod===3&&[0,4,5,7].includes(m.ri),"limited group immediate");
  op=({0:"add",4:"and",5:"sub",7:"cmp"})[m.ri];dst=m.operand;src={kind:"immediate",value:String(value),width};if(op!=="cmp")write(dst);
 }else if(opcode===0xf6){
  need(!lock&&!rex,"byte TEST prefix");const m=modrm(8);need(m.mod===3&&m.ri===0&&m.rm<4,"low-byte register TEST /0");op="test";dst=m.operand;src={kind:"immediate",value:String(take()),width:8};
 }else if(opcode===0xd3){
  need(!lock&&rex,"64-bit CL shift");const m=modrm(64);need(m.mod===3&&[4,5].includes(m.ri),"SHL/SHR register fragment");op=m.ri===4?"shl":"shr";dst=m.operand;src=reg(1,8);write(dst);
 }else if(opcode===0x0f){
  const second=take();
  if(second===0x0b){need(!lock&&!rex,"UD2 prefix");op="ud2";control="trap";}
  else if(second===0xae){need(!lock&&!rex&&take()===0xf0,"exact MFENCE");op="mfence";}
  else if(second===0x82||second===0x84){need(!lock&&!rex,"near conditional prefix");const d=signed(4);target=p+d;op=second===0x82?"jb":"je";control="conditional";cc=second===0x82?"b":"e";}
  else if([0x92,0x93,0x94,0x95,0x96,0x97].includes(second)){
   need(!lock&&!rex,"low byte SETcc prefix");const m=modrm(8);need(m.mod===3&&m.ri===0&&m.rm===0,"observed SETcc AL");op=({146:"setb",147:"setae",148:"sete",149:"setne",150:"setbe",151:"seta"})[second];dst=m.operand;write(dst);
  }else if(second===0xb6){need(!lock&&!rex,"byte to dword MOVZX");const m=modrm(8);need(m.mod===3&&m.rm===0&&m.ri===0,"observed MOVZX AL,EAX");op="movzbl";dst=reg(m.ri,32);src=m.operand;write(dst);}
  else if(second===0xb1){need(lock&&rex,"exact locked qword CMPXCHG");const m=modrm(64);need(m.mod!==3,"memory CMPXCHG only");op="cmpxchg";dst=m.operand;src=m.register;writes.push("rax");implicit="atomic_external_memory_write";}
  else throw Error("unhandled 0F opcode "+second.toString(16));
 }else throw Error("unhandled opcode "+opcode.toString(16)+" at "+start);
 need(!lock||op==="cmpxchg","LOCK only admitted on CMPXCHG");need(p<=limit&&p-start<=15&&op,"complete limited decoder");
 return {at:start,end:p,size:p-start,hex:text.subarray(start,p).toString("hex"),op,dst,src,writes:[...new Set(writes)],memory_operands:mem,control,target,cc,implicit,lock,rex};
}
function decodeCaller(text,site,listMap){
 const rows=[];let p=site.entry;
 while(p<site.end){const row=decode(text,p,site.end),old=listMap.get(p);need(old&&old.hex.length===row.hex.length,"independent instruction boundary agrees with saved listing");need(old.mnemonic===(row.lock?"lock":row.op),"independent opcode agrees with saved listing");rows.push(row);p=row.end;}
 need(p===site.end,"whole selected caller independently decoded");return rows;
}

const rr=(o,name,width=64)=>o?.kind==="register"&&o.name===name&&o.width===width;
const mm=(o,offset,width=64)=>o?.kind==="memory"&&o.base==="rbp"&&o.index===null&&o.scale===1&&o.displacement===offset&&o.width===width;
function prefixState(rows,site){
 const by=new Map(rows.map(r=>[r.at,r])),succ=new Map(),reverse=new Map(rows.map(r=>[r.at,[]]));
 for(const r of rows){
  const next=r.control==="return"||r.control==="trap"?[]:r.control==="jump"?[r.target]:r.control==="conditional"?[r.target,r.end]:[r.end];
  for(const at of next){need(by.has(at),"in-function CFG edge");reverse.get(at).push(r.at);}succ.set(r.at,next);
 }
 function walk(start,edge){const todo=[start],seen=new Set();while(todo.length){const at=todo.pop();if(seen.has(at))continue;seen.add(at);need(seen.size<=rows.length,"bounded CFG traversal");todo.push(...edge.get(at));}return seen;}
 const reachable=walk(site.entry,succ),ancestors=walk(site.call,reverse);need(reachable.has(site.call),"call syntactically reachable from entry");
 const prefix=rows.filter(r=>reachable.has(r.at)&&ancestors.has(r.at)&&r.at!==site.call),allowed=new Set([site.entry,site.entry+1,site.entry+4]);
 need(prefix.slice(0,3).map(r=>r.at).join(",")===[site.entry,site.entry+1,site.entry+4].join(","),"entry prefix order");
 need(prefix[0].hex==="55"&&prefix[1].hex==="4889e5"&&prefix[2].op==="sub"&&rr(prefix[2].dst,"rsp")&&prefix[2].src.value===String(site.F),"exact saved BP/frame allocation prologue");
 const writes=[];
 for(const r of prefix){
  need(r.control!=="call"&&r.op!=="leave"&&r.op!=="ret","no earlier call or frame destruction on any predecessor path");
  if(r.writes.some(x=>x==="rsp"||x==="rbp"))need(allowed.has(r.at),"no later RSP/RBP change before selector call");
  if(r.dst?.kind==="memory"&&(r.op==="mov"||r.op==="cmpxchg")){
   need(r.op==="mov"&&r.dst.base==="rbp"&&r.dst.index===null&&r.dst.displacement>=-site.F&&r.dst.displacement+r.dst.width/8<=0,"prefix writes confined to allocated caller frame");
   writes.push({at:r.at,offset:r.dst.displacement,bytes:r.dst.width/8});
  }
 }
 need(reverse.get(site.entry).length===0&&same(reverse.get(site.entry+1),[site.entry])&&same(reverse.get(site.entry+4),[site.entry+1])&&same(succ.get(site.entry),[site.entry+1])&&same(succ.get(site.entry+1),[site.entry+4]),"prologue dominance without reentry");
 const prefixNodes=new Set(prefix.map(r=>r.at));prefixNodes.add(site.call);for(const r of prefix)for(const to of succ.get(r.at))if(prefixNodes.has(to))need(to>r.at,"acyclic forward normal prefix excludes repeated prologue allocation");
 return {entry:site.entry,call:site.call,normal_prefix_instructions:prefix.length,at_call_RBP_equal_P:true,at_call_RSP_equal_P_minus_F:true,earlier_calls_on_any_syntactic_predecessor_path:0,caller_allocation_bytes:site.F,frame_writes_before_call:writes,proof_boundary:"If entered at the fixed caller entry and the call is reached along normal direct flow, with the stated memory/control premises. No branch feasibility or caller arithmetic theorem."};
}
function incomingPhi(fn,block,rows,site){
 const incoming=[];for(const b of fn.blocks)if(b.term.kind==="branch"){if(b.term.yes.target===block.name)incoming.push({block:b,edge:b.term.yes,side:"yes"});if(b.term.no.target===block.name)incoming.push({block:b,edge:b.term.no,side:"no"});}else if(b.term.kind==="jump"&&b.term.target===block.name)incoming.push({block:b,edge:b.term,side:"jump"});
 need(incoming.length===1&&incoming[0].side==="yes","one fixed incoming source true edge");
 const jumpIndices=rows.map((r,i)=>r.op==="jmp"&&r.target===site.block_start?i:-1).filter(i=>i>=0);need(jumpIndices.length===1,"one incoming machine block jump");
 const ji=jumpIndices[0],n=block.params.length,si=ji-4*n;need(si>=3,"complete parallel copy predecessor");const records=[];
 const scratchCells=block.params.map((_p,i)=>[-site.F+16*i,-site.F+16*i+8]),sourceCells=fn.order.map(v=>[v.offset,v.offset+8]);
 for(let i=0;i<scratchCells.length;i++){const cell=scratchCells[i];need(cell[0]>=-site.F&&cell[1]<=0&&cell[0]%8===0,"complete parallel scratch within frame");for(const other of [...sourceCells,[-site.F+512,-site.F+520],[-8,0],[0,16]])need(disjoint(cell,other),"every parallel scratch cell separate from all SSA/result/control cells");for(let j=i+1;j<scratchCells.length;j++)need(disjoint(cell,scratchCells[j]),"parallel scratch cells mutually disjoint");}
 const load=(r,off)=>r.op==="mov"&&rr(r.dst,"rax")&&mm(r.src,off);
 const store=(r,off)=>r.op==="mov"&&mm(r.dst,off)&&rr(r.src,"rax");
 for(let i=0;i<n;i++){
  const from=incoming[0].edge.args[i],to=block.params[i],scratch=-site.F+16*i;
  need(fn.types[from]===to.type&&to.type==="u64","selected edge u64 type");
  const a=rows[si+2*i],b=rows[si+2*i+1],c=rows[si+2*n+2*i],d=rows[si+2*n+2*i+1];
  need(load(a,fn.slots[from])&&store(b,scratch)&&load(c,scratch)&&store(d,fn.slots[to.name]),"complete two-phase incoming parameter copy");
  records.push({source_value:from,source_slot:fn.slots[from],scratch_slot:scratch,target_parameter:to.name,target_slot:fn.slots[to.name],bytes:8,instructions:[a,b,c,d]});
 }
 const branch=rows[si-1],test=rows[si-2],cond=rows[si-3],term=incoming[0].block.term;
 need(cond.op==="mov"&&rr(cond.dst,"rax")&&mm(cond.src,fn.slots[term.value])&&fn.types[term.value]==="bool","source branch condition cell");
 need(test.op==="test"&&rr(test.dst,"rax")&&rr(test.src,"rax"),"actual zero test of source condition cell");
 need(branch.op==="je"&&branch.target===rows[ji].end,"false edge skips complete true copy sequence");
 for(const r of rows)if(r.target!==null)need(!(r.target>=rows[si].at&&r.target<rows[ji].end),"no explicit control transfer enters parallel-copy interior");
 return {source_predecessor:incoming[0].block.name,source_terminator:term,condition_load:cond,condition_test:test,false_branch:branch,true_jump:rows[ji],parallel_copy_records:records,complete_parallel_scratch_cells:scratchCells,all_parallel_scratch_disjoint_from_SSA_result_and_control:true,source_value_invariant_required:true,scope:"Connects stored typed source values and complete copy operations; does not establish how the caller previously computed those values or whether its predicate is true."};
}

const U64=(1n<<64n)-1n;
const literal=n=>({kind:"u64",value:(BigInt(n)&U64).toString()});
const value=(fn,block,name)=>({kind:"caller_block_parameter",function:fn,block,name,type:"u64"});
const operation=(kind,a,b)=>({kind,lhs:a,rhs:b});
function setupRelation(fn,block,callOp,rows,site){
 const sourceEnv=Object.fromEntries(block.params.map(p=>[p.name,value(fn.name,block.name,p.name)])),expectedAssignments=[];
 for(const op of block.ops.slice(0,block.ops.indexOf(callOp))){
  need(op.type==="u64","prefix typed u64");let val;
  if(op.op==="const"){const m=/^\{"value":([0-9]+)\}$/.exec(op.attributes||"");need(m&&op.args.length===0,"whole decimal constant");val=literal(m[1]);}
  else {need(op.args.length===2&&op.args.every(a=>sourceEnv[a])&&op.attributes===null,"prefix two live operands");const k=op.op==="int.sub.wrap"?"sub_u64":op.op==="bit.and"?"and_u64":null;need(k,"only observed preempt prefix operations");val=operation(k,...op.args.map(a=>sourceEnv[a]));}
  sourceEnv[op.name]=val;expectedAssignments.push({name:op.name,slot:fn.slots[op.name],value:val});
 }
 const memory=Object.fromEntries(block.params.map(p=>[fn.slots[p.name],sourceEnv[p.name]])),registers={},assignments=[],trace=[];
 function get(o){if(o.kind==="register"){need(o.width===64&&registers[o.name],"initialized qword temporary");return registers[o.name];}
  if(o.kind==="immediate")return literal(o.value);
  need(o.kind==="memory"&&o.base==="rbp"&&o.index===null&&o.width===64&&Object.hasOwn(memory,o.displacement),"initialized local source cell");return memory[o.displacement];
 }
 function write(o,val){if(o.kind==="register"){need(o.width===64,"qword prefix register");registers[o.name]=val;return;}
  need(mm(o,o.displacement)&&o.displacement>=-site.F&&o.displacement<=-16&&o.displacement%8===0,"prefix local qword store");memory[o.displacement]=val;
  const expected=expectedAssignments.find(a=>a.slot===o.displacement);if(expected)assignments.push({name:expected.name,slot:expected.slot,value:val});
 }
 const prefix=rows.filter(r=>r.at>=site.block_start&&r.at<site.call);
 need(prefix.length>0&&prefix[0].at===site.block_start&&prefix.at(-1).end===site.call,"whole straight call setup prefix");
 for(const r of prefix){
  need(r.control==="fallthrough"&&!r.writes.includes("rbp")&&!r.writes.includes("rsp"),"straight stable-frame call setup");let produced;
  if(r.op==="mov"||r.op==="movabs"){produced=get(r.src);write(r.dst,produced);}
  else if(r.op==="lea"){need(rr(r.dst,"rdi")||rr(r.dst,"rsi"),"vector address register");need(mm(r.src,r.src.displacement),"direct frame vector address");produced={kind:"caller_frame_pointer",offset:r.src.displacement};write(r.dst,produced);}
  else if(r.op==="sub"||r.op==="and"){need(rr(r.dst,"rax"),"observed prefix ALU destination");produced=operation(r.op==="sub"?"sub_u64":"and_u64",get(r.dst),get(r.src));write(r.dst,produced);}
  else throw Error("unhandled call setup instruction "+r.op);
  trace.push({instruction:r,produced});
 }
 need(same(assignments,expectedAssignments),"all selected-block pre-call assignments equal");
 need(callOp.args.length===3&&callOp.args.every(a=>fn.types[a]==="u64"&&Object.hasOwn(sourceEnv,a)),"three live source u64 arguments");
 const expectedArgs=callOp.args.map(a=>sourceEnv[a]),actualArgs=[0,16,32].map(i=>memory[-site.F+i]);
 need(same(actualArgs,expectedArgs),"complete three argument values");
 need(same(registers.rdi,{kind:"caller_frame_pointer",offset:-site.F})&&same(registers.rsi,{kind:"caller_frame_pointer",offset:-site.F+512}),"exact vector addresses");
 const ci=rows.findIndex(r=>r.at===site.call);need(ci>=8,"complete direct setup window");const window=rows.slice(ci-8,ci+3),copies=[];
 for(let i=0;i<3;i++){const a=window[2*i],b=window[2*i+1];need(a.op==="mov"&&rr(a.dst,"rax")&&mm(a.src,fn.slots[callOp.args[i]])&&b.op==="mov"&&rr(b.src,"rax")&&mm(b.dst,-site.F+i*16),"direct source-slot to argument-slot copy");copies.push({parameter:i,source_value:callOp.args[i],source_slot:fn.slots[callOp.args[i]],argument_slot:-site.F+i*16,bytes:8,load:a,store:b});}
 const call=rows[ci],load=rows[ci+1],store=rows[ci+2];
 need(call.op==="call"&&call.target===70373&&call.size===5,"new direct CALL reaches exact helper entry");
 need(load.at===call.end&&load.op==="mov"&&rr(load.dst,"rax")&&mm(load.src,-site.F+512),"whole qword result reload");
 need(store.op==="mov"&&rr(store.src,"rax")&&mm(store.dst,fn.slots[callOp.name]),"whole qword result to source result slot");
 return {source_call:callOp,source_block_parameters:block.params,actual_setup_trace:trace,pre_call_assignments:assignments,argument_values:actualArgs,argument_copies:copies,RDI_relative_to_caller_RBP:-site.F,RSI_relative_to_caller_RBP:-site.F+512,RSP_relative_to_caller_RBP:-site.F,call_instruction:call,result_reload:load,result_store:store,result_source_name:callOp.name,result_source_slot:fn.slots[callOp.name],result_bytes:8,return_continuation:call.end,window_bytes:75,window_instructions:window,scope:"Conditional call cutpoint correspondence. Upstream caller-value invariants and actual arrival are premises; subsequent comparisons/CAS/IRQ behavior is not refined here."};
}

const disjoint=(a,b)=>a[1]<=b[0]||b[1]<=a[0];
function activation(fn,site,helper,callsite){
 const span=helper.complete_activation_memory.f38_and_nested_f39.covered_span;
 need(same(span,[-2192,16])&&same(helper.complete_activation_memory.standalone_f39.covered_span,[-800,16]),"complete helper activation contract");
 const B=-site.F-16,child=span.map(x=>B+x),args=[0,16,32].map(x=>[-site.F+x,-site.F+x+8]),result=[-site.F+512,-site.F+520],control=[0,16],savedOutput=[-8,0];
 need(same(child,[-site.F-2208,-site.F]),"affine complete child footprint");
 const local=fn.order.map(v=>[v.offset,v.offset+8]);
 for(const area of [...args,result,savedOutput,...local])need(area[0]>=-site.F&&area[1]<=0&&area[0]%8===0,"actual frame cell in allocation");
 for(const area of [...args,result,control,savedOutput,...local])need(disjoint(child,area),"complete child separate from caller cells and controls");
 for(let i=0;i<args.length;i++){need(disjoint(args[i],result),"args separate from result");for(let j=i+1;j<args.length;j++)need(disjoint(args[i],args[j]),"argument qwords distinct");}
 for(const cell of local)for(const area of [...args,result,savedOutput,control])need(disjoint(cell,area),"SSA cells separate from vectors and controls");
 need(callsite.result_source_slot>=-site.F&&disjoint([callsite.result_source_slot,callsite.result_source_slot+8],result),"source result distinct from return temporary");
 return {coordinates:"relative to caller RBP P",caller_frame_bytes:site.F,caller_locals:[-site.F,0],caller_saved_BP:[0,8],caller_incoming_return:[8,16],caller_saved_output:savedOutput,call_RSP:-site.F,helper_RBP:B,helper_complete_activation:child,helper_CALL_return:[-site.F-8,-site.F],helper_saved_caller_BP:[-site.F-16,-site.F-8],f38_locals:[B-1376,B],nested_f39_CALL_return:[B-1384,B-1376],nested_f39_saved_BP:[B-1392,B-1384],nested_f39_locals:[B-2192,B-1392],argument_cells:args,argument_payload_bytes:24,argument_convex_hull:[-site.F,-site.F+40],padding_bytes_not_claimed_read_or_initialized:16,result_cell:result,result_bytes:8,source_result_cell:[callsite.result_source_slot,callsite.result_source_slot+8],argument_cells_relative_to_helper_RBP:args.map(a=>a.map(x=>x-B)),result_relative_to_helper_RBP:result.map(x=>x-B),complete_current_and_child_activation:[child[0],16],normal_return_RSP:-site.F,normal_return_RBP:"P",uniform_code_bias_return:"code_bias + "+(site.call+5),static_numeric_separation:true,physical_nonaliasing_observed:false,caller_frame_mapped_or_owned_observed:false};
}
function inspect(inputs){
 const newer=ascii(inputs.new_source),older=ascii(inputs.old_source),newFns=sourceFunctions(newer),oldFns=sourceFunctions(older),frames=JSON.parse(ascii(inputs.old_frames)),helper=JSON.parse(ascii(inputs.helper_relation)),original=JSON.parse(ascii(inputs.helper_original));
 need(helper.status==="CONDITIONAL_FIXED_FRAGMENT_BLOCK_REFINEMENT_PASS"&&helper.observer.complete_postreads_equal===true,"preserved helper proof status");
 need(helper.observer.inputs.source.git_blob===pins.new_source.git_blob&&helper.observer.inputs.object.git_blob===pins.new_object.git_blob,"whole helper proof input binding");
 const execution=original.attempts.find(x=>x.ordinal===3);
 need(execution.original_terminal.chunk_id==="16cc19"&&execution.original_terminal.exit_code===0&&execution.result.git_blob===pins.helper_relation.git_blob,"actual original helper terminal and result");
 need(execution.checker.git_blob==="d97d78b9836e50188774209b9b6ef3957c18847e"&&execution.driver.git_blob==="0817112bbe58f414c63e306022aaa8bb86254ea9","actual helper method source custody");
 const hf=newFns.find(f=>f.name==="f38"),hp=helper.functions.find(f=>f.name==="f38");
 need(same(hf.params,[{name:"ready",type:"u64"},{name:"count",type:"u64"},{name:"current",type:"u64"}])&&hf.result==="u64"&&same(hf.effects,["trap"]),"complete typed helper interface");
 need(hp.entry.entry===70373&&hp.entry.argument_stride_bytes===16&&hp.entry.result_slot_bytes_written===8&&hp.all_returns_normalized_bits===64,"exact helper entry and output ABI");
 need(frames.all_text_bytes_equal_complete_decoded_raw_instructions===true&&frames.inputs["object.data"].git_blob===pins.old_object.git_blob&&frames.inputs["source.hepta.txt"].git_blob===pins.old_source.git_blob,"historical frame reference identity");
 const oldText=inputs.old_object.bytes.subarray(64,64+72470),newText=inputs.new_object.bytes.subarray(64,64+72470);
 need(same(id(newText),helper.observer.text_identity),"whole new text bound to helper proof");
 const listing=listingRows(ascii(inputs.listing),oldText),listMap=new Map(listing.map(x=>[x.at,x])),changes=[];
 const allowed=new Set(SITES.flatMap(s=>[1,2,3,4].map(i=>64+s.call+i)));
 need(inputs.old_object.bytes.length===inputs.new_object.bytes.length,"same full object size");
 for(let i=0;i<inputs.new_object.bytes.length;i++)if(inputs.old_object.bytes[i]!==inputs.new_object.bytes[i]){need(allowed.has(i),"only three CALL displacement fields changed in entire object");changes.push({file_offset:i,old:inputs.old_object.bytes[i],new:inputs.new_object.bytes[i]});}
 let reversed=newer;const sites=[];

 for(const site of SITES){
  const fn=bodyData(newFns.find(f=>f.name===site.name)),oldFn=oldFns.find(f=>f.name===site.name),block=fn.blocks.find(b=>b.name===site.block);
  need(same(fn.blocks[0].params,fn.params),"entry source parameter order");
  const calls=block.ops.filter(o=>o.op==="call"&&o.attributes==='{"function":"f38"}');need(calls.length===1,"one selected source call");const callOp=calls[0];
  need(callOp.type==="u64"&&fn.effects.includes("trap"),"caller typed result/effect inclusion");
  const replacement=fn.raw.replace('{"function":"f38"}','{"function":"'+site.old_target+'"}');
  need(replacement===oldFn.raw&&newer.split(fn.raw).length===2,"complete prior source function inverse");reversed=reversed.replace(fn.raw,oldFn.raw);
  const oldCall=oldText.subarray(site.call,site.call+5),newCall=newText.subarray(site.call,site.call+5);
  need(oldCall[0]===0xe8&&newCall[0]===0xe8&&site.call+5+oldCall.readInt32LE(1)===site.old_address&&site.call+5+newCall.readInt32LE(1)===70373,"old/new direct displacement targets");
  need(changes.some(c=>c.file_offset>=64+site.call+1&&c.file_offset<64+site.call+5),"each changed call observed");
  const prior=frames.functions.find(f=>f.name===site.name);need(prior.address===site.entry&&prior.end===site.end&&prior.allocation_bytes===site.F,"saved frame source/extent cross-check");
  const rows=decodeCaller(newText,site,listMap);need(rows.length===prior.instruction_count,"independent whole caller instruction count");
  const stateProof=prefixState(rows,site),phi=incomingPhi(fn,block,rows,site),setup=setupRelation(fn,block,callOp,rows,site);
  for(const r of rows)if(r.target!==null&&r.control!=="call")need(!(r.target>site.block_start&&r.target<setup.result_store.end),"no direct control edge skips into setup/CALL/reload window");
  const geometry=activation(fn,site,helper,setup);
  const priorCall=prior.calls.find(c=>c.address===site.call);need(priorCall.target_name===site.old_target&&priorCall.target_address===site.old_address&&priorCall.argument_offset_from_RBP===-site.F&&priorCall.return_offset_from_RBP===-site.F+512,"historical call layout cross-check without inheriting its callee target");
  sites.push({function:site.name,source_function_identity:id(Buffer.from(fn.raw)),source_function:fn.raw,source_line:fn.line,source_byte_offset:fn.byte,source_slot_convention:"Source function parameters, then block parameters and named SSA definitions in full declaration order, 16-byte slots from RBP-32. Actual prologue, branch-copy and call-copy bytes are checked; labels do not prove upstream values.",source_slots:fn.order,source_call_line:fn.line+fn.body.indexOf(callOp.raw),source_call_byte_offset:fn.byte+fn.raw.indexOf(callOp.raw),source_block:site.block,old_call_bytes:oldCall.toString("hex"),new_call_bytes:newCall.toString("hex"),old_target:{name:site.old_target,entry:site.old_address},new_target:{name:"f38",entry:70373},whole_caller_range:[site.entry,site.end],independently_decoded_instructions:rows,normal_prefix_state:stateProof,incoming_parameter_relation:phi,callsite_relation:setup,activation:geometry,old_frame_reference:prior});
 }
 need(reversed===older,"whole original/new source inverse with exactly three call target changes");
 return {schema:"heptakernel.ready-selector-three-callsite-source-abi.v1",status:"STATIC_CALLSITE_BINDING_PASS_UNDER_ENTRY_AND_MEMORY_PRECONDITIONS",sites,whole_object_changes:changes,whole_source_inverse_equal:true,complete_old_listing_bytes_checked:oldText.length,complete_old_listing_instructions:listing.length,new_helper_fragment_unchanged:oldText.subarray(70373,72371).equals(newText.subarray(70373,72371)),helper_refinement_original_result:inputs.helper_relation.identity,helper_refinement_original_terminal:execution.original_terminal,qualification:{fixed_three_callsite_bindings:true,actual_argument_and_result_cells:true,prefix_frame_register_relation:true,complete_numeric_activation_separation:true,upstream_caller_value_semantics:false,whole_caller_refinement:false,caller_entry_reached_at_runtime:false,physical_memory_authority:false,CAS_IRQ_or_concurrent_semantics:false,runtime_stack_guard_authority:false,target_execution:false},required_premises:["Execution begins at the exact caller entry and reaches the specified CALL along normal flow; this does not assert that arbitrary caller inputs reach it without a checked-shift trap.","Caller frame slots at the predecessor block represent the annotated typed source values. Only the complete incoming copies and selected-block pre-call expressions are related here; upstream computation requires a separate proof.","All affine stack coordinates use nonwrapping canonical address arithmetic, valid lifetimes and mapped normally accessible bytes, including both stack probes. Distinct modeled active qwords are physically nonaliasing, including aliases through other virtual mappings.","The caller's own saved control and output state is valid. External state writes, concurrency, interrupts, exceptions, signals or reentry do not corrupt active frames or code.","The preserved helper's complete memory/ISA/normal-return premises hold, including one immutable code bias and CET shadow stack disabled.","Three u64 argument cells contain 24 initialized payload bytes at 16-byte stride. Their 40-byte convex hull includes padding that is not claimed initialized or read by the helper."],actions:{old_project_methods:0,old_decoder_or_analyzer_calls:0,compiler_calls:0,object_loads:0,CPU_target_execution:0,concrete_CPU_emulation:0,native_or_guest_calls:0,refs_written:0}};
}

const begun=process.hrtime.bigint();let stage="entry",created=false,inputs={};
try{
 need(process.platform==="linux"&&process.release.name==="node"&&process.argv.length===2&&process.execArgv.includes("--max-old-space-size=384"),"fixed bounded Node data invocation");
 noLinks(ROOT);need(!fs.existsSync(OUT),"fresh data output directory");fs.mkdirSync(OUT,{mode:0o700});created=true;
 stage="whole fixed input reads";inputs.self=read(fileURLToPath(import.meta.url));for(const [role,pin]of Object.entries(pins))inputs[role]=read(pin.file,pin);
 stage="new source/callsite/ABI data inspection";const result=inspect(inputs);
 stage="whole input postreads";const receipts={};for(const [role,r]of Object.entries(inputs)){const back=read(r.file,r.identity);need(back.bytes.equals(r.bytes)&&same(back.state,r.state),"whole unchanged input postread");receipts[role]={file:r.file,...r.identity,state:r.state,complete_postread_equal:true};}
 result.observation={schema:"heptakernel.ready-three-callsite-data-observation.v1",inputs:receipts,complete_postreads_equal:true,requires_successful_original_process_terminal:true,runtime:{node:process.version,v8:process.versions.v8,platform:process.platform,arch:process.arch,argv:process.argv,execArgv:process.execArgv},elapsed_ns:(process.hrtime.bigint()-begun).toString()};
 stage="new result retention";const output=save(path.join(OUT,"callsite-result.json"),result);
 process.stdout.write(JSON.stringify({status:result.status,output,callsites:result.sites.length,complete_caller_instructions:result.sites.reduce((n,s)=>n+s.independently_decoded_instructions.length,0),argument_payload_bytes_per_call:24,argument_convex_hull_bytes:40,whole_object_changed_bytes:result.whole_object_changes.length,complete_postreads_equal:true,target_execution:0})+"\n");
}catch(error){
 const failure={schema:"heptakernel.ready-three-callsite-data-failure.v1",status:"NEW_DATA_CHECK_FAILED",stage,error:String(error.message),stack:String(error.stack),input_identities:Object.fromEntries(Object.entries(inputs).map(([role,r])=>[role,{file:r.file,...r.identity,state:r.state}])),elapsed_ns:(process.hrtime.bigint()-begun).toString(),target_execution:0};
 if(created){try{save(path.join(OUT,"failure.json"),failure);}catch(retention){failure.retention_error=String(retention.stack);}}
 process.stderr.write(JSON.stringify(failure,null,2)+"\n");process.exitCode=1;
}
