// SPDX-License-Identifier: GPL-2.0-only
// New static source/data verifier and pure text derivation for resident statx.
// Does not interpret HIA, import old project modules, build, load, or call targets.
import fs from "node:fs";
import crypto from "node:crypto";
import {fileURLToPath} from "node:url";

const MANIFEST = {"bytes":12870,"sha256":"bae85a55a5f790ac3cbd861d01005b57450185d51dab8b08ac14e9488ec2dd13","git_blob":"12d023b75b3a1b02ca4813a7c073715d1571c18d"};
const HEADER = "hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\n";
const PARENT_ORDER = ["native_vfs_newfstatat","nfat_capture","nfat_fd_object","nfat_path_request_at","nfat_emit","nfat_write_word","nfat_state_valid","nfat_fd_valid","nfat_ofd_valid","nfat_count_refs","nfat_ofd_base","nfat_inode_base","nfat_request_at","nfat_state_at","nfat_field","nfat_read_request_u64","nfat_read_table_u64","nfat_exec_pin_valid","nfat_exec_writable","nfat_path_capture_name","nfat_path_resolve","nfat_path_ns_u64","nfat_path_ns_byte","nfat_path_read_request_u64","nfat_path_directory_valid","nfat_path_component_supported"];
const ENTRY_CHANGES = [["  number__wanted:u64 = const() {\"value\":262}\n","  number__wanted:u64 = const() {\"value\":332}\n"],["  capture__flags_at:u64 = const() {\"value\":64}\n","  capture__flags_at:u64 = const() {\"value\":40}\n"],["  branch capture__graph_valid captured(capture__cq,capture__cu,capture__cs,capture__fd,capture__flags,capture__name) internal()\n","  branch capture__graph_valid request_mask(capture__cq,capture__cu,capture__cs,capture__fd,capture__flags,capture__name) internal()\nblock request_mask(request_mask__q:readbuf,request_mask__user:mutbuf,request_mask__state:readbuf,request_mask__fd:u64,request_mask__flags:u64,request_mask__name:u64)\n  request_mask__at:u64 = const() {\"value\":64}\n  request_mask__full:u64 = call(request_mask__q,request_mask__at) {\"function\":\"statx_request_at\"}\n  request_mask__low_mask:u64 = const() {\"value\":4294967295}\n  request_mask__value:u64 = bit.and(request_mask__full,request_mask__low_mask)\n  request_mask__reserved:u64 = const() {\"value\":2147483648}\n  request_mask__reserved_bits:u64 = bit.and(request_mask__value,request_mask__reserved)\n  request_mask__zero:u64 = const() {\"value\":0}\n  request_mask__mask_good:bool = compare.eq(request_mask__reserved_bits,request_mask__zero)\n  request_mask__sync_type:u64 = const() {\"value\":24576}\n  request_mask__sync:u64 = bit.and(request_mask__flags,request_mask__sync_type)\n  request_mask__sync_good:bool = compare.ne(request_mask__sync,request_mask__sync_type)\n  request_mask__good:bool = bool.and(request_mask__mask_good,request_mask__sync_good)\n  branch request_mask__good captured(request_mask__q,request_mask__user,request_mask__state,request_mask__fd,request_mask__flags,request_mask__name) invalid()\n"],["  output__output_at:u64 = const() {\"value\":40}\n","  output__output_at:u64 = const() {\"value\":48}\n"],["  output__last:u64 = const() {\"value\":6295408}\n","  output__last:u64 = const() {\"value\":6295296}\n"]];
const EMITTER = "fn statx_emit(user:mutbuf,offset:u64,inode:u64,size:u64) -> (u64) effects(read,write,trap) entry(start)\nblock start(user:mutbuf,offset:u64,inode:u64,size:u64)\n  first:u64 = const() {\"value\":0}\n  jump clear(user,offset,inode,size,first)\nblock clear(clear_user:mutbuf,clear_offset:u64,clear_inode:u64,clear_size:u64,clear_index:u64)\n  clear_bytes:u64 = const() {\"value\":256}\n  clear_more:bool = compare.lt(clear_index,clear_bytes)\n  branch clear_more clear_byte(clear_user,clear_offset,clear_inode,clear_size,clear_index) publish(clear_user,clear_offset,clear_inode,clear_size)\nblock clear_byte(byte_user:mutbuf,byte_offset:u64,byte_inode:u64,byte_size:u64,byte_index:u64)\n  byte_address:u64 = int.add.wrap(byte_offset,byte_index)\n  byte_at:usize = int.cast(byte_address) {\"mode\":\"wrap\"}\n  byte_zero:u8 = const() {\"value\":0}\n  _ = buffer.store(byte_user,byte_at,byte_zero)\n  byte_one:u64 = const() {\"value\":1}\n  byte_next:u64 = int.add.wrap(byte_index,byte_one)\n  jump clear(byte_user,byte_offset,byte_inode,byte_size,byte_next)\nblock publish(publish_user:mutbuf,publish_offset:u64,publish_inode:u64,publish_size:u64)\n  publish_mask_and_blksize:u64 = const() {\"value\":17592186046239}\n  publish_links_at:u64 = const() {\"value\":16}\n  publish_mode_at:u64 = const() {\"value\":24}\n  publish_inode_at:u64 = const() {\"value\":32}\n  publish_size_at:u64 = const() {\"value\":40}\n  publish_blocks_at:u64 = const() {\"value\":48}\n  publish_device_at:u64 = const() {\"value\":136}\n  publish_one:u64 = const() {\"value\":1}\n  publish_gid_and_mode:u64 = const() {\"value\":142386755796992}\n  publish_blocks:u64 = const() {\"value\":8}\n  publish_dev_major_minor:u64 = const() {\"value\":4294967296}\n  publish_header_written:u32 = call(publish_user,publish_offset,publish_mask_and_blksize) {\"function\":\"statx_write_word\"}\n  publish_links_address:u64 = int.add.wrap(publish_offset,publish_links_at)\n  publish_links_written:u32 = call(publish_user,publish_links_address,publish_one) {\"function\":\"statx_write_word\"}\n  publish_mode_address:u64 = int.add.wrap(publish_offset,publish_mode_at)\n  publish_mode_written:u32 = call(publish_user,publish_mode_address,publish_gid_and_mode) {\"function\":\"statx_write_word\"}\n  publish_inode_address:u64 = int.add.wrap(publish_offset,publish_inode_at)\n  publish_inode_written:u32 = call(publish_user,publish_inode_address,publish_inode) {\"function\":\"statx_write_word\"}\n  publish_size_address:u64 = int.add.wrap(publish_offset,publish_size_at)\n  publish_size_written:u32 = call(publish_user,publish_size_address,publish_size) {\"function\":\"statx_write_word\"}\n  publish_blocks_address:u64 = int.add.wrap(publish_offset,publish_blocks_at)\n  publish_blocks_written:u32 = call(publish_user,publish_blocks_address,publish_blocks) {\"function\":\"statx_write_word\"}\n  publish_device_address:u64 = int.add.wrap(publish_offset,publish_device_at)\n  publish_device_written:u32 = call(publish_user,publish_device_address,publish_dev_major_minor) {\"function\":\"statx_write_word\"}\n  publish_success:u64 = const() {\"value\":0}\n  ret(publish_success)\nend\n";
const WORD_WRITER = "fn statx_write_word(user:mutbuf,offset:u64,value:u64) -> (u32) effects(write,trap) entry(start)\nblock start(user:mutbuf,offset:u64,value:u64)\n  first:u64 = const() {\"value\":0}\n  jump loop(user,offset,value,first)\nblock loop(loop_user:mutbuf,loop_offset:u64,loop_value:u64,loop_index:u64)\n  loop_bytes:u64 = const() {\"value\":8}\n  loop_more:bool = compare.lt(loop_index,loop_bytes)\n  branch loop_more byte(loop_user,loop_offset,loop_value,loop_index) done()\nblock byte(byte_user:mutbuf,byte_offset:u64,byte_value:u64,byte_index:u64)\n  byte_address:u64 = int.add.wrap(byte_offset,byte_index)\n  byte_at:usize = int.cast(byte_address) {\"mode\":\"wrap\"}\n  byte_bits:u64 = const() {\"value\":8}\n  byte_shift:u64 = int.mul.wrap(byte_index,byte_bits)\n  byte_shifted:u64 = int.shr.checked(byte_value,byte_shift)\n  byte_octet:u8 = int.cast(byte_shifted) {\"mode\":\"wrap\"}\n  _ = buffer.store(byte_user,byte_at,byte_octet)\n  byte_one:u64 = const() {\"value\":1}\n  byte_next:u64 = int.add.wrap(byte_index,byte_one)\n  jump loop(byte_user,byte_offset,byte_value,byte_next)\nblock done()\n  done_result:u32 = const() {\"value\":0}\n  ret(done_result)\nend\n";
const WIDTH = {u8:8n,u16:16n,u32:32n,u64:64n,usize:64n};
const TYPES = new Set([...Object.keys(WIDTH),"bool","readbuf","mutbuf"]);
const ID = /^[A-Za-z_][A-Za-z_0-9]*$/;
const U64 = (1n << 64n) - 1n;
const SUPPORTED = ["STATX_TYPE","STATX_MODE","STATX_NLINK","STATX_UID","STATX_GID","STATX_INO","STATX_SIZE","STATX_BLOCKS"];
const EXPECTED_LAYOUT = [{"name":"stx_mask","offset":0,"bytes":4},{"name":"stx_blksize","offset":4,"bytes":4},{"name":"stx_attributes","offset":8,"bytes":8},{"name":"stx_nlink","offset":16,"bytes":4},{"name":"stx_uid","offset":20,"bytes":4},{"name":"stx_gid","offset":24,"bytes":4},{"name":"stx_mode","offset":28,"bytes":2},{"name":"__spare0","offset":30,"bytes":2},{"name":"stx_ino","offset":32,"bytes":8},{"name":"stx_size","offset":40,"bytes":8},{"name":"stx_blocks","offset":48,"bytes":8},{"name":"stx_attributes_mask","offset":56,"bytes":8},{"name":"stx_atime","offset":64,"bytes":16},{"name":"stx_btime","offset":80,"bytes":16},{"name":"stx_ctime","offset":96,"bytes":16},{"name":"stx_mtime","offset":112,"bytes":16},{"name":"stx_rdev_major","offset":128,"bytes":4},{"name":"stx_rdev_minor","offset":132,"bytes":4},{"name":"stx_dev_major","offset":136,"bytes":4},{"name":"stx_dev_minor","offset":140,"bytes":4},{"name":"stx_mnt_id","offset":144,"bytes":8},{"name":"stx_dio_mem_align","offset":152,"bytes":4},{"name":"stx_dio_offset_align","offset":156,"bytes":4},{"name":"stx_subvol","offset":160,"bytes":8},{"name":"stx_atomic_write_unit_min","offset":168,"bytes":4},{"name":"stx_atomic_write_unit_max","offset":172,"bytes":4},{"name":"stx_atomic_write_segments_max","offset":176,"bytes":4},{"name":"stx_dio_read_offset_align","offset":180,"bytes":4},{"name":"stx_atomic_write_unit_max_opt","offset":184,"bytes":4},{"name":"__spare2","offset":188,"bytes":4},{"name":"__spare3","offset":192,"bytes":64}];
const SCOPE = Object.freeze({
  source_text_and_typed_CFG: true, independent_UAPI_layout_and_integer_oracle: true,
  HIA_interpretations: 0, HIA_compiler_calls: 0, old_project_imports: 0,
  original_test_or_author_calls: 0, target_calls: 0, guest_calls: 0,
  frame_dispatch_integrated: false, ordinary32_admission: false,
  full_Linux_statx_or_system_qualification: false
});

function need(ok,message){if(!ok)throw Error(message);}
function same(a,b,message){need(JSON.stringify(a)===JSON.stringify(b),message);}
function hash(b){return crypto.createHash("sha256").update(b).digest("hex");}
function blob(b){return crypto.createHash("sha1").update(Buffer.from("blob "+b.length+"\0")).update(b).digest("hex");}
function identity(b){return {bytes:b.length,sha256:hash(b),git_blob:blob(b)};}
function ascii(b,label){
 need(Buffer.isBuffer(b)&&b.length>0&&b.length<=1048576,label+": finite buffer");
 need(b.every(x=>x===10||x===9||(x>=32&&x<=126)),label+": ASCII");
 need(b.at(-1)===10,label+": final LF");return b.toString("ascii");
}
function replaceOne(s,a,b,label){need(s.split(a).length===2,label+": one occurrence");return s.replace(a,b);}
function ids(s){const r=s===""?[]:s.split(",");need(r.every(x=>ID.test(x)),"identifier list");return r;}
function params(s){
 const p=s===""?[]:s.split(",").map(x=>{const a=x.split(":");need(a.length===2&&ID.test(a[0])&&TYPES.has(a[1]),"typed parameter");return {name:a[0],type:a[1]};});
 need(new Set(p.map(x=>x.name)).size===p.length,"unique parameters");return p;
}
function declaration(line){
 const m=/^fn ([A-Za-z_][A-Za-z_0-9]*)\(([^)]*)\) -> \(([^)]*)\) effects\(([^)]*)\) entry\(([A-Za-z_][A-Za-z_0-9]*)\)$/.exec(line);
 need(m,"full function declaration");need(m[3]===""||TYPES.has(m[3]),"return type");
 return {name:m[1],parameters:params(m[2]),result:m[3]||null,effects:ids(m[4]),entry:m[5]};
}
function moduleFunctions(raw){
 const s=ascii(raw,"module"),starts=[...s.matchAll(/^fn /gm)].map(m=>m.index);
 need(starts.length>0&&starts.length<=256,"finite function set");
 const prefix=s.slice(0,starts[0]);need(/^hia-asm\.v1 [^\n]+\n(?:exports\([^)\n]*\)\n)?$/.test(prefix),"module preamble");
 const order=[],map=new Map();
 for(let i=0;i<starts.length;i++){
  const body=s.slice(starts[i],i+1<starts.length?starts[i+1]:s.length);
  need(body.endsWith("end\n")&&(body.match(/^end$/gm)||[]).length===1,"complete function body");
  const d=declaration(body.slice(0,body.indexOf("\n")));need(!map.has(d.name),"unique function");
  order.push(d.name);map.set(d.name,{...d,body});
 }
 return {prefix,order,map};
}
function parseFunction(body){
 const lines=body.slice(0,-1).split("\n"),f={...declaration(lines.shift()),blocks:[]};let block=null,closed=false;
 for(const line of lines){
  need(!closed,"text after function end");
  if(line==="end"){need(block&&block.term,"function end");closed=true;continue;}
  let m=/^block ([A-Za-z_][A-Za-z_0-9]*)\(([^)]*)\)$/.exec(line);
  if(m){need(!block||block.term,"unterminated block");block={name:m[1],parameters:params(m[2]),ops:[],term:null};f.blocks.push(block);continue;}
  need(block&&!block.term,"instruction outside live block");
  m=/^  ret\(([^)]*)\)$/.exec(line);if(m){const a=ids(m[1]);need(a.length<=1,"single return");block.term={kind:"ret",args:a};continue;}
  m=/^  jump ([A-Za-z_][A-Za-z_0-9]*)\(([^)]*)\)$/.exec(line);if(m){block.term={kind:"jump",target:m[1],args:ids(m[2])};continue;}
  m=/^  branch ([A-Za-z_][A-Za-z_0-9]*) ([A-Za-z_][A-Za-z_0-9]*)\(([^)]*)\) ([A-Za-z_][A-Za-z_0-9]*)\(([^)]*)\)$/.exec(line);
  if(m){block.term={kind:"branch",condition:m[1],yes:{target:m[2],args:ids(m[3])},no:{target:m[4],args:ids(m[5])}};continue;}
  m=/^  (?:(\w+):(\w+)|(_)) = ([a-z][a-z0-9.]+)\(([^)]*)\)(.*)$/.exec(line);
  need(m,"closed instruction syntax");
  const op={result:m[3]?"_":m[1],type:m[3]?null:m[2],opcode:m[4],args:ids(m[5]),attribute:null};
  need(op.type===null||TYPES.has(op.type),"assignment type");
  if(op.opcode==="const"){
   const c=/^ \{"value":(0|[1-9][0-9]*|true|false)\}$/.exec(m[6]);need(c&&op.args.length===0,"literal constant");
   if(op.type==="bool")need(c[1]==="true"||c[1]==="false","bool constant");
   else need(op.type in WIDTH&&/^[0-9]+$/.test(c[1])&&BigInt(c[1])<(1n<<WIDTH[op.type]),"decimal integer range");
   op.attribute={value:c[1]};
  }else if(op.opcode==="int.cast"){need(m[6]===' {"mode":"wrap"}',"wrap attribute");op.attribute={mode:"wrap"};}
  else if(op.opcode==="call"){const c=/^ \{"function":"([A-Za-z_][A-Za-z_0-9]*)"\}$/.exec(m[6]);need(c,"call annotation");op.attribute={function:c[1]};}
  else need(m[6]==="","unknown attribute");
  block.ops.push(op);
 }
 need(closed&&f.blocks.length>0&&f.blocks.length<=128,"finite closed function");return f;
}
function edges(b){return b.term.kind==="jump"?[b.term]:b.term.kind==="branch"?[b.term.yes,b.term.no]:[];}
function typedGraph(f,all){
 const bm=new Map(f.blocks.map(b=>[b.name,b]));need(bm.size===f.blocks.length&&bm.has(f.entry),"block identities");
 same(bm.get(f.entry).parameters,f.parameters,"entry parameters");
 const assigned=new Set(),graph=[];let reads=0,writes=0,ops=0,calls=0,shifts=0;
 for(const b of f.blocks){
  const local=new Map();
  for(const p of b.parameters){need(!assigned.has(p.name),"unique SSA parameter");assigned.add(p.name);local.set(p.name,p.type);}
  const get=n=>{need(local.has(n),"local SSA operand "+f.name+"."+b.name+"."+n);return local.get(n);};
  for(const op of b.ops){
   ops++;const ats=op.args.map(get),rt=op.type,k=op.opcode;
   if(k==="const")same(ats,[],"literal args");
   else if(k==="buffer.len"){need(ats.length===1&&["readbuf","mutbuf"].includes(ats[0])&&rt==="usize","view length");}
   else if(k==="buffer.load"){need(ats.length===2&&["readbuf","mutbuf"].includes(ats[0])&&ats[1]==="usize"&&rt==="u8","byte load");reads++;}
   else if(k==="buffer.store"){same(ats,["mutbuf","usize","u8"],"byte store");need(rt===null&&op.result==="_","store void");writes++;}
   else if(/^compare\.(eq|ne|lt|le|gt|ge)$/.test(k)){need(ats.length===2&&ats[0]===ats[1]&&(ats[0] in WIDTH||ats[0]==="bool")&&rt==="bool","comparison");}
   else if(/^bool\.(and|or)$/.test(k)){same(ats,["bool","bool"],"bool binary");need(rt==="bool","bool result");}
   else if(k==="bool.not"){same(ats,["bool"],"bool not");need(rt==="bool","bool result");}
   else if(/^bit\.(and|or|xor)$/.test(k)||/^int\.(add.wrap|sub.wrap|mul.wrap|shl.checked|shr.checked)$/.test(k)){
    need(ats.length===2&&ats[0]===ats[1]&&ats[0]===rt&&rt in WIDTH,"integer binary");if(k.endsWith(".checked"))shifts++;
   }else if(k==="select"){need(ats.length===3&&ats[0]==="bool"&&ats[1]===ats[2]&&ats[1]===rt,"select");}
   else if(k==="int.cast"){need(ats.length===1&&ats[0] in WIDTH&&rt in WIDTH,"integer cast");}
   else if(k==="call"){
    const c=all.map.get(op.attribute.function);need(c,"closed callee");
    same(ats,c.parameters.map(p=>p.type),"typed call arguments");need(rt===c.result,"typed call result");
    need(c.effects.every(e=>f.effects.includes(e)),"declared callee effects");calls++;
   }else throw Error("unsupported static opcode "+k);
   if(op.result!=="_"){need(!assigned.has(op.result),"unique SSA assignment");assigned.add(op.result);local.set(op.result,rt);}
  }
  if(b.term.kind==="ret")same(b.term.args.map(get),f.result?[f.result]:[],"typed return");
  if(b.term.kind==="branch")need(get(b.term.condition)==="bool","branch predicate");
  for(const e of edges(b)){need(bm.has(e.target),"defined branch destination");same(e.args.map(get),bm.get(e.target).parameters.map(p=>p.type),"typed phi edge");graph.push({from:b.name,to:e.target,args:e.args});}
 }
 if(reads)need(f.effects.includes("read")&&f.effects.includes("trap"),"load effects");
 if(writes)need(f.effects.includes("write")&&f.effects.includes("trap"),"store effects");
 if(shifts)need(f.effects.includes("trap"),"checked shift effects");
 const reach=new Set([f.entry]);let changed=true;while(changed){changed=false;for(const e of graph)if(reach.has(e.from)&&!reach.has(e.to)){reach.add(e.to);changed=true;}}
 need(reach.size===f.blocks.length,"all blocks reachable");
 const dom=new Map(f.blocks.map(b=>[b.name,new Set(b.name===f.entry?[b.name]:reach)]));
 changed=true;let rounds=0;
 while(changed){changed=false;need(++rounds<=f.blocks.length*f.blocks.length,"finite dominators");
  for(const b of f.blocks)if(b.name!==f.entry){const ps=graph.filter(e=>e.to===b.name).map(e=>dom.get(e.from));need(ps.length>0,"predecessor");
   const n=new Set([...ps[0]].filter(x=>ps.every(p=>p.has(x))));n.add(b.name);
   if([...n].sort().join(",")!==[...dom.get(b.name)].sort().join(",")){dom.set(b.name,n);changed=true;}
  }
 }
 return {function:f.name,blocks:f.blocks.length,operations:ops,SSA_names:assigned.size,read_sites:reads,write_sites:writes,calls,checked_shifts:shifts,edges:graph,dominators:Object.fromEntries([...dom].map(([k,v])=>[k,[...v].sort()]))};
}


function renameText(text, names) {
 return text.replace(/\b[A-Za-z_][A-Za-z_0-9]*\b/g, token=>Object.hasOwn(names,token)?names[token]:token);
}
function newName(name) { return name==="native_vfs_newfstatat"?"native_vfs_statx":"statx_"+name.slice(5); }
export function deriveStatxSource(parentRaw) {
 const parent=moduleFunctions(parentRaw);
 same(parent.order,PARENT_ORDER,"complete parent function order");
 need(parent.prefix===HEADER+"exports(native_vfs_newfstatat)\n","fixed parent preamble");
 const names=Object.fromEntries(parent.order.map(name=>[name,newName(name)])),pieces=[];
 for(const name of parent.order) {
  let body=renameText(parent.map.get(name).body,names);
  if(name==="native_vfs_newfstatat") for(const [before,after] of ENTRY_CHANGES) body=replaceOne(body,before,after,"entry derivation");
  if(name==="nfat_emit") body=EMITTER;
  pieces.push(body);
 }
 return Buffer.from(HEADER+"exports(native_vfs_statx)\n"+pieces.join(""),"ascii");
}
function functionText(raw,name) {
 const text=ascii(raw,"fixed function container"),marks=[...text.matchAll(/^fn ([A-Za-z_][A-Za-z_0-9]*)\(/gm)];
 const indices=marks.map((m,i)=>({name:m[1],start:m.index,end:i+1<marks.length?marks[i+1].index:text.length}));
 const one=indices.filter(x=>x.name===name);need(one.length===1,"unique complete function "+name);
 const f=one[0],body=text.slice(f.start,f.end);need(body.endsWith("end\n"),"function closure");
 return body;
}
function block(f,name){const b=f.blocks.filter(x=>x.name===name);need(b.length===1,"unique block "+name);return b[0];}
function operation(f,b,name){const a=block(f,b).ops.filter(x=>x.result===name);need(a.length===1,"unique instruction "+name);return a[0];}
function constant(f,b,name) {const x=operation(f,b,name);need(x.opcode==="const"&&x.type in WIDTH,"integer literal "+name);return BigInt(x.attribute.value);}
function exactOp(f,b,name,opcode,args){const x=operation(f,b,name);need(x.opcode===opcode,"opcode "+name);same(x.args,args,"operands "+name);return x;}
function tuple(text,name,expected) {
 const m=new RegExp("^"+name+" = \\(([^\\n]+)\\)$","m").exec(text);need(m,"tuple "+name);
 const tokens=m[1].split(",");need(tokens.every(x=>/^'[a-z0-9]+'$/.test(x)),"literal tuple only");
 const names=tokens.map(x=>x.slice(1,-1));same(names,expected,"full "+name+" names");return names;
}

function frameBinding(records,parsed) {
 const raw=tuple(ascii(records.frame_test.raw,"frame test source"),"RAW",["r15","r14","r13","r12","r11","r10","r9","r8","rbp","rdi","rsi","rdx","rcx","rbx","rax","rip","cs","flags","rsp","ss"]);
 const saved=tuple(ascii(records.frame_test.raw,"frame test source"),"SAVED",["rax","rbx","rbp","rdi","rsi","rdx","r8","r9","r10","r12","r13","r14","r15","rcx","r11","rsp"]);
 const adapter=functionText(records.frame_adapter.raw,"f0");
 same(functionText(records.frame.raw,"frame_bridge_adapter"),replaceOne(adapter,"fn f0(","fn frame_bridge_adapter(","adapter declaration"),"complete embedded adapter");
 const af=parseFunction(adapter),cap=block(af,"capture"),maps=[];
 need(cap.ops.length===65,"all sixteen four-op register copies and final success literal");
 for(let i=0;i<16;i++){
  const o=cap.ops.slice(i*4,i*4+4),src=8*raw.indexOf(saved[i]),dst=8*i;
  same(o.map(x=>x.opcode),["const","call","const","call"],"register copy opcodes");
  need(o[0].type==="usize"&&BigInt(o[0].attribute.value)===BigInt(src),"raw source offset");
  same(o[1].args,["capture__frame",o[0].result],"raw copy source");
  need(o[1].attribute.function==="read_frame"&&o[1].type==="u64","full qword raw read");
  need(o[2].type==="usize"&&BigInt(o[2].attribute.value)===BigInt(dst),"saved destination offset");
  same(o[3].args,["capture__saved",o[2].result,o[1].result],"saved qword copy");
  need(o[3].attribute.function==="write_word"&&o[3].type==="u32","saved writer");
  maps.push({register:saved[i],raw_offset:src,saved_offset:dst});
 }
 need(cap.ops[64].opcode==="const"&&cap.ops[64].attribute.value==="0","capture successful return");
 same(cap.term,{kind:"ret",args:[cap.ops[64].result]},"complete capture return");
 const offsets={number:8*saved.indexOf("rax"),dirfd:8*saved.indexOf("rdi"),pathname:8*saved.indexOf("rsi"),flags:8*saved.indexOf("rdx"),output:8*saved.indexOf("r8"),request_mask:8*saved.indexOf("r10")};
 same(offsets,{number:0,dirfd:24,pathname:32,flags:40,output:48,request_mask:64},"statx x86_64 argument positions");
 const entry=parsed.get("native_vfs_statx");
 need(constant(entry,"capture","capture__fd_at")===BigInt(offsets.dirfd)&&constant(entry,"capture","capture__flags_at")===BigInt(offsets.flags),"entry fd/flags register binding");
 need(constant(entry,"output","output__output_at")===BigInt(offsets.output)&&constant(entry,"request_mask","request_mask__at")===BigInt(offsets.request_mask),"entry output/mask register binding");
 need(constant(parsed.get("statx_path_request_at"),"pathname","actual_path")===BigInt(offsets.pathname),"pathname register binding");
 const packet=ascii(records.packet.raw,"packet source");
 need(packet.includes('  copy_saved_count:usize = const() {"value":128}\n  _ = buffer.copy(copy_saved_packet,copy_saved_source,copy_saved_count)\n'),"saved 128-byte packet prefix");
 need(packet.includes('  namespace_byte_prefix:usize = const() {"value":128}\n  namespace_byte_target:usize = int.add.wrap(namespace_byte_prefix,namespace_byte_index)\n'),"namespace starts after saved prefix");
 return {all_sixteen_register_copies:maps,statx_offsets:offsets,adapter_complete_declaration_only_rename:true,packet_saved_prefix_bytes:128,old_test_imported_or_called:false};
}

function sourceRelations(records) {
 const parent=moduleFunctions(records.parent.raw),candidate=moduleFunctions(records.source.raw);
 const derived=deriveStatxSource(records.parent.raw);need(derived.equals(records.source.raw),"complete derived statx source");
 const names=Object.fromEntries(parent.order.map(name=>[name,newName(name)]));
 const reverse=Object.fromEntries(Object.entries(names).map(([a,b])=>[b,a]));
 same(candidate.order,parent.order.map(newName),"complete candidate order");
 const relation=[],inverse=[];
 for(const oldName of parent.order){
  const name=names[oldName],oldBody=parent.map.get(oldName).body,newBody=candidate.map.get(name).body;
  const unchanged=!["native_vfs_newfstatat","nfat_emit"].includes(oldName);
  if(unchanged)same(newBody,renameText(oldBody,names),"whole helper rename "+name);
  let back=newBody;
  if(oldName==="native_vfs_newfstatat") for(const [before,after] of [...ENTRY_CHANGES].reverse())back=replaceOne(back,after,before,"entry inverse");
  if(oldName==="nfat_emit") {need(back===EMITTER,"emitter complete template");back=renameText(oldBody,names);}
  back=renameText(back,reverse);need(back===oldBody,"complete function inverse "+oldName);inverse.push(back);
  relation.push({old_function:oldName,new_function:name,old:identity(Buffer.from(oldBody)),new:identity(Buffer.from(newBody)),renamed_only:unchanged,inverse_equal:true});
 }
 need(Buffer.from(parent.prefix+inverse.join("")).equals(records.parent.raw),"complete original module inverse");
 need(relation.filter(x=>x.renamed_only).length===24,"twenty-four unchanged helpers");
 const fstatNames=["state_valid","fd_valid","ofd_valid","count_refs","ofd_base","inode_base","request_at","state_at","field","read_request_u64","read_table_u64","exec_pin_valid","exec_writable"];
 const fstatNamesMap=Object.fromEntries(fstatNames.map(n=>["fstat_"+n,"statx_"+n]));
 const fstatRelations=[];
 for(const suffix of fstatNames){
  const body=functionText(records.fstat.raw,"fstat_"+suffix),renamed=renameText(body,fstatNamesMap);
  same(renamed,candidate.map.get("statx_"+suffix).body,"independent fstat helper "+suffix);
  fstatRelations.push({function:suffix,original:identity(Buffer.from(body)),renamed:identity(Buffer.from(renamed))});
 }
 const embedded=[];
 for(const name of parent.order){
  same(functionText(records.frame.raw,name),parent.map.get(name).body,"old frame retains entire parent "+name);
  embedded.push(name);
 }
 need(!/statx|(?:"value":)332\b/.test(ascii(records.frame.raw,"frame source")),"fixed existing frame has no statx admission");
 for(const r of ["parent_author","frame_author","parent_support","fstat_support"]){
  need(records[r].raw.length>0,"whole original author/support snapshot");
  need(!/\bnative_vfs_statx\b/.test(records[r].raw.toString("utf8")),"old generator unchanged and unaware of new component");
 }
 const parsed=new Map(candidate.order.map(name=>[name,parseFunction(candidate.map.get(name).body)]));
 const typed=candidate.order.map(name=>typedGraph(parsed.get(name),candidate));
 const edges=[];
 for(const f of parsed.values())for(const b of f.blocks)for(const op of b.ops)if(op.opcode==="call")edges.push({caller:f.name,block:b.name,result:op.result,callee:op.attribute.function,args:op.args});
 const seen=new Set(),active=new Set();
 function visit(name){need(!active.has(name),"acyclic internal function graph");if(seen.has(name))return;active.add(name);for(const e of edges.filter(x=>x.caller===name))visit(e.callee);active.delete(name);seen.add(name);}
 visit("native_vfs_statx");need(seen.size===26,"all functions reachable from sole export");
 const writers=typed.filter(x=>x.write_sites!==0).map(x=>x.function).sort();
 same(writers,["statx_emit","statx_write_word"],"only serialization functions store");
 same(parsed.get("native_vfs_statx").parameters.map(x=>x.type),["readbuf","mutbuf","readbuf"],"readonly request/state contract");
 for(const f of parsed.values())if(!["native_vfs_statx","statx_emit","statx_write_word"].includes(f.name))need(!f.effects.includes("write"),"readonly reused helper "+f.name);
 const frame=frameBinding(records,parsed);
 return {relation,fstatRelations,embedded,typed,edges,parsed,candidate,frame};
}

function commentsRemoved(text){return text.replace(/\/\*[\s\S]*?\*\//g," ").replace(/\/\/[^\n]*/g," ");}
function cFunction(text,name){
 const clean=commentsRemoved(text),re=new RegExp("\\b"+name+"\\([^{};]*\\)\\s*\\{","g"),found=[...clean.matchAll(re)];
 need(found.length===1,"one fixed C function "+name);const start=found[0].index,open=clean.indexOf("{",start);let depth=1,end=open+1;
 for(;end<clean.length&&depth;end++){if(clean[end]==="{")depth++;else if(clean[end]==="}")depth--;}
 need(depth===0,"complete C function "+name);return clean.slice(start,end);
}
function lexicalOrder(text,parts,label){let at=-1;for(const p of parts){const next=text.indexOf(p,at+1);need(next>at,label+": "+p);at=next;}}
function macro(text,name){
 const clean=commentsRemoved(text),m=new RegExp("^#define\\s+"+name+"\\s+(0x[0-9a-fA-F]+|0[0-7]+|[1-9][0-9]*|0)(?:U|UL|ULL)?\\s*$","gm"),rows=[...clean.matchAll(m)];
 need(rows.length===1,"one numeric macro "+name);const t=rows[0][1];return BigInt(/^0[0-7]+$/.test(t)&&t.length>1?"0o"+t.slice(1):t);
}
function structLayout(text,name,known){
 const clean=commentsRemoved(text),re=new RegExp("struct "+name+"\\s*\\{([^{}]*)\\};","g"),ms=[...clean.matchAll(re)];
 need(ms.length===1,"one complete UAPI struct "+name);const lines=ms[0][1].split("\n").map(x=>x.trim()).filter(Boolean),fields=[];let offset=0,largest=1;
 for(const line of lines){
  const m=/^(__[us](?:16|32|64)|struct statx_timestamp)\s+([A-Za-z_][A-Za-z_0-9]*)(?:\[([1-9][0-9]*)\])?;$/.exec(line);
  need(m,"closed UAPI field grammar "+line);const shape=known[m[1]];need(shape,"known UAPI field type");
  const count=m[3]?Number(m[3]):1;need(count<=8,"bounded UAPI array");
  offset=Math.ceil(offset/shape.align)*shape.align;largest=Math.max(largest,shape.align);
  fields.push({name:m[2],offset,bytes:shape.bytes*count});offset+=shape.bytes*count;
 }
 return {name,bytes:Math.ceil(offset/largest)*largest,align:largest,fields};
}
function linuxBinding(records){
 const stat=ascii(records.linux_stat_h.raw,"Linux stat header"),fcntl=ascii(records.linux_fcntl_h.raw,"Linux flags"),fsstat=ascii(records.linux_fs_stat.raw,"Linux fs/stat.c");
 const widths={"__u16":{bytes:2,align:2},"__u32":{bytes:4,align:4},"__s32":{bytes:4,align:4},"__u64":{bytes:8,align:8},"__s64":{bytes:8,align:8}};
 const stamp=structLayout(stat,"statx_timestamp",widths);same(stamp,{name:"statx_timestamp",bytes:16,align:8,fields:[{name:"tv_sec",offset:0,bytes:8},{name:"tv_nsec",offset:8,bytes:4},{name:"__reserved",offset:12,bytes:4}]},"timestamp layout");
 const layout=structLayout(stat,"statx",{...widths,"struct statx_timestamp":{bytes:16,align:8}});
 need(layout.bytes===256&&layout.align===8,"LP64 statx exact 256 bytes");same(layout.fields,EXPECTED_LAYOUT,"all thirty-one statx fields");
 const masks=Object.fromEntries([...SUPPORTED,"STATX_ATIME","STATX_MTIME","STATX_CTIME","STATX_BTIME","STATX_MNT_ID","STATX_MNT_ID_UNIQUE","STATX_DIOALIGN","STATX_DIO_READ_ALIGN","STATX_SUBVOL","STATX_WRITE_ATOMIC","STATX__RESERVED","S_IFMT","S_IFREG"].map(n=>[n,macro(stat,n).toString()]));
 need(SUPPORTED.reduce((a,n)=>a|BigInt(masks[n]),0n)===0x71fn,"exact supported result mask");
 need((0o100600n&BigInt(masks.S_IFMT))===BigInt(masks.S_IFREG)&&
      (0o100600n&~BigInt(masks.S_IFMT))===0o600n,"separate TYPE and MODE portions");
 const flags=Object.fromEntries(["AT_SYMLINK_NOFOLLOW","AT_NO_AUTOMOUNT","AT_EMPTY_PATH","AT_STATX_SYNC_TYPE","AT_STATX_SYNC_AS_STAT","AT_STATX_FORCE_SYNC","AT_STATX_DONT_SYNC"].map(n=>[n,macro(fcntl,n).toString()]));
 need((BigInt(flags.AT_SYMLINK_NOFOLLOW)|BigInt(flags.AT_NO_AUTOMOUNT)|BigInt(flags.AT_EMPTY_PATH)|BigInt(flags.AT_STATX_SYNC_TYPE))===0x7900n,"normal flag mask");
 need(BigInt(flags.AT_STATX_SYNC_TYPE)===0x6000n&&BigInt(masks.STATX__RESERVED)===0x80000000n,"common statx request admission");
 const named=cFunction(fsstat,"do_statx"),fd=cFunction(fsstat,"do_statx_fd"),normal=cFunction(fsstat,"vfs_statx"),fdget=cFunction(fsstat,"vfs_statx_fd"),copy=cFunction(fsstat,"cp_statx");
 for(const [body,get] of [[named,"vfs_statx(dfd, filename"],[fd,"vfs_statx_fd(fd, flags"]]){
  lexicalOrder(body,["if (mask & STATX__RESERVED)","return -EINVAL;","if ((flags & AT_STATX_SYNC_TYPE) == AT_STATX_SYNC_TYPE)","return -EINVAL;",get,"if (error)","return error;","cp_statx(&stat, buffer)"],"common C priority");
 }
 lexicalOrder(normal,["if (flags & ~(AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT | AT_EMPTY_PATH |","AT_STATX_SYNC_TYPE))","return -EINVAL;","filename_lookup(dfd, filename","return error;"],"unknown flags before retained name error");
 need(!fdget.includes("AT_STATX_SYNC_TYPE")&&!fdget.includes("AT_SYMLINK_NOFOLLOW"),"fd getter has no normal flags mask");
 lexicalOrder(fdget,["CLASS(fd_raw, f)(fd)","if (fd_empty(f))","return -EBADF;","vfs_statx_path"],"fd getter priority");
 const sys=commentsRemoved(fsstat).slice(commentsRemoved(fsstat).indexOf("SYSCALL_DEFINE5(statx,"));
 lexicalOrder(sys,["CLASS(filename_maybe_null, name)(filename, flags)","if (!name && dfd >= 0)","do_statx_fd(dfd, flags & ~AT_NO_AUTOMOUNT, mask, buffer)","return do_statx(dfd, name, flags, mask, buffer)"],"syscall capture before fast split");
 const maybe=cFunction(ascii(records.linux_fs_h.raw,"Linux fs.h"),"getname_maybe_null"),inner=cFunction(ascii(records.linux_namei_c.raw,"Linux namei.c"),"__getname_maybe_null"),lookup=cFunction(ascii(records.linux_namei_c.raw,"Linux namei.c"),"filename_lookup");
 lexicalOrder(maybe,["if (!(flags & AT_EMPTY_PATH))","return getname(name)","if (!name)","return NULL","return __getname_maybe_null(name)"],"empty flag null capture");
 lexicalOrder(inner,["if (get_user(c, pathname))","return ERR_PTR(-EFAULT)","if (!c)","return NULL"],"first-byte capture error retained");
 lexicalOrder(lookup,["if (IS_ERR(name))","return PTR_ERR(name)","set_nameidata"],"lookup returns capture error");
 need(ascii(records.linux_fs_h.raw,"Linux fs.h").includes("EXTEND_CLASS(filename, _maybe_null, getname_maybe_null(p, f), const char __user *p, unsigned int f)"),"class binds actual helper");
 lexicalOrder(copy,["memset(&tmp, 0, sizeof(tmp))","tmp.stx_mask =","tmp.stx_blksize =","tmp.stx_nlink =","tmp.stx_mode =","tmp.stx_ino =","tmp.stx_size =","tmp.stx_blocks =","tmp.stx_dev_major = MAJOR(stat->dev)","tmp.stx_dev_minor = MINOR(stat->dev)","copy_to_user(buffer, &tmp, sizeof(tmp))"],"zero-first fixed Linux serialization");
 need(/^332\s+common\s+statx\s+sys_statx\s*$/m.test(ascii(records.linux_syscalls.raw,"Linux syscall table")),"x86_64 statx number");
 const dev=commentsRemoved(ascii(records.linux_kdev_t.raw,"Linux device helper"));
 need(macro(dev,"MINORBITS")===20n,"Linux device minor bits");
 need(/#define\s+MAJOR\(dev\)\s+\(\(unsigned int\) \(\(dev\) >> MINORBITS\)\)/.test(dev),"major definition");
 need(/#define\s+MINOR\(dev\)\s+\(\(unsigned int\) \(\(dev\) & MINORMASK\)\)/.test(dev),"minor definition");
 need(/#define\s+MINORMASK\s+\(\(1U << MINORBITS\) - 1\)/.test(dev),"minor mask definition");
 return {layout,timestamp:stamp,masks,flags,logical_device:{encoded:"1",major:"0",minor:"1",physical_mount_claimed:false},
  function_bindings:[["do_statx",named],["do_statx_fd",fd],["vfs_statx",normal],["vfs_statx_fd",fdget],["cp_statx",copy],["getname_maybe_null",maybe],["__getname_maybe_null",inner],["filename_lookup",lookup]].map(([name,text])=>({name,comment_removed_body_sha256:hash(Buffer.from(text))})),
  capture_attempt_precedes_common_admission:true,capture_errors_are_retained:true,reserved_then_sync_before_retained_errors:true,normal_unknown_flags_before_retained_errors:true,empty_nonnegative_fd_skips_only_normal_flag_filter:true,
  LP64_UAPI_layout_only:true,C_preprocessor_or_C_function_execution:false};
}

function admissionBinding(rel,abi,oldABI) {
 const f=rel.parsed.get("native_vfs_statx"),g=rel.typed.find(x=>x.function===f.name);
 need(constant(f,"start","start__qw")===224n&&constant(f,"start","start__uw")===4096n&&constant(f,"start","start__sw")===9024n,"exact root shapes");
 need(constant(f,"number","number__wanted")===332n&&constant(f,"number","number__mask")===0xffffffffn,"low32 statx selector");
 need(constant(f,"capture","capture__mask")===0xffffffffn,"low32 fd and flags");
 exactOp(f,"capture","capture__fd","bit.and",["capture__fd_full","capture__mask"]);
 exactOp(f,"capture","capture__flags","bit.and",["capture__flags_full","capture__mask"]);
 need(constant(f,"request_mask","request_mask__low_mask")===0xffffffffn&&constant(f,"request_mask","request_mask__reserved")===0x80000000n&&constant(f,"request_mask","request_mask__sync_type")===0x6000n,"common predicate constants");
 exactOp(f,"request_mask","request_mask__value","bit.and",["request_mask__full","request_mask__low_mask"]);
 exactOp(f,"request_mask","request_mask__reserved_bits","bit.and",["request_mask__value","request_mask__reserved"]);
 exactOp(f,"request_mask","request_mask__mask_good","compare.eq",["request_mask__reserved_bits","request_mask__zero"]);
 exactOp(f,"request_mask","request_mask__sync","bit.and",["request_mask__flags","request_mask__sync_type"]);
 exactOp(f,"request_mask","request_mask__sync_good","compare.ne",["request_mask__sync","request_mask__sync_type"]);
 exactOp(f,"request_mask","request_mask__good","bool.and",["request_mask__mask_good","request_mask__sync_good"]);
 need(block(f,"request_mask").term.yes.target==="captured"&&block(f,"request_mask").term.no.target==="invalid","common guard success/refusal");
 for(const name of ["captured","descriptor","flags","output","metadata"])need(g.dominators[name].includes("request_mask"),"common admission dominates "+name);
 for(const name of ["output","metadata"])for(const required of ["capture","request_mask","pin","writers"])need(g.dominators[name].includes(required),"metadata authorization dominates "+name);
 need(constant(f,"captured","captured__signed_limit")===0x80000000n,"signed low32 nonnegative fd test");
 exactOp(f,"captured","captured__fast","bool.and",["captured__is_empty","captured__nonnegative_fd"]);
 need(block(f,"captured").term.yes.target==="descriptor"&&block(f,"captured").term.no.target==="flags","Linux empty-fd split");
 need(constant(f,"flags","flags__allowed")===0x7900n,"normal allowed mask");
 exactOp(f,"flags","flags__admitted","bit.and",["flags__fflags","flags__allowed"]);
 exactOp(f,"flags","flags__good","compare.eq",["flags__admitted","flags__fflags"]);
 need(block(f,"flags").term.yes.target==="capture_result"&&block(f,"flags").term.no.target==="invalid","normal flags before capture error");
 need(constant(f,"output","output__base")===0x600000n&&constant(f,"output","output__last")===0x600000n+4096n-256n,"whole output interval");
 exactOp(f,"output","output__above","compare.ge",["output__address","output__base"]);
 exactOp(f,"output","output__below","compare.le",["output__address","output__last"]);
 exactOp(f,"output","output__good","bool.and",["output__above","output__below"]);
 need(block(f,"output").term.yes.target==="metadata"&&block(f,"output").term.no.target==="fault","output admission before stores");
 const emits=rel.edges.filter(x=>x.callee==="statx_emit"),words=rel.edges.filter(x=>x.callee==="statx_write_word");
 need(emits.length===1&&emits[0].caller===f.name&&emits[0].block==="metadata","only one entry serialization point");
 need(words.length===7&&words.every(x=>x.caller==="statx_emit"&&x.block==="publish"),"only seven qword publication calls");
 exactOp(f,"metadata","metadata__size","call",["metadata__ms","metadata__inode_base","metadata__size_at"]);
 need(constant(f,"metadata","metadata__size_at")===8n,"canonical logical size offset");
 const statuses={invalid:-22,unknown:-38,internal:-5,badfd:-9,not_directory:-20,unsupported:-95,fault:-14};
 for(const [b,e] of Object.entries(statuses)){
  const x=block(f,b);need(x.ops.length===1&&x.ops[0].opcode==="const"&&x.term.kind==="ret","errno block has no writes");
  need(BigInt(x.ops[0].attribute.value)===(BigInt(e)&U64),"full64 errno "+b);
 }
 same(abi.register_offsets,rel.frame.statx_offsets,"ABI actual frame mapping");
 same(abi.root_bytes,[224,4096,9024],"ABI root extents");
 need(abi.supported_mask.value===0x71f&&abi.output.bytes===256&&abi.output.last_admitted_address===0x600f00,"ABI statx layout essentials");
 same(abi.namespace,oldABI.namespace,"existing namespace semantics retained");
 same(abi.pathname,oldABI.pathname,"existing bounded capture/path semantics retained");
 for(const key of ["blocks","blksize","mode","uid","gid","nlink","rdev","device","nlink_does_not_count_dynamic_namespace_aliases","block_count_independent_of_logical_size"])
   same(abi.metadata_policy[key],oldABI.metadata[key],"metadata policy "+key);
 need(abi.qualification.frame_dispatch_integration===false&&abi.qualification.syscall_execution===false&&abi.qualification.full_linux_acceptance==="HOLD","source-only integration boundary");
 return {exact_root_bytes:[224,4096,9024],common_gate_dominates_both_paths:true,only_entry_emit_site:emits[0],errno_bits:Object.fromEntries(Object.entries(statuses).map(([b,e])=>[b,(BigInt(e)&U64).toString()])),
  output_interval:{minimum:"6291456",maximum:"6295296",exclusive_end_maximum:"6295552",bytes:256,address_full_width:true,arithmetic_wrap:false},
  rejected_paths_store_bytes:0,all_reads_before_first_store:true,request_and_state_immutable:true,
  extra_graph_priority_not_full_Linux_errno_equivalence:true,no_full_path_or_permission_or_remote_sync_claim:true};
}

function publicationPlan(parsed) {
 const f=parsed.get("statx_emit"),w=parsed.get("statx_write_word");
 need(constant(f,"start","first")===0n&&constant(f,"clear","clear_bytes")===256n&&constant(f,"clear_byte","byte_one")===1n,"clear induction bounds");
 exactOp(f,"clear","clear_more","compare.lt",["clear_index","clear_bytes"]);
 exactOp(f,"clear_byte","byte_address","int.add.wrap",["byte_offset","byte_index"]);
 need(constant(f,"clear_byte","byte_zero")===0n,"initial zero byte");
 exactOp(f,"clear_byte","byte_next","int.add.wrap",["byte_index","byte_one"]);
 same(block(f,"clear_byte").term,{kind:"jump",target:"clear",args:["byte_user","byte_offset","byte_inode","byte_size","byte_next"]},"clear backedge");
 need(constant(w,"start","first")===0n&&constant(w,"loop","loop_bytes")===8n&&constant(w,"byte","byte_bits")===8n&&constant(w,"byte","byte_one")===1n,"word-byte induction bounds");
 exactOp(w,"loop","loop_more","compare.lt",["loop_index","loop_bytes"]);
 exactOp(w,"byte","byte_shift","int.mul.wrap",["byte_index","byte_bits"]);
 exactOp(w,"byte","byte_shifted","int.shr.checked",["byte_value","byte_shift"]);
 exactOp(w,"byte","byte_octet","int.cast",["byte_shifted"]);
 const spec=[
 ["publish_header_written",null,"publish_offset","publish_mask_and_blksize"],
 ["publish_links_written","publish_links_at","publish_links_address","publish_one"],
 ["publish_mode_written","publish_mode_at","publish_mode_address","publish_gid_and_mode"],
 ["publish_inode_written","publish_inode_at","publish_inode_address","publish_inode"],
 ["publish_size_written","publish_size_at","publish_size_address","publish_size"],
 ["publish_blocks_written","publish_blocks_at","publish_blocks_address","publish_blocks"],
 ["publish_device_written","publish_device_at","publish_device_address","publish_dev_major_minor"]];
 const plan=spec.map(([result,at,address,value])=>{
  const op=exactOp(f,"publish",result,"call",["publish_user",address,value]);need(op.attribute.function==="statx_write_word","word serialization helper");
  if(at)exactOp(f,"publish",address,"int.add.wrap",["publish_offset",at]);
  const offset=at?Number(constant(f,"publish",at)):0;need(Number.isSafeInteger(offset)&&offset>=0&&offset+8<=256,"complete qword interval");
  const datum=value==="publish_inode"?"inode":value==="publish_size"?"size":constant(f,"publish",value).toString();
  return {offset,bytes:8,value:datum};
 });
 same(plan.map(x=>x.offset),[0,16,24,32,40,48,136],"all publication offsets");
 need(BigInt(plan[0].value)===(4096n<<32n|0x71fn),"mask and preferred block size packing");
 need(BigInt(plan[2].value)===(0o100600n<<32n),"gid and mode packing");
 need(BigInt(plan[6].value)===(1n<<32n),"logical device 0:1 packing");
 return {clear:{initial:0,guard:"i < 256",step:1,final:256},words:plan,
  word_induction:{initial:0,guard:"j < 8",step:1,maximum_shift:56,maximum_byte_index:7,stored_byte:"(value >> (8*j)) mod 256"},
  address_arithmetic:{offset_min:0,offset_max:3840,clear_index_max:255,last_index_max:4095,u64_wrap_impossible:true},
  no_user_reads_after_publication_starts:true};
}
function projectedBytes(plan,inode,size) {
 // Fixed mathematical qword representation after exact emitter-pattern recognition.
 // Not an HIA evaluator; this does not traverse source control flow.
 const out=Buffer.alloc(256);
 for(const row of plan.words){
  const value=row.value==="inode"?inode:row.value==="size"?size:BigInt(row.value);
  need(value>=0n&&value<=U64,"declared qword datum");
  for(let j=0;j<8;j++)out[row.offset+j]=Number((value>>BigInt(8*j))&255n);
 }
 return out;
}

function dataComparisons(plan,oracle,linux) {
 same(Object.keys(oracle).sort(),["SCOPE","commonRequestError","metadataBytes","normalPathFlagsAllowed","outputInterval"],"only reviewed oracle exports");
 need(oracle.SCOPE.HIA_evaluations===0&&oracle.SCOPE.old_project_imports===0,"oracle is pure metadata model");
 const transcript=crypto.createHash("sha256");let pairs=0,bytes=0;
 const zeroFields=linux.layout.fields.filter(x=>["stx_attributes","stx_attributes_mask","__spare0","stx_atime","stx_btime","stx_ctime","stx_mtime","stx_rdev_major","stx_rdev_minor","stx_mnt_id","stx_dio_mem_align","stx_dio_offset_align","stx_subvol","stx_atomic_write_unit_min","stx_atomic_write_unit_max","stx_atomic_write_segments_max","stx_dio_read_offset_align","stx_atomic_write_unit_max_opt","__spare2","__spare3"].includes(x.name));
 for(let inode=1n;inode<=2n;inode++)for(let size=0n;size<=4096n;size++){
  const packed=projectedBytes(plan,inode,size),independent=Buffer.from(oracle.metadataBytes(inode,size));
  need(independent.length===256&&packed.equals(independent),"complete independent field bytes");
  for(const f of zeroFields)need(packed.subarray(f.offset,f.offset+f.bytes).every(x=>x===0),"unsupported/reserved zero "+f.name);
  transcript.update(packed);pairs++;bytes+=packed.length;
 }
 need(pairs===8194&&bytes===2097664,"complete finite resident metadata domain");
 const boundary=[];
 for(const address of [0n,0x5fffffn,0x600000n,0x600001n,0x600effn,0x600f00n,0x600f01n,0x600fffn,0x601000n,(1n<<32n)+0x600000n,1n<<63n,U64]){
  const valid=address>=0x600000n&&address<=0x600f00n,o=oracle.outputInterval(address);
  need(o.error===(valid?0n:-14n)&&o.offset===(valid?Number(address-0x600000n):null),"full64 output address equation");
  boundary.push({address:address.toString(),admitted:valid,error:o.error.toString(),offset:o.offset});
 }
 let placements=0;
 for(const offset of [0,1,7,255,3584,3839,3840]){
  const before=Buffer.alloc(32+4096+32);
  for(let i=0;i<before.length;i++)before[i]=(i*73+19)%256;
  const actual=Buffer.from(before),expected=Buffer.from(before),a=projectedBytes(plan,2n,4096n),b=Buffer.from(oracle.metadataBytes(2n,4096n));
  a.copy(actual,32+offset);b.copy(expected,32+offset);need(actual.equals(expected),"whole model allocation including both canaries");
  need(actual.subarray(0,32+offset).equals(before.subarray(0,32+offset))&&actual.subarray(32+offset+256).equals(before.subarray(32+offset+256)),"exact abstract store interval");
  placements++;
 }
 const vectors=new Set(["0","256","2048","4096","8192","16384","24576","30976","4294967295",U64.toString()]);
 for(let bit=0;bit<64;bit++)vectors.add((1n<<BigInt(bit)).toString());
 const flags=[...vectors].map(BigInt),masks=[0n,1n,0x71fn,0x7ffn,0x800n,0x1ffffn,0x80000000n,0xffffffffn,U64];
 for(let bit=0;bit<64;bit++)masks.push(1n<<BigInt(bit));
 let requestPairs=0,normalCases=0;
 for(const flag of flags){
  const low=flag&0xffffffffn,want=(low&0x7900n)===low;
  need(oracle.normalPathFlagsAllowed(flag)===want,"normal unknown flags bit partition");normalCases++;
  for(const mask of masks){
   const m=mask&0xffffffffn,common=(m&0x80000000n)!==0n||(low&0x6000n)===0x6000n;
   need(oracle.commonRequestError(flag,mask)===(common?-22n:0n),"independent request admission");
   requestPairs++;
  }
 }
 let normalCombinations=0,admittedNormal=0;
 for(let selector=0;selector<32;selector++){
  let f=0n;[8,11,12,13,14].forEach((bit,i)=>{if(selector&(1<<i))f|=1n<<BigInt(bit);});
  need(oracle.normalPathFlagsAllowed(f),"all five-bit allowed combinations");
  normalCombinations++;if(oracle.commonRequestError(f,0n)===0n)admittedNormal++;
 }
 need(normalCombinations===32&&admittedNormal===24,"combined-sync rejection among allowed combinations");
 return {metadata_pairs:pairs,whole_metadata_bytes:bytes,metadata_stream_sha256:transcript.digest("hex"),zero_fields:zeroFields,output_boundary:boundary,whole_abstract_user_canary_placements:placements,flags_vectors:flags.length,request_mask_vectors:masks.length,request_pairs:requestPairs,normal_flags_cases:normalCases,normal_allowed_bit_combinations:normalCombinations,common_admitted_normal_combinations:admittedNormal,
  request_mask_does_not_filter_available_output_fields:true,real_HIA_or_syscall_evaluation:false};
}

function metadataPolicyBinding(records,abi) {
 const ram=ascii(records.ram_metadata.raw,"RAM metadata source"),doc=records.ram_doc.raw.toString("utf8"),fstat=records.fstat_doc.raw.toString("utf8");
 need(ram.includes('  mt_nine:u64 = const() {"value":9}\n')&&ram.includes('  mr_need:usize = const() {"value":40}\n'),"fixed RAM op 9 and reply size");
 need(doc.includes("size, cursor, generation,\ncapacity")&&doc.includes("This does not implement Linux stat/fstat ABI"),"RAM metadata scope is not an inode clock");
 need(fstat.includes("4096")||fstat.includes("4,096"),"resident allocation documentation");
 need(abi.metadata_policy.blocks===8&&abi.metadata_policy.block_count_independent_of_logical_size===true&&abi.metadata_policy.nlink_does_not_count_dynamic_namespace_aliases===true,"explicit limited allocation/link policy");
 need(abi.metadata_policy.logical_device_major===0&&abi.metadata_policy.logical_device_minor===1&&abi.metadata_policy.physical_device_or_mount_support===false,"logical device policy");
 need(abi.metadata_policy.ram_generation_is_not_timestamp===true&&abi.metadata_policy.permission_enforcement===false,"no invented clock or permission support");
 same(abi.supported_mask.names,SUPPORTED,"exact supported ABI names");
 const unsupported=["STATX_ATIME","STATX_MTIME","STATX_CTIME","STATX_BTIME","STATX_MNT_ID","STATX_MNT_ID_UNIQUE","STATX_DIOALIGN","STATX_DIO_READ_ALIGN","STATX_SUBVOL","STATX_WRITE_ATOMIC"];
 same(abi.unsupported.result_mask_names,unsupported,"all unsupported mask names");
 return {resident_inode_ids:[1,2],logical_size:[0,4096],allocated_blocks_512B:8,nlink:1,namespace_alias_count_not_used:true,mode:33152,uid:0,gid:0,logical_device:[0,1],RAM_op9_fields:["size","cursor","generation","capacity"],RAM_clock_or_device_or_inode_mapping_invented:false};
}
function inheritanceBinding(records,self) {
 const old=ascii(records.parser_ancestor.raw,"static-parser ancestor"),now=ascii(self.raw,"new static verifier");
 const p=old.slice(old.indexOf("function need("),old.indexOf("function bodyOf("));
 const io=old.slice(old.indexOf("function stable("),old.indexOf("export function main"));
 need(p.length===8477&&io.length===2121&&now.split(p).length===2&&now.split(io).length===2,"complete static parser/IO text inherited");
 return {ancestor:identity(records.parser_ancestor.raw),parser_bytes:p.length,parser_sha256:hash(Buffer.from(p)),IO_bytes:io.length,IO_sha256:hash(Buffer.from(io)),old_module_imported_or_invoked:false};
}

function refusalControls(records,rel,plan,oracle,linux) {
 const rows=[];
 function refusal(label,fn){let error=null;try{fn();}catch(e){error=String(e.message);}need(error!==null,"must reject "+label);rows.push({label,status:"REFUSED",error});}
 const source=ascii(records.source.raw,"control source");
 refusal("R9 substituted for statx output R8",()=>{
  const changed=replaceOne(source,'output__output_at:u64 = const() {"value":48}','output__output_at:u64 = const() {"value":56}',"wrong output control");
  const parsed=new Map(rel.parsed);parsed.set("native_vfs_statx",parseFunction(functionText(Buffer.from(changed),"native_vfs_statx")));frameBinding(records,parsed);
 });
 refusal("mask changed to a nonexistent SSA input",()=>{
  const changed=replaceOne(source,"bit.and(request_mask__full,request_mask__low_mask)","bit.and(request_mask__missing,request_mask__low_mask)","SSA control");
  const m=moduleFunctions(Buffer.from(changed));typedGraph(parseFunction(m.map.get("native_vfs_statx").body),m);
 });
 refusal("mixed phi width",()=>{
  const changed=replaceOne(source,"request_mask__fd:u64","request_mask__fd:u32","phi type control");
  const m=moduleFunctions(Buffer.from(changed));typedGraph(parseFunction(m.map.get("native_vfs_statx").body),m);
 });
 refusal("out-of-u64 decimal constant",()=>parseFunction(EMITTER.replace("17592186046239","18446744073709551616")));
 refusal("unsupported instruction",()=>{
  const changed=replaceOne(EMITTER,"buffer.store(byte_user,byte_at,byte_zero)","buffer.copy(byte_user,byte_at,byte_zero)","opcode control");
  typedGraph(parseFunction(changed),rel.candidate);
 });
 refusal("time bit incorrectly reported",()=>{
  const p={...plan,words:plan.words.map(x=>({...x}))};p.words[0].value=(BigInt(p.words[0].value)+32n).toString();
  need(projectedBytes(p,1n,0n).equals(Buffer.from(oracle.metadataBytes(1n,0n))),"whole output rejects false time support");
 });
 refusal("blocks rounded down from logical empty size",()=>{
  const p={...plan,words:plan.words.map(x=>({...x}))};p.words.find(x=>x.offset===48).value="0";
  need(projectedBytes(p,1n,0n).equals(Buffer.from(oracle.metadataBytes(1n,0n))),"allocated blocks remain eight");
 });
 refusal("one missing reserved qword",()=>{
  const t=ascii(records.linux_stat_h.raw,"UAPI control").replace("__spare3[8]","__spare3[7]");
  const widths={"__u16":{bytes:2,align:2},"__u32":{bytes:4,align:4},"__u64":{bytes:8,align:8},"struct statx_timestamp":{bytes:16,align:8}};
  const layout=structLayout(t,"statx",widths);same(layout.fields,linux.layout.fields,"complete reserved output layout");
 });
 return {controls:rows,all_refused:rows.every(x=>x.status==="REFUSED"),input_files_modified:false,HIA_or_target_execution:false};
}

function stable(s){return Object.fromEntries(["dev","ino","nlink","mode","size","mtimeNs","ctimeNs"].map(k=>[k,s[k].toString()]));}
function ancestors(path){
 need(path.startsWith("/")&&!path.includes("\0"),"absolute path");
 const p=path.split("/").filter(Boolean);need(p.length>0&&p.every(x=>x!=="."&&x!==".."),"ordinary path");
 let q="";for(const x of p.slice(0,-1)){q+="/"+x;const s=fs.lstatSync(q);need(s.isDirectory()&&!s.isSymbolicLink(),"ordinary parent");}
}
function readWhole(path){
 ancestors(path);const st=fs.lstatSync(path,{bigint:true});
 need(st.isFile()&&!st.isSymbolicLink()&&st.nlink===1n&&st.size<=2097152n&&(st.mode&0o777n)===0o600n,"bounded 0600 ordinary input");
 const fd=fs.openSync(path,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);
 try{same(stable(st),stable(fs.fstatSync(fd,{bigint:true})),"opened same inode");const raw=fs.readFileSync(fd);
  same(stable(st),stable(fs.fstatSync(fd,{bigint:true})),"stable descriptor");same(stable(st),stable(fs.lstatSync(path,{bigint:true})),"stable path");
  need(raw.length===Number(st.size),"whole read");return{path,raw,receipt:{path,...identity(raw),stat:stable(st)}};
 }finally{fs.closeSync(fd);}
}
function checkID(raw,want,label){same(identity(raw),{bytes:want.bytes,sha256:want.sha256,git_blob:want.git_blob},"whole identity "+label);}
function writeFresh(path,value){
 const raw=Buffer.from(JSON.stringify(value,null,2)+"\n","utf8");need(raw.length<=2097152,"bounded report");
 const fd=fs.openSync(path,fs.constants.O_WRONLY|fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_NOFOLLOW,0o600);
 try{fs.writeFileSync(fd,raw);fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
 const reread=readWhole(path);need(reread.raw.equals(raw),"complete report readback");return reread.receipt;
}
function argumentsOf(args){
 need(args.length===8,"exact CLI");const names=["--manifest","--input-root","--output","--self-sha256"],out={};
 for(let i=0;i<args.length;i+=2){need(names.includes(args[i])&&!Object.hasOwn(out,args[i]),"unique allowed option");out[args[i]]=args[i+1];}
 need(/^[0-9a-f]{64}$/.test(out["--self-sha256"]),"self hash");return out;
}


export async function main(args) {
 const opt=argumentsOf(args),root=opt["--input-root"],out=opt["--output"];
 need(root.startsWith("/")&&!root.endsWith("/")&&out===root+"/data-01","fixed fresh scene layout");
 ancestors(root+"/placeholder");need(fs.lstatSync(root).isDirectory(),"input root directory");
 need(fs.realpathSync(root)===root,"no symlink root");
 const source=readWhole(fileURLToPath(import.meta.url));
 need(source.receipt.sha256===opt["--self-sha256"],"exact new verifier source");
 const inputManifest=readWhole(opt["--manifest"]);checkID(inputManifest.raw,MANIFEST,"input manifest");
 const manifest=JSON.parse(ascii(inputManifest.raw,"manifest"));
 need(manifest.schema==="heptakernel.resident-statx-static-inputs.v1"&&manifest.rows.length===26&&manifest.total_files===26,"fixed input schema");
 need(!fs.existsSync(out),"fresh output directory");fs.mkdirSync(out,{mode:0o700});const records={};
 const before=[source,inputManifest];let report={schema:"heptakernel.resident-statx-static-source-result.v1",status:"FAIL",scope:SCOPE,method:source.receipt,input_manifest:inputManifest.receipt};
 try {
  let total=0;
  for(const row of manifest.rows){
   need(typeof row.role==="string"&&/^[a-z_]+$/.test(row.role)&&!Object.hasOwn(records,row.role),"unique role");
   need(row.copy_path==="inputs/"+row.role+(row.role==="oracle"?".mjs":".data"),"fixed copy path");
   const item=readWhole(root+"/"+row.copy_path);checkID(item.raw,row,row.role);records[row.role]=item;before.push(item);total+=item.raw.length;
  }
  need(total===manifest.total_bytes&&total===855244,"complete input bytes");
  const inheritance=inheritanceBinding(records,source),rel=sourceRelations(records),linux=linuxBinding(records);
  const abi=JSON.parse(ascii(records.abi.raw,"ABI")),parentABI=JSON.parse(ascii(records.parent_abi.raw,"parent ABI"));
  const admission=admissionBinding(rel,abi,parentABI),policy=metadataPolicyBinding(records,abi),plan=publicationPlan(rel.parsed);
  need(rel.candidate.map.get("statx_emit").body===EMITTER&&rel.candidate.map.get("statx_write_word").body===WORD_WRITER,"entire serializer templates");
  // Import exactly the captured, whole-pinned new pure oracle bytes. No path is
  // opened by import, and no old project module is imported or evaluated.
  const oracleSource=ascii(records.oracle.raw,"new oracle");
  need(!/^\s*import\s/m.test(oracleSource),"oracle has no imports");
  const oracle=await import("data:text/javascript;base64,"+records.oracle.raw.toString("base64"));
  const compared=dataComparisons(plan,oracle,linux),controls=refusalControls(records,rel,plan,oracle,linux);
  const counts=rel.typed.reduce((a,x)=>({functions:a.functions+1,blocks:a.blocks+x.blocks,operations:a.operations+x.operations,calls:a.calls+x.calls,read_sites:a.read_sites+x.read_sites,write_sites:a.write_sites+x.write_sites,checked_shifts:a.checked_shifts+x.checked_shifts}),{functions:0,blocks:0,operations:0,calls:0,read_sites:0,write_sites:0,checked_shifts:0});
  const after=before.map(item=>{const next=readWhole(item.path);need(next.raw.equals(item.raw),"whole bytes unchanged "+item.path);same(next.receipt.stat,item.receipt.stat,"stable original inode "+item.path);return {before:item.receipt,after:next.receipt,whole_bytes_equal:true};});
  need(after.length===28,"26 inputs plus source and manifest reread");
  report={...report,status:"STATIC_SOURCE_AND_METADATA_DATA_CHECKS_PASS",counts,source_derivation:{all_functions:rel.relation,complete_forward_inverse:true,renamed_only_helpers:24,independent_fstat_helpers:rel.fstatRelations,old_frame_parent_functions_unchanged:rel.embedded},
   inherited_static_implementation:inheritance,typed_functions:rel.typed,internal_calls:rel.edges,frame:rel.frame,Linux_source:linux,
   admission,metadata_policy:policy,serialization:plan,independent_data_comparisons:compared,negative_controls:controls,
   whole_inputs_after:after,statx_source:identity(records.source.raw),ABI:identity(records.abi.raw),new_oracle:identity(records.oracle.raw),
   qualification:{static_only:true,HIA_interpretations:0,compiler_invocations:0,old_test_or_author_invocations:0,native_or_guest_invocations:0,frame_integration:false,whole_linux_acceptance:"HOLD"}};
  const receipt=writeFresh(out+"/statx-static.json",report);
  process.stdout.write(JSON.stringify({status:report.status,source:report.statx_source,functions:counts.functions,blocks:counts.blocks,renamed_helpers:24,metadata_pairs:compared.metadata_pairs,request_pairs:compared.request_pairs,negative_controls:controls.controls.length,whole_postreads:after.length,result:receipt})+"\n");
 } catch(error) {
  const failure={...report,error:String(error.stack||error),whole_after_failure:[]};
  for(const item of before){
   try{const next=readWhole(item.path);failure.whole_after_failure.push({before:item.receipt,after:next.receipt,whole_bytes_equal:next.raw.equals(item.raw),stable_inode:JSON.stringify(next.receipt.stat)===JSON.stringify(item.receipt.stat)});}
   catch(e){failure.whole_after_failure.push({path:item.path,error:String(e.stack||e)});}
  }
  writeFresh(out+"/failure.json",failure);throw error;
 }
}
if(process.argv[1]&&fileURLToPath(import.meta.url)===process.argv[1]){
 main(process.argv.slice(2)).catch(error=>{process.stderr.write(String(error.stack||error)+"\n");process.exitCode=1;});
}
