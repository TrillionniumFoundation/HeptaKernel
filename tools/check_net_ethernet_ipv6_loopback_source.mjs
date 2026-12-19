// SPDX-License-Identifier: GPL-2.0-only
// New static source/data checker. Never imports project inputs or evaluates HIA.
import fs from "node:fs";
import crypto from "node:crypto";
import {fileURLToPath} from "node:url";

const MANIFEST = {"bytes":17954,"sha256":"f66d016cc9b4edae0a987620c09f5ee34d25255714cee65cbd576ff815b406fc","git_blob":"d8fa503591e0775594c0d127462d58695573c5a0"};
const HEADER = "hia-asm.v1 hepta.hia.program.v8 selfhost_elf\n";
const NAME = "ethernet_ipv6_admit";
const WIDTH = {u8:8n,u16:16n,u32:32n,u64:64n,usize:64n};
const TYPES = new Set([...Object.keys(WIDTH),"bool","readbuf","mutbuf"]);
const ID = /^[A-Za-z_][A-Za-z_0-9]*$/;
const MODULES = ["net_ethernet_ipv6_admit.hepta","net_ethernet_ipv6_reply.hepta","net_ethernet_icmp6.hepta","net_ethernet_endpoint.hepta","net_ethernet_tcp6_endpoint.hepta"];
const OLD_EDGE = "  branch l_valid accepted(l_total) reject()\n";
const NEW_EDGE = "  branch l_valid source_begin(l_frame,l_total) reject()\n";
const INSERTION = "block source_begin(lb_frame:readbuf,lb_total:usize)\n  lb_zero:usize = const() {\"value\":0}\n  lb_bits:u8 = const() {\"value\":0}\n  jump source_loop(lb_frame,lb_total,lb_zero,lb_bits)\nblock source_loop(ls_frame:readbuf,ls_total:usize,ls_index:usize,ls_diff:u8)\n  ls_limit:usize = const() {\"value\":16}\n  ls_more:bool = compare.lt(ls_index,ls_limit)\n  branch ls_more source_byte(ls_frame,ls_total,ls_index,ls_diff) source_done(ls_total,ls_diff)\nblock source_byte(lc_frame:readbuf,lc_total:usize,lc_index:usize,lc_diff:u8)\n  lc_base:usize = const() {\"value\":22}\n  lc_at:usize = int.add.wrap(lc_base,lc_index)\n  lc_byte:u8 = buffer.load(lc_frame,lc_at)\n  lc_last:usize = const() {\"value\":15}\n  lc_final:bool = compare.eq(lc_index,lc_last)\n  lc_one:u8 = const() {\"value\":1}\n  lc_zero:u8 = const() {\"value\":0}\n  lc_want:u8 = select(lc_final,lc_one,lc_zero)\n  lc_delta:u8 = bit.xor(lc_byte,lc_want)\n  lc_next_diff:u8 = bit.or(lc_diff,lc_delta)\n  lc_step:usize = const() {\"value\":1}\n  lc_next:usize = int.add.wrap(lc_index,lc_step)\n  jump source_loop(lc_frame,lc_total,lc_next,lc_next_diff)\nblock source_done(ld_total:usize,ld_diff:u8)\n  ld_zero:u8 = const() {\"value\":0}\n  ld_external:bool = compare.ne(ld_diff,ld_zero)\n  branch ld_external accepted(ld_total) reject()\n";
const OLD_ORACLE = "    if frame[54:56] != b\"\\x80\\0\" or frame[22] == 255 or not any(frame[22:38]):\n";
const NEW_ORACLE = "    if (frame[54:56] != b\"\\x80\\0\" or frame[22] == 255 or not any(frame[22:38])\n            or frame[22:38] == bytes(15) + b\"\\x01\"):\n";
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

function bodyOf(module,name){const f=module.map.get(name);need(f,"function "+name);return f.body;}
function changedBody(oldBody){
 return replaceOne(replaceOne(oldBody,OLD_EDGE,NEW_EDGE,"old success edge"),
  "block accepted(g_total:usize)\n",INSERTION+"block accepted(g_total:usize)\n","new blocks");
}
function admissionContract(oldBody,newBody,module){
 need(newBody===changedBody(oldBody),"complete admission transformation");
 const reversed=replaceOne(replaceOne(newBody,NEW_EDGE,OLD_EDGE,"inverse edge"),INSERTION,"","inverse blocks");
 need(reversed===oldBody,"complete admission inverse");
 const f=parseFunction(newBody),g=typedGraph(f,module);
 same(f.parameters,params("frame:readbuf,output:mutbuf,unused:mutbuf"),"admission ABI");
 need(f.result==="u32"&&f.entry==="start","admission result/entry");same(f.effects,["read","trap"],"read-only effects");
 need(g.write_sites===0&&g.calls===0&&f.blocks.length===14,"no admission write/call; complete blocks");
 const b=new Map(f.blocks.map(x=>[x.name,x]));
 const selected=f.blocks.filter(x=>x.name.startsWith("source_"));
 need(selected.length===4,"four new blocks");
 const fragment=newBody.slice(newBody.indexOf("block source_begin("),newBody.indexOf("block accepted("));
 need(fragment===INSERTION,"complete new-loop data relation");
 same(b.get("length").term,{kind:"branch",condition:"l_valid",yes:{target:"source_begin",args:["l_frame","l_total"]},no:{target:"reject",args:[]}},"old refusal retained");
 same(b.get("source_done").term,{kind:"branch",condition:"ld_external",yes:{target:"accepted",args:["ld_total"]},no:{target:"reject",args:[]}},"only added refusal");
 for(const name of ["ethernet","mac_loop","mac_byte","mac_source","address_loop","address_byte","length","source_begin","source_loop","source_byte","source_done","accepted"])
  need(g.dominators[name].includes("start"),"shape admission dominates reads");
 for(const name of ["source_begin","source_loop","source_byte","source_done","accepted"])
  need(g.dominators[name].includes("length"),"old admission precedes new guard");
 need(g.dominators.accepted.includes("source_done"),"loopback decision dominates success");
 const old=parseFunction(oldBody);
 same(old.blocks.map(x=>x.name),["start","ethernet","mac_loop","mac_byte","mac_source","address_loop","address_byte","length","accepted","reject"],"fixed original blocks");
 for(const oldBlock of old.blocks){
  if(oldBlock.name==="length")same({...b.get("length"),term:oldBlock.term},oldBlock,"length instructions unchanged");
  else same(b.get(oldBlock.name),oldBlock,"original complete block unchanged "+oldBlock.name);
 }
 const constants=Object.fromEntries(f.blocks.flatMap(x=>x.ops).filter(x=>x.opcode==="const").map(x=>[x.result,x.attribute.value]));
 for(const [k,v]of Object.entries({first:"62",last:"1518",d_base:"38",d_last:"15",d_fd:"253",d_two:"2",d_nil:"0",lc_base:"22",lc_last:"15",ls_limit:"16",lc_one:"1",lc_zero:"0",bad:"4294967295"}))
  need(constants[k]===v,"fixed bound/address/return "+k);
 return {graph:g,old_blocks_retained:10,new_blocks:4,changed_original_edges:1,
  loop_induction:{index:"i starts at 0, increases by 1 only while i<16; exactly indices 0..15",
   address:"22+i is 22..37; shape admission gives frame length at least 62",
   accumulator:"D_i = OR_{j=0}^{i-1} (source[j] XOR (j==15 ? 1 : 0)); D_0=0",
   result:"D_16 != 0 iff source is not the sixteen-byte IPv6 loopback address",
   writes:"none; this function contains zero stores and zero calls",
   precedence:"Every old refusal path is unchanged. Added source reads occur only after the old full admission succeeded.",
   outcome:"new_accepted iff old_accepted and source != loopback; success length and refusal UINT32_MAX unchanged"},
  destination_argument:{policy:"complete fixed fd00::2 match from offsets 38..53",first_byte:253,loopback_first_byte:0,loopback_destination_already_excluded:true},
  original_checked_shifts_preserved:true};
}
function purePrefixClosure(module,name,seen=new Set()){
 if(seen.has(name))return [];seen.add(name);
 const f=parseFunction(bodyOf(module,name));typedGraph(f,module);
 need(f.effects.every(x=>x==="read"||x==="trap"),"prefix helper read-only effects "+name);
 for(const b of f.blocks)for(const o of b.ops)need(o.opcode!=="buffer.store","prefix helper store "+name);
 const out=[name];for(const b of f.blocks)for(const o of b.ops)if(o.opcode==="call")
  out.push(...purePrefixClosure(module,o.attribute.function,seen));
 return [...new Set(out)].sort();
}
function prefixToCall(module,name,target){
 const f=parseFunction(bodyOf(module,name)),graph=typedGraph(f,module),map=new Map(f.blocks.map(x=>[x.name,x]));
 const sites=[];for(const b of f.blocks)for(let i=0;i<b.ops.length;i++)if(b.ops[i].opcode==="call"&&b.ops[i].attribute.function===target)sites.push({block:b.name,index:i});
 need(sites.length===1,"one selected caller site "+name+"->"+target);
 const site=sites[0],canReach=new Set([site.block]);let change=true;
 while(change){change=false;for(const e of graph.edges)if(canReach.has(e.to)&&!canReach.has(e.from)){canReach.add(e.from);change=true;}}
 const paths=[],helpers=new Set();let steps=0;
 function visit(n,path){
  need(++steps<=128&&!path.includes(n),"finite acyclic selected caller prefix");
  const b=map.get(n),stop=n===site.block?site.index:b.ops.length;
  for(const o of b.ops.slice(0,stop)){
   need(o.opcode!=="buffer.store","write before selected call");
   if(o.opcode==="call")for(const h of purePrefixClosure(module,o.attribute.function))helpers.add(h);
  }
  const next=path.concat(n);
  if(n===site.block){paths.push(next);return;}
  for(const e of edges(b))if(canReach.has(e.target))visit(e.target,next);
 }
 need(canReach.has(f.entry),"selected site reachable");visit(f.entry,[]);
 return {caller:name,callee:target,block:site.block,source_call:map.get(site.block).ops[site.index],prefix_paths:paths,earlier_calls_read_only:[...helpers].sort(),writes_before_call:0};
}
function refusalBeforeWrites(module,caller){
 const f=parseFunction(bodyOf(module,caller)),g=typedGraph(f,module),start=f.blocks.find(x=>x.name===f.entry);
 const first=start.ops[0];need(first.opcode==="call"&&first.attribute.function===NAME,"first operation admits "+caller);
 const bad=start.ops.find(x=>x.opcode==="const"&&x.attribute.value==="4294967295");need(bad,"refusal sentinel");
 const pred=start.ops.find(x=>x.opcode==="compare.ne"&&x.args[0]===first.result&&x.args[1]===bad.result);need(pred,"exact admission success predicate");
 need(start.term.kind==="branch"&&start.term.condition===pred.result&&start.term.no.target==="reject","admission false edge");
 const reject=f.blocks.find(x=>x.name==="reject");need(reject.ops.length===1&&reject.ops[0].opcode==="const"&&reject.ops[0].attribute.value==="4294967295","pure refusal block");
 same(reject.term,{kind:"ret",args:[reject.ops[0].result]},"direct refusal return");
 return {caller,first_call:NAME,false_edge:"reject",refusal_return:"4294967295",no_write_on_new_refusal:true,graph:g};
}

function sourceRelations(texts){
 const role=(prefix,file)=>prefix+"_"+file.replaceAll(".","_");
 const old=new Map(),updated=new Map(),rows=[];
 for(const file of MODULES){
  old.set(file,moduleFunctions(texts[role("old",file)]));updated.set(file,moduleFunctions(texts[role("new",file)]));
 }
 const canonicalOld=bodyOf(old.get(MODULES[0]),NAME),canonicalNew=bodyOf(updated.get(MODULES[0]),NAME);
 for(const file of MODULES){
  const a=old.get(file),b=updated.get(file),before=ascii(texts[role("old",file)],"before"),after=ascii(texts[role("new",file)],"after");
  same(a.order,b.order,"unchanged function order "+file);need(a.prefix===b.prefix,"unchanged profile/header");
  const oldBody=bodyOf(a,NAME),newBody=bodyOf(b,NAME);
  const internal=file==="net_ethernet_tcp6_endpoint.hepta";
  const expectedOld=internal?replaceOne(canonicalOld,"  empty:bool = compare.eq(extra,zero)\n",'  empty:bool = const() {"value":true}\n',"existing internal aux"):canonicalOld;
  const expectedNew=internal?replaceOne(canonicalNew,"  empty:bool = compare.eq(extra,zero)\n",'  empty:bool = const() {"value":true}\n',"candidate internal aux"):canonicalNew;
  need(oldBody===expectedOld&&newBody===expectedNew,"whole canonical copy "+file);
  need(replaceOne(before,oldBody,newBody,"one module replacement")===after,"all outside changed function unchanged");
  need(replaceOne(after,newBody,oldBody,"one inverse replacement")===before,"whole module inverse");
  for(const name of a.order)if(name!==NAME)need(bodyOf(a,name)===bodyOf(b,name),"unchanged whole function "+file+":"+name);
  rows.push({file,whole_before:identity(texts[role("old",file)]),whole_after:identity(texts[role("new",file)]),
   unchanged_other_functions:a.order.length-1,existing_internal_aux_true_retained:internal,admission:admissionContract(oldBody,newBody,b)});
 }
 const netRoles=Object.keys(texts).filter(x=>x.startsWith("old_net_"));need(netRoles.length===25,"complete selected network corpus");
 const hits=[];
 for(const r of netRoles){
  const s=ascii(texts[r],"network original");
  const defs=(s.match(/^fn ethernet_ipv6_admit\(/gm)||[]).length,calls=(s.match(/\{"function":"ethernet_ipv6_admit"\}/g)||[]).length;
  if(defs||calls)hits.push({role:r,definitions:defs,calls});
 }
 same(hits.map(x=>x.role).sort(),MODULES.map(x=>role("old",x)).sort(),"all definition/call modules in fixed network corpus");
 need(hits.reduce((n,x)=>n+x.definitions,0)===5&&hits.reduce((n,x)=>n+x.calls,0)===7,"five definitions/seven calls");
 const get=(prefix,file)=>ascii(texts[role(prefix,file)],file);
 for(const prefix of ["old","new"]){
  const admit=get(prefix,MODULES[0]),reply=get(prefix,MODULES[1]),icmp=get(prefix,MODULES[2]),endpoint=get(prefix,MODULES[3]),tcp=get(prefix,MODULES[4]);
  need(reply.endsWith(admit.slice(admit.indexOf("\n")+1)),"finish ends in complete admission "+prefix);
  const units=["arp","udp","icmp6","ndp","icmp4","udp6"].map(n=>n==="icmp6"?icmp:get("old","net_ethernet_"+n+".hepta"));
  need(endpoint.endsWith(units.map(s=>s.slice(s.indexOf("\n")+1)).join("")),"six-unit complete endpoint concatenation "+prefix);
  const owner=get("old","net_ethernet_tcp6.hepta").slice(HEADER.length);
  let internal=endpoint.slice(HEADER.length).replace("fn ethernet_endpoint(","fn tcp6_stateless_dispatch(");
  let count=0;internal=internal.replace(/^(  \w+:bool = )compare\.eq\((\w*extra),(\w+)\)$/gm,(_m,p)=>{count++;return p+'const() {"value":true}';});
  need(count===6&&tcp.endsWith(owner+internal),"exact owner/internal composition "+prefix);
 }
 const beforeOracle=ascii(texts.old_oracle,"old oracle"),afterOracle=ascii(texts.new_oracle,"new oracle");
 need(replaceOne(beforeOracle,OLD_ORACLE,NEW_ORACLE,"one oracle condition")===afterOracle,"complete oracle delta");
 need(replaceOne(afterOracle,NEW_ORACLE,OLD_ORACLE,"inverse oracle")===beforeOracle,"complete oracle inverse");
 const primary=updated.get(MODULES[2]),endpoint=updated.get(MODULES[3]),tcp=updated.get(MODULES[4]);
 const callers=[
  refusalBeforeWrites(primary,"ethernet_icmp6_reply"),refusalBeforeWrites(updated.get(MODULES[1]),"ethernet_ipv6_reply"),
  prefixToCall(endpoint,"ethernet_endpoint","ethernet_icmp6_reply"),
  prefixToCall(tcp,"ethernet_tcp6_endpoint","tcp6_stateless_dispatch"),
  prefixToCall(tcp,"tcp6_stateless_dispatch","ethernet_icmp6_reply"),
  refusalBeforeWrites(tcp,"ethernet_icmp6_reply")
 ];
 const adapter=ascii(texts.adapter,"unchanged adapter");
 need(/call eth_admit\n    cmpl \$-1,%eax\n    je 1f\n/.test(adapter),"adapter stops before IPv6 writes on admission refusal");
 need(adapter.indexOf("call eth_admit")<adapter.indexOf("call ipv6_reply")&&adapter.indexOf("call ipv6_reply")<adapter.indexOf("call eth_finish"),"adapter source order");
 const generic=ascii(texts.generic_ipv6_reply,"generic IPv6 source");
 need(!generic.includes("source_begin")&&generic.includes("fn valid_address("),"generic layer preserved independently");
 const udp=get("old","net_ethernet_udp6.hepta");
 need(udp.includes("d_delta:u8 = bit.xor(d_s,d_want)")&&udp.includes("s_not_loop:bool = compare.eq(s_loop,s_false)"),"existing same-profile typed u8 XOR and loopback policy");
 return {modules:rows,network_scope:{files:25,bytes:netRoles.reduce((n,r)=>n+texts[r].length,0),complete_lexical_hits:hits,scope_note:"All immediate src/net_* entries at fixed snapshot; no repository-wide semantic absence claim."},
  maintained_compositions:["complete admission in finish","complete admission in ICMPv6","six complete protocol units in endpoint","complete TCP owner plus renamed endpoint with exactly six existing auxiliary-gate changes","canonical admission in all five modules, with only the existing TCP auxiliary-gate difference"],
  caller_source_paths:callers,adapter_order_checked:true,generic_IPv6_implementation_unchanged:true,oracle_runtime_functions_unchanged:true,
  u8_XOR:{typed_operands:["u8","u8"],result:"u8",existing_same_profile_source:"src/net_ethernet_udp6.hepta",new_compiler_observation:false}};
}
function linuxRelations(texts){
 const source=ascii(texts.linux_ip6_input,"fixed Linux ip6_input");
 const header=ascii(texts.linux_ipv6_h,"fixed Linux ipv6.h");
 need(source.includes("if ((ipv6_addr_loopback(&hdr->saddr) ||\n\t     ipv6_addr_loopback(&hdr->daddr)) &&\n\t    !(dev->flags & IFF_LOOPBACK) &&\n\t    !netif_is_l3_master(dev))\n\t\tgoto err;"),"complete Linux interface-conditioned source/destination guard");
 need(header.includes("return (be[0] | (be[1] ^ cpu_to_be64(1))) == 0UL;")&&header.includes("return (a->s6_addr32[0] | a->s6_addr32[1] |\n\t\ta->s6_addr32[2] | (a->s6_addr32[3] ^ cpu_to_be32(1))) == 0;"),"two fixed Linux loopback word forms");
 return {repository:"gregkh/linux",commit:"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
  guard:"(source_is_loopback || destination_is_loopback) && !IFF_LOOPBACK && !L3_master",
  source_rule:"New bytewise source guard implements the source half only for the existing non-loopback/non-L3-master Ethernet contract.",
  destination_rule:"Existing whole destination == fd00::2 excludes loopback, since the first octet is 253 rather than 0.",
  interface_condition:"A scope premise for this fixed Ethernet path; no new runtime device-flag inspection or mapping assertion.",
  generic_loopback_path:"Unchanged src/ipv6_echo_reply.hepta remains available to its generic callers.",
  not_claimed:["all Linux IPv6 reception semantics","loopback-interface rejection","L3-master-interface rejection","physical NIC/device qualification"]};
}
function byteArgument(){
 let orPairs=0,xorPairs=0;
 for(let a=0n;a<256n;a++){
  for(let b=0n;b<256n;b++){need(((a|b)===0n)===(a===0n&&b===0n),"u8 OR zero law");orPairs++;}
  for(const w of [0n,1n]){need(((a^w)===0n)===(a===w),"u8 XOR equality law");xorPairs++;}
 }
 return {u8_OR_zero_pairs:orPairs,u8_XOR_expected_zero_or_one_pairs:xorPairs,
  induction:"Starting at zero, the 16 exact OR/XOR steps return zero exactly when every source byte equals its corresponding loopback byte. This follows from the complete u8 laws and the checked fixed loop form.",
  termination:"Variant 16-i decreases for each source_byte edge; 0<=i<=16 and no usize wrap.",
  accessible_offsets:{first:22,last_inclusive:37,minimum_input_extent:62},packet_buffers_constructed:0,HIA_instructions_evaluated:0};
}

function metadataControls(texts){
 const canonical=ascii(texts.new_net_ethernet_ipv6_admit_hepta,"control source"),old=ascii(texts.old_net_ethernet_ipv6_admit_hepta,"control original");
 const controls=[
  ["u8_XOR_wrong_result","lc_delta:u8 = bit.xor(lc_byte,lc_want)","lc_delta:u64 = bit.xor(lc_byte,lc_want)","typing"],
  ["nonlocal_loop_operand","int.add.wrap(lc_base,lc_index)","int.add.wrap(lc_base,missing_index)","typing"],
  ["seventeen_byte_loop",'ls_limit:usize = const() {"value":16}','ls_limit:usize = const() {"value":17}',"contract"],
  ["bypassed_source_predicate","compare.ne(ld_diff,ld_zero)","compare.eq(ld_diff,ld_diff)","contract"]
 ];
 return controls.map(([name,before,after,layer])=>{
  const mutation=replaceOne(canonical,before,after,"static refusal control"),m=moduleFunctions(Buffer.from(mutation,"ascii"));let caught=null;
  try{
   const f=parseFunction(bodyOf(m,NAME));typedGraph(f,m);
   if(layer==="contract")admissionContract(old.slice(HEADER.length),bodyOf(m,NAME),m);
  }catch(e){caught=String(e.message);}
  need(caught!==null,"static control accepted "+name);
  return {name,layer,rejected:true,message:caught,scope:"Text/typed-CFG metadata only; no HIA evaluation, packet construction, or target execution."};
 });
}
function buildBindings(texts){
 const checks=[
  ["old_oracle",'assert FINISH.read_bytes().endswith(ADMIT.read_bytes().split(b"\\n", 1)[1])'],
  ["test_endpoint",'bodies = b"".join(path.read_bytes().split(b"\\n", 1)[1] for path in UNITS)'],
  ["test_endpoint",'assert SOURCE.read_bytes().endswith(bodies), "composed protocol implementation drifted"'],
  ["test_tcp6_endpoint",'assert count == 6 and SOURCE.read_bytes().endswith(owner + internal)'],
  ["test_ipv6_native","fn, report[\"protocol\"] = load_protocol(core, directory / \"protocol\")"],
  ["test_icmp6",'SOURCE = ROOT / "src/net_ethernet_icmp6.hepta"'],
  ["mk_ipv6","tests/test_net_ipv6_native.py"],
  ["mk_endpoint","tests/test_net_icmp6.py"],
  ["mk_endpoint","tests/test_net_endpoint.py"],
  ["mk_tcp6_endpoint","tests/test_net_tcp6_endpoint.py"]
 ];
 for(const [r,s]of checks)need(ascii(texts[r],r).includes(s),"fixed existing source/build relationship "+r);
 const oldDoc=ascii(texts.old_doc,"old documentation"),newDoc=ascii(texts.new_doc,"new documentation");
 need(newDoc.startsWith(oldDoc.slice(0,oldDoc.indexOf("\n")+1))&&newDoc.endsWith(oldDoc.slice(oldDoc.indexOf("\n")+1)),"historical documentation preserved");
 need(newDoc.includes("It has not been compiled or run against a target as part of that work."),"current qualification statement");
 return {source_checks:checks.map(([role,source_text])=>({role,source_text})),legacy_test_invocations:0,legacy_generators_invoked:0,
  source_composition:"Existing test composition assertions remain unchanged; this new checker independently verifies the same whole-byte relationships.",
  build_paths:"Existing make rules continue to read the maintained production source paths. No make, compiler, target or network tool is invoked.",
  historical_runtime_reports_reused_as_new_qualification:false};
}
export function checkEthernetLoopbackSources(texts){
 const sources=sourceRelations(texts),linux=linuxRelations(texts),integers=byteArgument(),controls=metadataControls(texts),build=buildBindings(texts);
 return {schema:"heptakernel.net-ethernet-ipv6-loopback-source-static.v1",status:"SOURCE_STATIC_LOOPBACK_ADMISSION_CHECKED_NOT_COMPILED",
  sources,linux,byte_argument:integers,metadata_refusals:controls,existing_build_binding:build,
  assumptions:["Existing valid, stable, nonoverlapping borrowed input/output/state extents.","The dedicated Ethernet caller is a non-loopback, non-L3-master interface.","Original protocol admission and owned destination policy remain applicable.","No mapping, physical memory ownership or concurrent-access assurance is supplied by this static check."],
  qualification:{HIA_evaluations:0,compiler_calls:0,target_calls:0,guest_calls:0,network_packets:0,old_method_calls:0,old_test_imports:0,native_qualification:false,whole_Linux_acceptance:"HOLD",full_system_gates_closed:0}};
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
export function main(args=process.argv.slice(2)){
 let output=null,made=false;
 try{
  const opts=argumentsOf(args),self=readWhole(fileURLToPath(import.meta.url));
  need(hash(self.raw)===opts["--self-sha256"],"complete method identity");
  const manifest=readWhole(opts["--manifest"]);checkID(manifest.raw,MANIFEST,"frozen input manifest");
  const contract=JSON.parse(ascii(manifest.raw,"manifest"));
  need(contract.schema==="heptakernel.net-ethernet-ipv6-loopback-static-inputs.v1"&&contract.inputs.length===45,"exact manifest schema/arity");
  need(contract.counts.files===45&&contract.counts.bytes===1518787,"exact input budget");
  const records={method:self,manifest},texts={},seenPaths=new Set([self.path,manifest.path]);let bytes=0;
  need(opts["--input-root"].startsWith("/")&&!opts["--input-root"].endsWith("/"),"input root");
  for(const row of contract.inputs){
   need(/^[A-Za-z_][A-Za-z_0-9]*$/.test(row.role)&&!Object.hasOwn(records,row.role),"unique role");
   need(row.path==="inputs/"+row.role+".data","fixed relative data path");
   const path=opts["--input-root"]+"/"+row.path;need(!seenPaths.has(path),"distinct input paths");seenPaths.add(path);
   const data=readWhole(path);checkID(data.raw,row,row.role);records[row.role]=data;texts[row.role]=data.raw;bytes+=data.raw.length;
  }
  need(bytes===1518787,"whole input bytes");
  output=opts["--output"];ancestors(output);need(!seenPaths.has(output),"distinct output");
  fs.mkdirSync(output,{mode:0o700});made=true;
  const report=checkEthernetLoopbackSources(texts),postreads=[];
  for(const [role,first]of Object.entries(records)){
   const second=readWhole(first.path);need(first.raw.equals(second.raw),"whole postread "+role);same(first.receipt.stat,second.receipt.stat,"stable postread "+role);
   postreads.push({role,before:first.receipt,after:second.receipt,equal:true});
  }
  need(postreads.length===47,"all inputs/manifest/method postread");
  report.method=self.receipt;report.frozen_manifest=manifest.receipt;report.whole_forty_seven_postreads=postreads;
  const saved=writeFresh(output+"/static-report.json",report);
  process.stdout.write(JSON.stringify({status:report.status,updated_HIA_modules:5,network_original_files:25,typed_admission_blocks:14,
   source_prefix_paths:report.sources.caller_source_paths.length,static_refusals:report.metadata_refusals.length,whole_files:47,all_postreads_equal:true,
   report:saved,HIA_evaluations:0,compiler_calls:0,target_calls:0,network_packets:0})+"\n");
 }catch(e){
  if(made)try{writeFresh(output+"/failure.json",{schema:"heptakernel.net-ethernet-ipv6-loopback-source-static-failure.v1",status:"FAILED",error:String(e.stack||e),HIA_evaluations:0,compiler_calls:0,target_calls:0,network_packets:0});}catch(r){process.stderr.write("retention: "+String(r)+"\n");}
  process.stderr.write(String(e.stack||e)+"\n");process.exitCode=1;
 }
}
if(process.argv[1]&&fileURLToPath(import.meta.url)===process.argv[1])main();
