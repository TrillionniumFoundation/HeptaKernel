// SPDX-License-Identifier: GPL-2.0-only
// New source-text / integer-data check for a bounded PIT time64 caller.
// Never interprets HIA or invokes a compiler, old method, device, target or guest.
import fs from "node:fs";
import crypto from "node:crypto";
import {fileURLToPath} from "node:url";

const MANIFEST = {"bytes":5595,"sha256":"1aeb9ccc4f27070f714f661764a30b04f1259b9a5c07d9432508ac8805f21b71","git_blob":"f75e96e035a163cf196e78c6713af8aed2c368cb"};
const HEADER = "hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\n";
const OLD_EXPORTS = "exports(f0,f1,f2,f3,f4,f5,f7,f8,f9,f10,f11)\n";
const NEW_EXPORTS = "exports(f0,f1,f2,f3,f4,f5,f7,f8,f9,f10,f11,native_pit_reference_timespec64)\n";
const OLD_ORDER = ["f0","f1","f2","f3","f4","f5","f6","f7","f8","f9","f10","f11"];
const ROLES = ["source","parent","provider","pit_component","apic_component","parent_test","parent_doc","pit_doc","linux_time64","linux_vdso","linux_timex","abi","derivation","parser_ancestor"];
const WRAPPER = "fn native_pit_reference_timespec64(seconds_bits:u64,nanoseconds_bits:u64,poll_budget:u64) -> (u64) effects(privilege,trap) entry(admission)\nblock admission(seconds_bits:u64,nanoseconds_bits:u64,poll_budget:u64)\n  normalized:bool = call(seconds_bits,nanoseconds_bits) {\"function\":\"pit_reference_timespec64_valid\"}\n  branch normalized capacity(seconds_bits,nanoseconds_bits,poll_budget) invalid()\nblock capacity(c_seconds:u64,c_nanoseconds:u64,c_budget:u64)\n  zero_seconds:u64 = const() {\"value\":0}\n  first_poll:u64 = const() {\"value\":1}\n  last_poll:u64 = const() {\"value\":1073741824}\n  subsecond:bool = compare.eq(c_seconds,zero_seconds)\n  budget_nonzero:bool = compare.ge(c_budget,first_poll)\n  budget_bounded:bool = compare.le(c_budget,last_poll)\n  budget_valid:bool = bool.and(budget_nonzero,budget_bounded)\n  capacity_valid:bool = bool.and(subsecond,budget_valid)\n  branch capacity_valid convert(c_nanoseconds,c_budget) invalid()\nblock convert(n_nanoseconds:u64,n_budget:u64)\n  cycles_per_second:u64 = const() {\"value\":1193182}\n  nanoseconds_per_second:u64 = const() {\"value\":1000000000}\n  round_up:u64 = const() {\"value\":999999999}\n  product:u64 = int.mul.wrap(n_nanoseconds,cycles_per_second)\n  rounded:u64 = int.add.wrap(product,round_up)\n  cycles:u64 = int.div.checked(rounded,nanoseconds_per_second)\n  minimum_cycles:u64 = const() {\"value\":1024}\n  maximum_cycles:u64 = const() {\"value\":60000}\n  enough_cycles:bool = compare.ge(cycles,minimum_cycles)\n  bounded_cycles:bool = compare.le(cycles,maximum_cycles)\n  cycles_valid:bool = bool.and(enough_cycles,bounded_cycles)\n  branch cycles_valid reference(cycles,n_budget) invalid()\nblock reference(r_cycles:u64,r_budget:u64)\n  count:u16 = int.cast(r_cycles) {\"mode\":\"wrap\"}\n  result:u64 = call(count,r_budget) {\"function\":\"f11\"}\n  ret(result)\nblock invalid()\n  refused:u64 = const() {\"value\":6}\n  ret(refused)\nend\n";
const PARSER_CHANGES = [["ops=0,calls=0,shifts=0;","ops=0,calls=0,shifts=0,divisions=0;"],["   else if(k===\"int.cast\"){","   else if(k===\"int.div.checked\"){need(ats.length===2&&ats[0]===ats[1]&&ats[0]===rt&&rt in WIDTH,\"integer division\");divisions++;}\n   else if(k===\"int.cast\"){"],[" if(shifts)need(f.effects.includes(\"trap\"),\"checked shift effects\");"," if(shifts||divisions)need(f.effects.includes(\"trap\"),\"checked integer effects\");"],["calls,checked_shifts:shifts,edges:graph","calls,checked_shifts:shifts,checked_divisions:divisions,edges:graph"]];
const WIDTH = {u8:8n,u16:16n,u32:32n,u64:64n,usize:64n};
const TYPES = new Set([...Object.keys(WIDTH),"bool","readbuf","mutbuf"]);
const ID = /^[A-Za-z_][A-Za-z_0-9]*$/;
const U64 = (1n << 64n) - 1n;
const SCOPE = Object.freeze({
  source_text_and_new_two_function_typed_CFG: true,
  bounded_integer_metadata_data: true, hardware_semantics_checked: false,
  HIA_interpretations: 0, old_project_imports_or_calls: 0, compiler_calls: 0,
  device_calls: 0, target_calls: 0, guest_calls: 0,
  new_native_or_timing_qualification: false, full_Linux_acceptance: "HOLD"
});
function need(ok,message){if(!ok)throw Error(message);}
function same(a,b,message){need(JSON.stringify(a)===JSON.stringify(b),message);}
function hash(b){return crypto.createHash("sha256").update(b).digest("hex");}
function blob(b){return crypto.createHash("sha1").update(Buffer.from("blob "+b.length+"\0")).update(b).digest("hex");}
function identity(b){return {bytes:b.length,sha256:hash(b),git_blob:blob(b)};}
function ascii(b,label){
 need(Buffer.isBuffer(b)&&b.length>0&&b.length<=1048576,label+": bounded buffer");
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
 const assigned=new Set(),graph=[];let reads=0,writes=0,ops=0,calls=0,shifts=0,divisions=0;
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
   else if(k==="int.div.checked"){need(ats.length===2&&ats[0]===ats[1]&&ats[0]===rt&&rt in WIDTH,"integer division");divisions++;}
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
 if(shifts||divisions)need(f.effects.includes("trap"),"checked integer effects");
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
 return {function:f.name,blocks:f.blocks.length,operations:ops,SSA_names:assigned.size,read_sites:reads,write_sites:writes,calls,checked_shifts:shifts,checked_divisions:divisions,edges:graph,dominators:Object.fromEntries([...dom].map(([k,v])=>[k,[...v].sort()]))};
}



function body(raw,name){const m=moduleFunctions(raw);need(m.map.has(name),"required complete function "+name);return m.map.get(name).body;}
function block(f,name){const b=f.blocks.filter(x=>x.name===name);need(b.length===1,"unique block "+name);return b[0];}
function operation(f,b,name){const r=block(f,b).ops.filter(x=>x.result===name);need(r.length===1,"unique result "+name);return r[0];}
function literal(f,b,name){const op=operation(f,b,name);need(op.opcode==="const"&&op.type in WIDTH,"integer literal "+name);return BigInt(op.attribute.value);}
function exactOp(f,b,name,opcode,args){const op=operation(f,b,name);need(op.opcode===opcode,"fixed opcode "+name);same(op.args,args,"fixed operands "+name);return op;}
function sourceRelations(records){
 const parent=moduleFunctions(records.parent.raw),provider=moduleFunctions(records.provider.raw),candidate=moduleFunctions(records.source.raw);
 need(parent.prefix===HEADER+OLD_EXPORTS&&candidate.prefix===HEADER+NEW_EXPORTS,"fixed original profile / export extension");
 same(parent.order,OLD_ORDER,"twelve original functions");
 same(candidate.order,[...OLD_ORDER,"native_pit_reference_timespec64","pit_reference_timespec64_valid"],"candidate full function order");
 const valid=provider.map.get("native_linux_timespec64_valid");need(valid,"provider valid predicate");
 const privateBody=replaceOne(valid.body,"fn native_linux_timespec64_valid(","fn pit_reference_timespec64_valid(","private declaration only");
 const expected=replaceOne(ascii(records.parent.raw,"parent"),OLD_EXPORTS,NEW_EXPORTS,"one export change")+WRAPPER+privateBody;
 need(expected===ascii(records.source.raw,"candidate"),"complete forward derivation");
 const reversed=replaceOne(expected,NEW_EXPORTS,OLD_EXPORTS,"export inverse").slice(0,-(WRAPPER+privateBody).length);
 need(reversed===ascii(records.parent.raw,"parent inverse"),"complete inverse derivation");
 need(replaceOne(privateBody,"fn pit_reference_timespec64_valid(","fn native_linux_timespec64_valid(","private inverse")===valid.body,"complete predicate inverse");
 const parents=OLD_ORDER.map(name=>{need(candidate.map.get(name).body===parent.map.get(name).body,"unchanged entire parent "+name);return{name,...identity(Buffer.from(parent.map.get(name).body)),complete_equal:true};});
 const apic=ascii(records.apic_component.raw,"APIC component");
 const pit=ascii(records.pit_component.raw,"PIT component");
 const apicPrefix=replaceOne(apic,"exports(f0,f1,f2,f3,f4,f5)\n",OLD_EXPORTS,"old APIC export composition");
 const pitBodies=pit.slice(pit.indexOf("\n",pit.indexOf("\n")+1)+1).replace(/\bf([0-3])\b/g,(_,n)=>"f"+(7+Number(n)));
 const oldF11=parent.map.get("f11").body;
 need(apicPrefix+pitBodies+oldF11===ascii(records.parent.raw,"complete inherited composition"),"complete APIC/PIT/f11 source composition");
 const test=records.parent_test.raw.toString("utf8");
 need(test.includes('SOURCE = ROOT / "src/x86_apic_pit_reference.hepta"'),"old test reads unchanged parent path");
 need(test.includes('assert source.startswith((apic+pit+"fn f11(").encode())'),"old prefix assertion retained");
 const declarationMap=candidate;
 const wrapper=parseFunction(candidate.map.get("native_pit_reference_timespec64").body);
 const predicate=parseFunction(candidate.map.get("pit_reference_timespec64_valid").body);
 const typed=[typedGraph(wrapper,declarationMap),typedGraph(predicate,declarationMap)];
 const callRows=wrapper.blocks.flatMap(b=>b.ops.filter(x=>x.opcode==="call").map(x=>({block:b.name,result:x.result,args:x.args,target:x.attribute.function})));
 same(callRows,[{block:"admission",result:"normalized",args:["seconds_bits","nanoseconds_bits"],target:"pit_reference_timespec64_valid"},{block:"reference",result:"result",args:["count","r_budget"],target:"f11"}],"two explicit new calls");
 need(!wrapper.blocks.some(b=>b.ops.some(x=>x.opcode.startsWith("x86."))),"no direct new device instruction");
 same(wrapper.effects,["privilege","trap"],"wrapper source effects");same(predicate.effects,[],"pure predicate effects");
 need(typed[0].dominators.reference.includes("admission")&&typed[0].dominators.reference.includes("capacity")&&typed[0].dominators.reference.includes("convert"),"all three admission blocks dominate delegation");
 const oldCalls=[...oldF11.matchAll(/"function":"([^"]+)"/g)].map(x=>x[1]);
 same(oldCalls,["f7","f8","f9","f10"],"old prepare / start / poll / stop call order");
 need(oldF11.includes('  branch stopped result(c) fail(d)\n'),"old cleanup failure priority");
 need(oldF11.includes('  ret(status)\n')&&oldF11.includes('  ret(error)\n'),"old full-width normal returns");
 const relation=JSON.parse(records.derivation.raw.toString("utf8"));
 checkID(records.parent.raw,relation.parent,"derivation parent");
 checkID(records.provider.raw,relation.time_provider,"derivation provider");
 checkID(records.source.raw,relation.candidate,"derivation candidate");
 same(relation.changes,[{kind:"replace_one_export_line",before:OLD_EXPORTS,after:NEW_EXPORTS},{kind:"append_complete_functions",before:"",after:WRAPPER+privateBody}],"full two-span derivation record");
 return {parent,candidate,wrapper,predicate,typed,receipt:{whole_forward_and_reverse_equal:true,preserved_parent_functions:parents,new_call_sites:callRows,profile:HEADER.trim(),imports_added:0,complete_private_predicate_before:identity(Buffer.from(valid.body)),complete_private_predicate_after:identity(Buffer.from(privateBody)),private_predicate_declaration_only:true,parent_composition:{apic_functions:7,pit_renamed_functions:4,own_f11_functions:1,complete_bytes_equal:true},old_build_path_unchanged:true,old_parent_device_semantics_requalified:false}};
}
function sourcePlan(rel){
 const f=rel.wrapper,g=rel.predicate;
 same(f.blocks.map(b=>b.name),["admission","capacity","convert","reference","invalid"],"complete wrapper blocks");
 same(g.blocks.map(b=>b.name),["start"],"complete predicate block");
 const values={
  sign:literal(g,"start","sign_limit"),unit:literal(g,"start","unit"),
  zero:literal(f,"capacity","zero_seconds"),budgetMin:literal(f,"capacity","first_poll"),
  budgetMax:literal(f,"capacity","last_poll"),frequency:literal(f,"convert","cycles_per_second"),
  denominator:literal(f,"convert","nanoseconds_per_second"),round:literal(f,"convert","round_up"),
  minCycles:literal(f,"convert","minimum_cycles"),maxCycles:literal(f,"convert","maximum_cycles"),
  refusal:literal(f,"invalid","refused")
 };
 same(Object.fromEntries(Object.entries(values).map(([k,v])=>[k,v.toString()])),{
  sign:"9223372036854775808",unit:"1000000000",zero:"0",budgetMin:"1",budgetMax:"1073741824",
  frequency:"1193182",denominator:"1000000000",round:"999999999",minCycles:"1024",maxCycles:"60000",refusal:"6"
 },"all scalar source constants exact");
 exactOp(g,"start","seconds_nonnegative","compare.lt",["seconds_bits","sign_limit"]);
 exactOp(g,"start","nanoseconds_valid","compare.lt",["nanoseconds_bits","unit"]);
 exactOp(g,"start","valid","bool.and",["seconds_nonnegative","nanoseconds_valid"]);
 same(block(g,"start").term,{kind:"ret",args:["valid"]},"predicate returns conjunction");
 exactOp(f,"capacity","subsecond","compare.eq",["c_seconds","zero_seconds"]);
 exactOp(f,"capacity","budget_nonzero","compare.ge",["c_budget","first_poll"]);
 exactOp(f,"capacity","budget_bounded","compare.le",["c_budget","last_poll"]);
 exactOp(f,"capacity","budget_valid","bool.and",["budget_nonzero","budget_bounded"]);
 exactOp(f,"capacity","capacity_valid","bool.and",["subsecond","budget_valid"]);
 exactOp(f,"convert","product","int.mul.wrap",["n_nanoseconds","cycles_per_second"]);
 exactOp(f,"convert","rounded","int.add.wrap",["product","round_up"]);
 exactOp(f,"convert","cycles","int.div.checked",["rounded","nanoseconds_per_second"]);
 exactOp(f,"convert","enough_cycles","compare.ge",["cycles","minimum_cycles"]);
 exactOp(f,"convert","bounded_cycles","compare.le",["cycles","maximum_cycles"]);
 exactOp(f,"convert","cycles_valid","bool.and",["enough_cycles","bounded_cycles"]);
 exactOp(f,"reference","count","int.cast",["r_cycles"]);
 exactOp(f,"reference","result","call",["count","r_budget"]);
 same(block(f,"reference").term,{kind:"ret",args:["result"]},"entire u64 delegated result is returned");
 same(block(f,"invalid").term,{kind:"ret",args:["refused"]},"all new refusal status");
 same(block(f,"admission").term,{kind:"branch",condition:"normalized",yes:{target:"capacity",args:["seconds_bits","nanoseconds_bits","poll_budget"]},no:{target:"invalid",args:[]}},"normalized gate / complete phi");
 same(block(f,"capacity").term,{kind:"branch",condition:"capacity_valid",yes:{target:"convert",args:["c_nanoseconds","c_budget"]},no:{target:"invalid",args:[]}},"seconds and budget gate");
 same(block(f,"convert").term,{kind:"branch",condition:"cycles_valid",yes:{target:"reference",args:["cycles","n_budget"]},no:{target:"invalid",args:[]}},"count range gate before narrowing and delegation");
 const roundedMax=(values.unit-1n)*values.frequency+values.round;
 need(roundedMax===1193182998806817n&&roundedMax<(1n<<51n)&&roundedMax<=U64,"exact bounded multiplication and rounded addition");
 need(values.denominator>0n&&values.maxCycles<(1n<<16n),"nonzero division and exact u16 cast");
 return {...values,roundedMax};
}


function stripComments(text){return text.replace(/\/\*[\s\S]*?\*\//g," ").replace(/\/\/[^\n]*/g," ");}
function cBody(text,name){
 const t=stripComments(text),m=new RegExp("\\b"+name+"\\([^)]*\\)\\s*\\{").exec(t);need(m,"fixed C function "+name);
 let at=m.index+m[0].length,depth=1;
 for(;at<t.length&&depth;at++){if(t[at]==="{")depth++;else if(t[at]==="}")depth--;}
 need(depth===0,"complete C function body");return t.slice(m.index,at).replace(/\s+/g,"");
}
function macro(text,name){
 const matches=[...stripComments(text).matchAll(new RegExp("^#define\\s+"+name+"\\s+([0-9]+)(?:ul|uL|UL|L|LL)?\\s*$","gm"))];
 need(matches.length===1,"unique decimal macro "+name);return BigInt(matches[0][1]);
}
function primaryAndABI(records,rel,plan){
 const time=records.linux_time64.raw.toString("utf8");
 const valid=cBody(time,"timespec64_valid");
 need(valid==="timespec64_valid(conststructtimespec64*ts){if(ts->tv_sec<0)returnfalse;if((unsignedlong)ts->tv_nsec>=NSEC_PER_SEC)returnfalse;returntrue;}","entire fixed Linux validity predicate");
 need(/typedef\s+__s64\s+time64_t\s*;/.test(time)&&/time64_t\s+tv_sec\s*;/.test(time)&&/long\s+tv_nsec\s*;/.test(time),"signed seconds and LP64 source fields");
 const frequency=macro(records.linux_timex.raw.toString("utf8"),"PIT_TICK_RATE"),unit=macro(records.linux_vdso.raw.toString("utf8"),"NSEC_PER_SEC");
 need(frequency===plan.frequency&&unit===plan.unit&&unit===plan.denominator,"whole primary constants bound to actual HIA literals");
 const f7=rel.parent.map.get("f7").body;
 need(f7.includes('  tolerance:u64 = const() {"value":1024}\n')&&f7.includes('  minimum:u64 = int.sub.wrap(expected,tolerance)\n'),"old count readback tolerance preserved");
 const abi=JSON.parse(records.abi.raw.toString("utf8"));
 need(abi.schema==="heptakernel.apic-pit-reference-timespec64-source-abi.v1"&&abi.status==="SOURCE_CANDIDATE_NOT_COMPILED_OR_RUN","source-stage ABI");
 checkID(records.source.raw,abi.candidate,"ABI candidate");checkID(records.parent.raw,abi.parent,"ABI parent");
 checkID(records.provider.raw,abi.provider.whole_source,"ABI predicate source");
 same(abi.source_export.parameters,[["seconds_bits","u64"],["nanoseconds_bits","u64"],["poll_budget","u64"]],"source parameter ABI");
 need(abi.source_export.name==="native_pit_reference_timespec64"&&abi.source_export.result==="u64","source return ABI");
 same(abi.source_export.effects,["privilege","trap"],"source effect ABI");
 same(abi.admission.nanoseconds_bits_inclusive,[857372,50285706],"ABI exact duration range");
 same(abi.admission.poll_budget_inclusive,[1,1073741824],"ABI budget range");
 same(abi.conversion.accepted_count,[1024,60000],"ABI count range");
 need(abi.conversion.normalization_max_product_plus_round===plan.roundedMax.toString(),"ABI arithmetic bound");
 need(abi.hardware_boundary.tolerance_cycles===1024&&abi.hardware_boundary.ceil_quantization_does_not_prove_elapsed_time_lower_bound===true&&abi.hardware_boundary.poll_budget_is_iteration_count_not_nanoseconds===true,"hardware timing boundaries retained");
 need(abi.hardware_boundary.hardware_failures_may_follow_device_writes===true&&abi.hardware_boundary.whole_old_path_zero_write_on_error_not_claimed===true,"no new rollback or global zero-write claim");
 need(abi.hardware_boundary.not_nanosleep_syscall===true&&abi.hardware_boundary.not_wall_or_monotonic_clocksource===true,"scope of this bounded reference interface");
 need(abi.delegate.complete_u64_return_passthrough===true&&abi.delegate.stop_failure_takes_priority_over_poll_status===true,"delegation retains normal status flow");
 return {primary:{Linux_commit:"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",time64:identity(records.linux_time64.raw),timex:identity(records.linux_timex.raw),vdso:identity(records.linux_vdso.raw)},fixed_valid_predicate_text_equal:true,frequency:frequency.toString(),unit:unit.toString(),ABI:identity(records.abi.raw),old_latch_tolerance_cycles:1024,elapsed_timing_proven:false,nanosleep_or_clocksource_proven:false};
}
function planCount(n,p){return (n*p.frequency+p.round)/p.denominator;}
function independentCount(n){const product=n*1193182n,q=product/1000000000n,r=product%1000000000n;return q+(r===0n?0n:1n);}
function planAdmission(s,n,b,p){
 need(s>=0n&&s<=U64&&n>=0n&&n<=U64&&b>=0n&&b<=U64,"u64 data inputs");
 if(!(s<p.sign&&n<p.unit))return {delegate:false,status:6};
 if(!(s===p.zero&&b>=p.budgetMin&&b<=p.budgetMax))return {delegate:false,status:6};
 const k=planCount(n,p);
 if(!(k>=p.minCycles&&k<=p.maxCycles))return {delegate:false,status:6};
 return {delegate:true,count:k.toString(),budget:b.toString(),callee:"f11"};
}
function independentAdmission(s,n,b){
 const seconds=BigInt.asIntN(64,s);
 if(seconds<0n||n>=1000000000n||seconds!==0n||b===0n||b>1073741824n)return {delegate:false,status:6};
 const k=independentCount(n);
 return k<1024n||k>60000n?{delegate:false,status:6}:{delegate:true,count:k.toString(),budget:b.toString(),callee:"f11"};
}
function integerData(plan){
 const intervalDigest=crypto.createHash("sha256");let count=0,points=0,covered=0n,previous=null,first=null,last=null;
 for(let k=1024n;k<=60000n;k++){
  const lo=((k-1n)*1000000000n)/1193182n+1n,hi=(k*1000000000n)/1193182n;
  need(lo<=hi&&hi<1000000000n,"nonempty normalized count interval");
  if(previous!==null)need(lo===previous+1n,"adjacent intervals have no gap or overlap");
  if(first===null)first=lo;last=hi;previous=hi;
  need((lo-1n)*1193182n<=(k-1n)*1000000000n&&lo*1193182n>(k-1n)*1000000000n,"exact lower inequality boundary");
  need(hi*1193182n<=k*1000000000n&&(hi+1n)*1193182n>k*1000000000n,"exact upper inequality boundary");
  for(const n of [lo,(lo+hi)/2n,hi]){
   need(planCount(n,plan)===k&&independentCount(n)===k,"ceil vs independent quotient/remainder endpoint or midpoint");
   need(k<(1n<<16n),"every accepted count fits u16");
   points++;
  }
  intervalDigest.update(k.toString()+":"+lo.toString()+":"+hi.toString()+"\n");
  covered+=hi-lo+1n;count++;
 }
 need(count===58977&&points===176931&&first===857372n&&last===50285706n&&covered===49428335n,"complete accepted integer partition");
 const boundaries=[0n,first-1n,first,first+1n,last-1n,last,last+1n,999999999n];
 const boundaryRows=boundaries.map(n=>{const k=planCount(n,plan),expected=independentCount(n);need(k===expected,"boundary ceil equality");return {nanoseconds:n.toString(),cycles:k.toString(),accepted_count:k>=1024n&&k<=60000n};});
 need(planCount(first-1n,plan)===1023n&&planCount(last+1n,plan)===60001n,"neighbor count refusals");
 const seconds=[0n,1n,2n,9223372035n,9223372036n,(1n<<63n)-1n,1n<<63n,U64-1n,U64];
 const nanos=[0n,1n,857371n,857372n,857373n,1000000n,10000000n,50285705n,50285706n,50285707n,999999998n,999999999n,1000000000n,(1n<<63n)-1n,1n<<63n,U64-1n,U64];
 const budgets=[0n,1n,2n,1073741823n,1073741824n,1073741825n,(1n<<63n)-1n,1n<<63n,U64];
 const vectorDigest=crypto.createHash("sha256");let vectors=0,delegated=0;
 for(const s of seconds)for(const n of nanos)for(const b of budgets){
  const actual=planAdmission(s,n,b,plan),expected=independentAdmission(s,n,b);
  same(actual,expected,"independent abstract admission comparison");
  if(actual.delegate)delegated++;
  vectorDigest.update([s.toString(),n.toString(),b.toString(),JSON.stringify(actual)].join(":")+"\n");vectors++;
 }
 need(vectors===1377&&delegated===24,"finite admission vector accounting");
 return {model:"bounded scalar metadata formulas only; no HIA instruction evaluation and no delegated calls",interval_count:count,interval_endpoint_midpoint_comparisons:points,integer_nanoseconds_in_complete_accepted_partition:covered.toString(),first_nanosecond:first.toString(),last_nanosecond:last.toString(),all_intervals_adjacent:true,all_integer_inequality_endpoints_checked:true,interval_stream_sha256:intervalDigest.digest("hex"),boundaries:boundaryRows,arithmetic:{normalized_rounded_max:plan.roundedMax.toString(),less_than_2_pow_51:true,division_denominator_nonzero:true,accepted_narrowing_to_u16_exact:true},admission_vectors:vectors,admitted_vectors:delegated,seconds_vectors:seconds.map(String),nanoseconds_vectors:nanos.map(String),budget_vectors:budgets.map(String),admission_stream_sha256:vectorDigest.digest("hex"),all_independent_data_comparisons_equal:true};
}
function inheritanceBinding(records,self){
 const old=ascii(records.parser_ancestor.raw,"static parser ancestor"),now=ascii(self,"new static method");
 const before=old.slice(old.indexOf("function ids(s){"),old.indexOf("\nfunction renameText("));
 const io=old.slice(old.lastIndexOf("\nfunction stable(")+1,old.indexOf("\nfunction argumentsOf("));
 need(before.length===7710&&io.length===1762,"complete inherited definition segments");
 let expected=before;for(const [a,b] of PARSER_CHANGES)expected=replaceOne(expected,a,b,"parser division extension");
 need(now.split(expected).length===2&&now.split(io).length===2,"complete parser/IO source segments embedded");
 let reverse=expected;for(const [a,b] of [...PARSER_CHANGES].reverse())reverse=replaceOne(reverse,b,a,"parser inverse");
 need(reverse===before,"parser complete four-hunk inverse");
 return {ancestor:identity(records.parser_ancestor.raw),parser_before_bytes:before.length,parser_after_bytes:expected.length,parser_before_sha256:hash(Buffer.from(before)),parser_after_sha256:hash(Buffer.from(expected)),four_complete_reversible_changes:PARSER_CHANGES,IO_bytes:io.length,IO_sha256:hash(Buffer.from(io)),old_module_imported_or_invoked:false};
}
function refusalControls(records,rel){
 const rows=[];
 function refusal(label,fn){let error=null;try{fn();}catch(e){error=String(e.message);}need(error!==null,"must reject "+label);rows.push({label,status:"REFUSED",error});}
 function alteredWrapper(a,b){return parseFunction(replaceOne(rel.wrapperText||WRAPPER,a,b,"single wrapper mutation"));}
 function withWrapper(f){return {...rel,wrapper:f};}
 refusal("undefined SSA product operand",()=>typedGraph(alteredWrapper("int.mul.wrap(n_nanoseconds,cycles_per_second)","int.mul.wrap(missing_nanoseconds,cycles_per_second)"),rel.candidate));
 refusal("phi budget changes u64 to u32",()=>typedGraph(alteredWrapper("r_budget:u64","r_budget:u32"),rel.candidate));
 refusal("rounding down one numerator unit",()=>sourcePlan(withWrapper(alteredWrapper('round_up:u64 = const() {"value":999999999}','round_up:u64 = const() {"value":999999998}'))));
 refusal("zero divisor",()=>sourcePlan(withWrapper(alteredWrapper('nanoseconds_per_second:u64 = const() {"value":1000000000}','nanoseconds_per_second:u64 = const() {"value":0}'))));
 refusal("count upper limit widened",()=>sourcePlan(withWrapper(alteredWrapper('maximum_cycles:u64 = const() {"value":60000}','maximum_cycles:u64 = const() {"value":60001}'))));
 refusal("budget upper bound bypassed",()=>sourcePlan(withWrapper(alteredWrapper("bool.and(subsecond,budget_valid)","bool.and(subsecond,budget_nonzero)"))));
 refusal("checked division replaced with unrecognized operation",()=>typedGraph(alteredWrapper("int.div.checked(rounded,nanoseconds_per_second)","int.div.wrap(rounded,nanoseconds_per_second)"),rel.candidate));
 refusal("u64 literal exceeds width",()=>parseFunction(replaceOne(WRAPPER,'cycles_per_second:u64 = const() {"value":1193182}','cycles_per_second:u64 = const() {"value":18446744073709551616}',"out-of-width literal")));
 refusal("old stop call changed",()=>{
  const changed=replaceOne(ascii(records.source.raw,"parent mutation"),'  d:u64 = call() {"function":"f10"}','  d:u64 = call() {"function":"f8"}',"stop target mutation");
  sourceRelations({...records,source:{...records.source,raw:Buffer.from(changed)}});
 });
 return {controls:rows,all_refused:true,input_files_modified:false,HIA_device_or_target_execution:false};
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
 need(args.length===8,"four named arguments");
 const out={};for(let i=0;i<args.length;i+=2){need(["--manifest","--input-root","--output","--self-sha256"].includes(args[i])&&!Object.hasOwn(out,args[i]),"known unique argument");out[args[i]]=args[i+1];}
 need(/^[0-9a-f]{64}$/.test(out["--self-sha256"]),"fixed self SHA-256");
 return out;
}
export function main(args){
 const a=argumentsOf(args),root=a["--input-root"],output=a["--output"];
 need(root.startsWith("/")&&!root.endsWith("/"),"absolute ordinary input root");
 need(a["--manifest"]===root+"/static-inputs.json"&&output===root+"/data-01","fixed local names");
 ancestors(output+"/unused");
 const rootStat=fs.lstatSync(root);need(rootStat.isDirectory()&&!rootStat.isSymbolicLink(),"ordinary prepared root");
 need(!fs.existsSync(output),"fresh data output");
 const self=readWhole(fileURLToPath(import.meta.url));need(hash(self.raw)===a["--self-sha256"],"whole new method pin");
 const manifest=readWhole(a["--manifest"]);checkID(manifest.raw,MANIFEST,"fixed manifest");
 const spec=JSON.parse(manifest.raw.toString("utf8"));
 need(spec.schema==="heptakernel.pit-timespec64-static-inputs.v1","manifest schema");
 same(spec.inputs.map(x=>x.role),ROLES,"complete fixed role set");
 const records={},before=[self,manifest];let total=0;
 for(const row of spec.inputs){
  need(row.relative_path==="inputs/"+row.role+".data","fixed simple relative path");
  const r=readWhole(root+"/"+row.relative_path);checkID(r.raw,row,row.role);records[row.role]=r;before.push(r);total+=r.raw.length;
 }
 need(total===181749&&before.length===16,"whole fixed input aggregate");
 fs.mkdirSync(output,{mode:0o700});
 try {
  const rel=sourceRelations(records),plan=sourcePlan(rel);
  const primary=primaryAndABI(records,rel,plan);
  const data=integerData(plan);
  const inheritance=inheritanceBinding(records,self.raw);
  const refusals=refusalControls(records,rel);
  const after=before.map(x=>{const next=readWhole(x.path);need(next.raw.equals(x.raw),"whole postread "+x.path);same(next.receipt.stat,x.receipt.stat,"stable complete postread");return{before:x.receipt,after:next.receipt,whole_bytes_equal:true};});
  const report={
   schema:"heptakernel.pit-timespec64-source-static-result.v1",
   status:"STATIC_PIT_TIMESPEC_SOURCE_AND_INTEGER_DATA_PASS",
   scope:SCOPE,method:self.receipt,input_manifest:manifest.receipt,
   source:records.source.receipt,ABI:records.abi.receipt,
   source_relations:rel.receipt,typed_new_functions:rel.typed,
   first_device_call_boundary:{callee:"f11",block:"reference",new_rejection_blocks_have_no_device_access:true,whole_old_parent_bodies_only_inherited:true,old_failure_paths_may_have_device_writes:true},
   fixed_primary_and_ABI:primary,integer_data:data,
   inherited_static_source:inheritance,negative_controls:refusals,
   whole_inputs_after:after,
   qualification:{source_and_finite_integer_data:true,compiler:false,native:false,device:false,elapsed_time_minimum:false,nanosleep:false,clocksource:false,guest:false,full_Linux_acceptance:"HOLD"}
  };
  const saved=writeFresh(output+"/pit-timespec64-static.json",report);
  process.stdout.write(JSON.stringify({status:report.status,source:identity(records.source.raw),preserved_functions:12,new_typed_functions:2,count_intervals:data.interval_count,interval_data_points:data.interval_endpoint_midpoint_comparisons,admission_vectors:data.admission_vectors,refusals:refusals.controls.length,whole_postreads:after.length,result:saved})+"\n");
 }catch(error){
  const failure={schema:"heptakernel.pit-timespec64-source-static-failure.v1",status:"FAIL",error:String(error&&error.stack||error),scope:SCOPE,method:self.receipt,input_manifest:manifest.receipt};
  try{writeFresh(output+"/failure.json",failure);}catch(retention){process.stderr.write("failure retention: "+String(retention)+"\n");}
  throw error;
 }
}
if(process.argv[1]&&fileURLToPath(import.meta.url)===process.argv[1])main(process.argv.slice(2));
