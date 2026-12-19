// SPDX-License-Identifier: GPL-2.0-only
// Static source/data checks only. This file never evaluates HIA or enters target code.
import fs from "node:fs";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";

const FIXED = {
  source: {bytes:4494,sha256:"5a41c777c37b4f6cd58292ead0356f59c988bc529839d3fa4ea1627e4db9872c",git_blob:"c0abc1380724d87cc6c6b4b98a44be915d39d1a6"},
  time64: {bytes:4793,sha256:"4cc08243de589f85df68411aa998af561e77fb7c3ed024dfc2ed7738606ce1b1",git_blob:"9934331c7b86b7fb981c7aec0494ac2f5e72977e"},
  vdso: {bytes:426,sha256:"7bea2fb74771207f25d0d7659867388c65b74479e0aa7903c4ad0c7e8fac5834",git_blob:"b40cfa2aa33c8dea1aa431cdf7af97ab45b7f9fb"}
};
const HEADER = "hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf";
const NAMES = ["native_linux_timespec64_valid","native_linux_timespec64_valid_strict","native_linux_timespec64_valid_settod","native_linux_timespec64_to_ns_checked"];
const TYPES = new Set(["u8","u32","u64","usize","bool","mutbuf"]);
const WIDTH = {u8:8n,u32:32n,u64:64n,usize:64n};
const IDENT = /^[A-Za-z_][A-Za-z_0-9]*$/;
function need(ok, message) { if (!ok) throw new Error(message); }
function same(a,b,message) { need(JSON.stringify(a) === JSON.stringify(b),message); }
function hash(raw) { return crypto.createHash("sha256").update(raw).digest("hex"); }
function blob(raw) { return crypto.createHash("sha1").update(Buffer.from("blob "+raw.length+"\0")).update(raw).digest("hex"); }
function identity(raw) { return {bytes:raw.length,sha256:hash(raw),git_blob:blob(raw)}; }
function ascii(raw,label) {
  need(Buffer.isBuffer(raw),label+": buffer");
  need(raw.length <= 65536 && raw.length>0,label+": finite extent");
  need(raw.every(x=>x===10 || (x>=32 && x<=126) || x===9),label+": ASCII");
  need(raw[raw.length-1]===10,label+": final LF");
  return raw.toString("ascii");
}
function names(s) { const a=s===""?[]:s.split(","); need(a.every(x=>IDENT.test(x)),"identifier list"); return a; }
function params(s) {
  const a=s===""?[]:s.split(",").map(x=>{
    const m=/^([A-Za-z_][A-Za-z_0-9]*):(u8|u32|u64|usize|bool|mutbuf)$/.exec(x);
    need(m,"typed parameter"); return {name:m[1],type:m[2]};
  });
  need(new Set(a.map(x=>x.name)).size===a.length,"duplicate parameter");
  return a;
}
function parse(source) {
  const lines=ascii(source,"HIA").slice(0,-1).split("\n");
  need(lines.shift()===HEADER,"exact HIA profile");
  const ex=/^exports\(([^)]*)\)$/.exec(lines.shift()); need(ex,"exports");
  const exports=names(ex[1]); same(exports,NAMES,"export names/order");
  const functions=[]; let fn=null,block=null,ordinal=2;
  for (const line of lines) {
    ordinal++;
    if(line.startsWith("fn ")) {
      need(fn===null,"nested function");
      const m=/^fn ([A-Za-z_][A-Za-z_0-9]*)\(([^)]*)\) -> \((bool|u32)\) effects\(([^)]*)\) entry\(([A-Za-z_][A-Za-z_0-9]*)\)$/.exec(line);
      need(m,"function syntax at "+ordinal);
      fn={name:m[1],parameters:params(m[2]),result:m[3],effects:names(m[4]),entry:m[5],blocks:[]};
      functions.push(fn); block=null; continue;
    }
    if(line==="end") {
      need(fn && block && block.term,"function close");
      fn=null;block=null;continue;
    }
    if(line.startsWith("block ")) {
      need(fn && (!block || block.term),"block transition");
      const m=/^block ([A-Za-z_][A-Za-z_0-9]*)\(([^)]*)\)$/.exec(line);need(m,"block syntax");
      block={name:m[1],parameters:params(m[2]),ops:[],term:null};fn.blocks.push(block);continue;
    }
    need(fn && block && !block.term,"body after terminal/outside function at "+ordinal);
    let m=/^  ret\(([A-Za-z_][A-Za-z_0-9]*)\)$/.exec(line);
    if(m){block.term={kind:"ret",value:m[1]};continue;}
    m=/^  jump ([A-Za-z_][A-Za-z_0-9]*)\(([^)]*)\)$/.exec(line);
    if(m){block.term={kind:"jump",target:m[1],args:names(m[2])};continue;}
    m=/^  branch ([A-Za-z_][A-Za-z_0-9]*) ([A-Za-z_][A-Za-z_0-9]*)\(([^)]*)\) ([A-Za-z_][A-Za-z_0-9]*)\(([^)]*)\)$/.exec(line);
    if(m){block.term={kind:"branch",condition:m[1],yes:{target:m[2],args:names(m[3])},no:{target:m[4],args:names(m[5])}};continue;}
    m=/^  (?:(\w+):(u8|u32|u64|usize|bool)|(_)) = ([a-z][a-z0-9.]+)\(([^)]*)\)(.*)$/.exec(line);
    need(m,"closed instruction syntax at "+ordinal);
    const op={result:m[3]?"_":m[1],type:m[3]?null:m[2],opcode:m[4],args:names(m[5]),attribute:null};
    const attrs=m[6];
    if(op.opcode==="const") {
      const k=/^ \{"value":(0|[1-9][0-9]*)\}$/.exec(attrs);
      need(k && op.type in WIDTH,"exact decimal constant");
      const n=BigInt(k[1]);need(n<(1n<<WIDTH[op.type]),"constant range");
      op.attribute={value:k[1]}; // Deliberately decimal text; no JSON Number round trip.
    } else if(op.opcode==="int.cast") {
      need(attrs===' {"mode":"wrap"}',"wrap cast attribute");op.attribute={mode:"wrap"};
    } else need(attrs==="","unexpected attribute");
    block.ops.push(op);
  }
  need(fn===null && functions.length===4,"complete four functions");
  same(functions.map(x=>x.name),exports,"export definition correspondence");
  return {header:HEADER,exports,functions};
}
function edges(block) {
  if(block.term.kind==="jump")return [block.term];
  if(block.term.kind==="branch")return [block.term.yes,block.term.no];
  return [];
}
function typedGraph(program) {
  const reports=[];
  for(const fn of program.functions) {
    need(fn.blocks.length>0,"empty function");
    const map=new Map(fn.blocks.map(b=>[b.name,b]));
    need(map.size===fn.blocks.length && map.has(fn.entry),"block names");
    same(map.get(fn.entry).parameters,fn.parameters,"entry formal arguments");
    const allNames=new Set(),graph=[];
    let operations=0,stores=0,reads=0,checkedShifts=0;
    for(const b of fn.blocks) {
      const local=new Map();
      for(const p of b.parameters) { need(TYPES.has(p.type) && !allNames.has(p.name),"global SSA parameter");allNames.add(p.name);local.set(p.name,p.type); }
      const arg=(name)=>{need(local.has(name),"nonlocal SSA use "+fn.name+"."+b.name+"."+name);return local.get(name);};
      for(const op of b.ops) {
        operations++;
        const ats=op.args.map(arg),rt=op.type,k=op.opcode;
        if(k==="const")same(ats,[],"constant operands");
        else if(k==="buffer.len"){same(ats,["mutbuf"],"buffer length");need(rt==="usize","length result");}
        else if(k==="buffer.store"){same(ats,["mutbuf","usize","u8"],"byte store");need(op.result==="_" && rt===null,"store void");stores++;}
        else if(/^compare\.(lt|le|ge|eq)$/.test(k)){need(ats.length===2 && ats[0]===ats[1] && ats[0] in WIDTH && rt==="bool","integer comparison");}
        else if(k==="bool.and"){same(ats,["bool","bool"],"bool and");need(rt==="bool","bool result");}
        else if(["bit.and","int.mul.wrap","int.add.wrap","int.shr.checked"].includes(k)){same(ats,["u64","u64"],"u64 operation");need(rt==="u64","u64 result");if(k==="int.shr.checked")checkedShifts++;}
        else if(k==="int.cast"){need(ats.length===1 && ats[0] in WIDTH && rt in WIDTH,"integer cast");}
        else throw new Error("unsupported opcode "+k);
        if(op.result!=="_"){need(!allNames.has(op.result),"global SSA assignment");allNames.add(op.result);local.set(op.result,rt);}
      }
      if(b.term.kind==="ret")need(arg(b.term.value)===fn.result,"return type");
      if(b.term.kind==="branch")need(arg(b.term.condition)==="bool","branch condition");
      for(const e of edges(b)){
        need(map.has(e.target),"unknown destination");
        same(e.args.map(arg),map.get(e.target).parameters.map(p=>p.type),"edge parameter types");
        graph.push({from:b.name,to:e.target,args:e.args});
      }
    }
    const reach=new Set([fn.entry]);let change=true;
    while(change){change=false;for(const e of graph)if(reach.has(e.from)&&!reach.has(e.to)){reach.add(e.to);change=true;}}
    need(reach.size===fn.blocks.length,"unreachable block");
    const dom=new Map(fn.blocks.map(b=>[b.name,new Set(b.name===fn.entry?[b.name]:[...reach])]));
    change=true;let rounds=0;
    while(change){change=false;need(++rounds<=64,"dominator budget");
      for(const b of fn.blocks)if(b.name!==fn.entry){
        const pred=graph.filter(e=>e.to===b.name).map(e=>dom.get(e.from));need(pred.length>0,"missing predecessor");
        const next=new Set([...pred[0]].filter(x=>pred.every(p=>p.has(x))));next.add(b.name);
        if([...next].sort().join(",")!==[...dom.get(b.name)].sort().join(",")){dom.set(b.name,next);change=true;}
      }
    }
    const required=(stores || checkedShifts)?["write","trap"]:[];
    same(fn.effects,required,"exact declared effects");
    need(reads===0,"no data read operation");
    reports.push({name:fn.name,blocks:fn.blocks.length,operations,SSA_names:allNames.size,stores,checked_shifts:checkedShifts,edges:graph,dominators:Object.fromEntries([...dom].map(([k,v])=>[k,[...v].sort()]))});
  }
  return reports;
}

function operation(result,type,opcode,args=[],attribute=null){return {result,type,opcode,args,attribute};}
const constant=(r,t,value)=>operation(r,t,"const",[],{value:String(value)});
const cast=(r,t,a)=>operation(r,t,"int.cast",[a],{mode:"wrap"});
const jump=(target,args=[])=>({kind:"jump",target,args});
const branch=(condition,yes,yargs,no,nargs=[])=>({kind:"branch",condition,yes:{target:yes,args:yargs},no:{target:no,args:nargs}});
function expectBlock(fn,name,parameters,ops,term){
  const got=fn.blocks.find(b=>b.name===name);
  same(got,{name,parameters:params(parameters),ops,term},"complete block relation "+fn.name+"."+name);
}
function scalarRelations(program) {
  for(let i=0;i<3;i++) {
    const f=program.functions[i],limit=i===0?"9223372036854775808":i===1?"9223372036":"8277292036";
    same(f.parameters,params("seconds_bits:u64,nanoseconds_bits:u64"),"predicate parameters");
    need(f.blocks.length===1 && f.result==="bool" && f.entry==="start","predicate shape");
    const limname=i===0?"sign_limit":"seconds_limit",secname=i===0?"seconds_nonnegative":"seconds_valid";
    expectBlock(f,"start","seconds_bits:u64,nanoseconds_bits:u64",[
      constant(limname,"u64",limit),constant("unit","u64","1000000000"),
      operation(secname,"bool","compare.lt",["seconds_bits",limname]),
      operation("nanoseconds_valid","bool","compare.lt",["nanoseconds_bits","unit"]),
      operation("valid","bool","bool.and",[secname,"nanoseconds_valid"])
    ],{kind:"ret",value:"valid"});
  }
}
function conversionRelations(program,graphs) {
  const f=program.functions[3],g=graphs[3],o=operation;
  same(f.parameters,params("output:mutbuf,seconds_bits:u64,nanoseconds_bits:u64"),"conversion parameters");
  same(f.blocks.map(b=>b.name),["shape","normalized","sign","positive","negative","saturate_high","saturate_low","combine","output_start","output_byte","success","short_view","invalid_nanoseconds"],"all conversion blocks");
  need(f.entry==="shape" && f.result==="u32","conversion signature");
  expectBlock(f,"shape","output:mutbuf,seconds_bits:u64,nanoseconds_bits:u64",[
    o("output_size","usize","buffer.len",["output"]),constant("required","usize","8"),
    o("enough","bool","compare.ge",["output_size","required"])
  ],branch("enough","normalized",["output","seconds_bits","nanoseconds_bits"],"short_view"));
  expectBlock(f,"normalized","n_output:mutbuf,n_seconds:u64,n_nanoseconds:u64",[
    constant("nanoseconds_limit","u64","1000000000"),
    o("nanoseconds_valid","bool","compare.lt",["n_nanoseconds","nanoseconds_limit"])
  ],branch("nanoseconds_valid","sign",["n_output","n_seconds","n_nanoseconds"],"invalid_nanoseconds"));
  expectBlock(f,"sign","s_output:mutbuf,s_seconds:u64,s_nanoseconds:u64",[
    constant("sign_mask","u64","9223372036854775808"),constant("zero","u64","0"),
    o("sign_bit","u64","bit.and",["s_seconds","sign_mask"]),o("nonnegative","bool","compare.eq",["sign_bit","zero"])
  ],branch("nonnegative","positive",["s_output","s_seconds","s_nanoseconds"],"negative",["s_output","s_seconds","s_nanoseconds"]));
  expectBlock(f,"positive","p_output:mutbuf,p_seconds:u64,p_nanoseconds:u64",[
    constant("positive_limit","u64","9223372036"),o("too_high","bool","compare.ge",["p_seconds","positive_limit"])
  ],branch("too_high","saturate_high",["p_output"],"combine",["p_output","p_seconds","p_nanoseconds"]));
  expectBlock(f,"negative","m_output:mutbuf,m_seconds:u64,m_nanoseconds:u64",[
    constant("negative_limit_bits","u64","18446744064486179580"),o("too_low","bool","compare.le",["m_seconds","negative_limit_bits"])
  ],branch("too_low","saturate_low",["m_output"],"combine",["m_output","m_seconds","m_nanoseconds"]));
  expectBlock(f,"saturate_high","h_output:mutbuf",[constant("maximum_bits","u64","9223372036854775807")],jump("output_start",["h_output","maximum_bits"]));
  expectBlock(f,"saturate_low","l_output:mutbuf",[constant("minimum_bits","u64","9223372036854775808")],jump("output_start",["l_output","minimum_bits"]));
  expectBlock(f,"combine","c_output:mutbuf,c_seconds:u64,c_nanoseconds:u64",[
    constant("units","u64","1000000000"),o("seconds_scaled","u64","int.mul.wrap",["c_seconds","units"]),
    o("combined_bits","u64","int.add.wrap",["seconds_scaled","c_nanoseconds"])
  ],jump("output_start",["c_output","combined_bits"]));
  expectBlock(f,"output_start","o_output:mutbuf,o_bits:u64",[constant("first","u64","0")],jump("output_byte",["o_output","o_bits","first"]));
  expectBlock(f,"output_byte","w_output:mutbuf,w_bits:u64,w_at:u64",[
    constant("eight","u64","8"),constant("one","u64","1"),cast("index","usize","w_at"),cast("value","u8","w_bits"),
    o("_",null,"buffer.store",["w_output","index","value"]),o("next_bits","u64","int.shr.checked",["w_bits","eight"]),
    o("next_at","u64","int.add.wrap",["w_at","one"]),o("more","bool","compare.lt",["next_at","eight"])
  ],branch("more","output_byte",["w_output","next_bits","next_at"],"success"));
  expectBlock(f,"success","",[constant("result","u32","0")],{kind:"ret",value:"result"});
  expectBlock(f,"short_view","",[constant("short_status","u32","2")],{kind:"ret",value:"short_status"});
  expectBlock(f,"invalid_nanoseconds","",[constant("invalid_status","u32","1")],{kind:"ret",value:"invalid_status"});
  need(g.stores===1 && g.checked_shifts===1,"single static write/shift site");
  for(const name of ["shape","normalized","sign","output_start"])need(g.dominators.output_byte.includes(name),"write dominance "+name);
  const predecessors=g.edges.filter(e=>e.to==="output_byte");
  same(predecessors,[{from:"output_start",to:"output_byte",args:["o_output","o_bits","first"]},{from:"output_byte",to:"output_byte",args:["w_output","next_bits","next_at"]}],"loop's only incoming edges");
  need(!g.edges.some(e=>e.from==="short_view"||e.from==="invalid_nanoseconds"),"reject leaves do not reach write");
}
function cBody(source,name) {
  const m=new RegExp("\\b"+name+"\\([^{}]*\\)\\s*\\{").exec(source);
  need(m,"upstream function "+name);
  const at=m.index+m[0].length;let depth=1,end=at;
  while(end<source.length && depth){if(source[end]==="{")depth++;if(source[end]==="}")depth--;end++;}
  need(depth===0,"upstream function closure");
  return source.slice(at,end-1).replace(/\/\*[\s\S]*?\*\//g,"").replace(/\s+/g,"");
}
function upstreamRelations(time64,vdso) {
  const h=ascii(time64,"time64"),v=ascii(vdso,"vdso");
  need(/^#define NSEC_PER_SEC\s+1000000000L$/m.test(v),"upstream NSEC_PER_SEC");
  for(const line of [
    "#define KTIME_MAX ((s64)~((u64)1 << 63))",
    "#define KTIME_MIN (-KTIME_MAX - 1)",
    "#define KTIME_SEC_MAX (KTIME_MAX / NSEC_PER_SEC)",
    "#define KTIME_SEC_MIN (KTIME_MIN / NSEC_PER_SEC)",
    "#define TIME_UPTIME_SEC_MAX (30LL * 365 * 24 *3600)",
    "#define TIME_SETTOD_SEC_MAX (KTIME_SEC_MAX - TIME_UPTIME_SEC_MAX)"
  ])need(h.split("\n").some(x=>x.replace(/\s+/g,"").trim()===line.replace(/\s+/g,"")),"upstream macro "+line);
  same(cBody(h,"timespec64_valid"),"if(ts->tv_sec<0)returnfalse;if((unsignedlong)ts->tv_nsec>=NSEC_PER_SEC)returnfalse;returntrue;","valid upstream body");
  same(cBody(h,"timespec64_valid_strict"),"if(!timespec64_valid(ts))returnfalse;if((unsignedlonglong)ts->tv_sec>=KTIME_SEC_MAX)returnfalse;returntrue;","strict upstream body");
  same(cBody(h,"timespec64_valid_settod"),"if(!timespec64_valid(ts))returnfalse;if((unsignedlonglong)ts->tv_sec>=TIME_SETTOD_SEC_MAX)returnfalse;returntrue;","settod upstream body");
  same(cBody(h,"timespec64_to_ns"),"if(ts->tv_sec>=KTIME_SEC_MAX)returnKTIME_MAX;if(ts->tv_sec<=KTIME_SEC_MIN)returnKTIME_MIN;return((s64)ts->tv_sec*NSEC_PER_SEC)+ts->tv_nsec;","to_ns upstream body");
  need(/typedef __s64 time64_t;/.test(h)&&/time64_t\s+tv_sec;/.test(h)&&/long\s+tv_nsec;/.test(h),"signed seconds and long nanoseconds");
  return {commit:"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",profile:"LP64: long, time64_t and u64 have 64 bits",functions:["timespec64_valid","timespec64_valid_strict","timespec64_valid_settod","timespec64_to_ns"],full_headers_verified:true};
}
function integerArgument() {
  const U=1n<<64n,H=1n<<63n,N=1000000000n,MAX=H-1n,MIN=-H,KMAX=MAX/N,KMIN=MIN/N,UPTIME=30n*365n*24n*3600n,SETTOD=KMAX-UPTIME;
  need(KMAX===9223372036n&&KMIN===-9223372036n,"C truncation toward zero thresholds");
  need(SETTOD===8277292036n && U+KMIN===18446744064486179580n,"thresholds");
  need(0n<SETTOD&&SETTOD<KMAX&&KMAX<H,"predicate nesting");
  const secMin=KMIN+1n,secMax=KMAX-1n,productMin=secMin*N,productMax=secMax*N,sumMin=productMin,sumMax=productMax+N-1n;
  need(MIN<=productMin&&productMax<=MAX&&MIN<=sumMin&&sumMax<=MAX,"all nonsaturated normalized arithmetic fits s64");
  need(8n<64n&&7n<8n&&8n<(1n<<64n),"loop and checked shift bounds");
  return {
    constants:{U64_MODULUS:U.toString(),SIGN_BIT:H.toString(),NSEC_PER_SEC:N.toString(),KTIME_MAX:MAX.toString(),KTIME_MIN:MIN.toString(),KTIME_SEC_MAX:KMAX.toString(),KTIME_SEC_MIN:KMIN.toString(),TIME_UPTIME_SEC_MAX:UPTIME.toString(),TIME_SETTOD_SEC_MAX:SETTOD.toString(),negative_limit_bits:(U+KMIN).toString()},
    predicate_proof:[
      "For every u64 seconds_bits s, signed64(s)>=0 iff s<2^63.",
      "On LP64, casting signed tv_nsec to unsigned long preserves its complete 64-bit pattern. The source n<10^9 therefore rejects all negative tv_nsec and every n>=10^9.",
      "Since 0<TIME_SETTOD_SEC_MAX<KTIME_SEC_MAX<2^63, each strict scalar second bound entails the nonnegative test from timespec64_valid. Both exports retain the independent nanosecond test.",
      "All upper comparisons are strict: equality to either second limit is invalid."
    ],
    conversion_proof:[
      "The added wrapper checks output length before nanoseconds; length<8 returns2 and performs no data access/store. With a well-formed view, length>=8 and n>=10^9 returns1 and performs no data store.",
      "Conversion accepts signed negative seconds. It does not call or require any of the three validity predicates.",
      "In the nonnegative half [0,2^63-1], unsigned s>=KMAX exactly matches signed sec>=KTIME_SEC_MAX.",
      "In the negative half [2^63,2^64-1], signed sec=s-2^64. Unsigned s<=2^64+KMIN exactly matches signed sec<=KTIME_SEC_MIN.",
      "The high/low saturation results follow Linux's seconds-only boundary, after this adapter's nanosecond validation. This is not clamp(sec*10^9+n) at the two second endpoints.",
      "In the remaining branches, sec is in [KMIN+1,KMAX-1] and n in [0,10^9-1]. The product and sum intervals below lie in signed64 range, so modulo-u64 multiply/add yields precisely the signed result bit pattern, without depending on C signed-overflow behavior.",
      "No equivalence is claimed for malformed nanoseconds accepted by a raw C call, ILP32 long, or a C pointer ABI."
    ],
    nonsaturated_ranges:{seconds:[secMin.toString(),secMax.toString()],nanoseconds:["0",(N-1n).toString()],product:[productMin.toString(),productMax.toString()],sum:[sumMin.toString(),sumMax.toString()]},
    store_induction:{
      initial:"w_at=0, w_bits=the complete result bit pattern",
      invariant:"At loop entry k in [0,7], w_at=k and w_bits=floor(result_bits/256^k); exactly output[0..k) has been written.",
      step:"u8 wrap emits floor(result_bits/256^k) mod256 at index k; the checked logical right shift by8 and increment preserve the invariant.",
      exit:"next_at=8 terminates after exactly8 stores. The only entry and backedge are checked; all other backing bytes stay untouched.",
      store_offsets:[0,1,2,3,4,5,6,7],shifts:"Only constant8, strictly below64.",casts:"index0..7 is representable in LP64 usize; output bytes use modulo256.",
      view_precondition:"A valid borrowed mutable view with extent equal to its actual exclusive writable allocation; this source check does not establish physical mapping or pointer validity."
    }
  };
}
function structure(source) { const program=parse(source),graph=typedGraph(program);scalarRelations(program);conversionRelations(program,graph);return {program,graph}; }

function refusalControls(source) {
  const original=source.toString("ascii");
  const changes=[
    ["out_of_range_decimal",'negative_limit_bits:u64 = const() {"value":18446744064486179580}','negative_limit_bits:u64 = const() {"value":18446744073709551616}'],
    ["nonlocal_store_value","buffer.store(w_output,index,value)","buffer.store(w_output,index,missing_value)"],
    ["wrong_store_index_type","index:usize = int.cast(w_at)","index:u64 = int.cast(w_at)"],
    ["inclusive_nanosecond_limit","nanoseconds_valid:bool = compare.lt(n_nanoseconds,nanoseconds_limit)","nanoseconds_valid:bool = compare.le(n_nanoseconds,nanoseconds_limit)"],
    ["reversed_negative_saturation","too_low:bool = compare.le(m_seconds,negative_limit_bits)","too_low:bool = compare.ge(m_seconds,negative_limit_bits)"],
    ["nine_byte_loop",'eight:u64 = const() {"value":8}','eight:u64 = const() {"value":9}']
  ];
  return changes.map(([name,before,after])=>{
    need(original.split(before).length===2,"negative control exact occurrence "+name);
    let message=null;try{structure(Buffer.from(original.replace(before,after),"ascii"));}catch(e){message=String(e.message);}
    need(message!==null,"mutation accepted "+name);
    return {name,rejected:true,message,scope:"New in-memory text/AST refusal only, no HIA execution."};
  });
}
export function checkTimespec64Source(source,time64,vdso) {
  for(const [role,raw] of Object.entries({source,time64,vdso})) {
    const got=identity(raw),want=FIXED[role];
    for(const k of Object.keys(want))need(got[k]===want[k],"whole fixed "+role+" "+k);
  }
  const {program,graph}=structure(source);
  const upstream=upstreamRelations(time64,vdso),integers=integerArgument(),refusals=refusalControls(source);
  return {
    schema:"heptakernel.linux-timespec64-checked-source-static.v1",
    status:"SOURCE_STATIC_CONTRACT_CHECKED_NOT_COMPILED",
    inputs:{source:identity(source),time64:identity(time64),vdso:identity(vdso)},
    upstream,
    complete_structure:{functions:program.functions.length,exports:program.exports,imports:0,private_functions:0,blocks:graph.reduce((a,g)=>a+g.blocks,0),operations:graph.reduce((a,g)=>a+g.operations,0),edges:graph.reduce((a,g)=>a+g.edges.length,0),store_sites:graph.reduce((a,g)=>a+g.stores,0),checked_shift_sites:graph.reduce((a,g)=>a+g.checked_shifts,0),function_graphs:graph,all_lines_parsed:true,all_blocks_reachable:true,all_SSA_uses_local_and_typed:true,all_edge_arguments_typed:true,complete_block_relations_checked:true},
    exact_integer_argument:integers,metadata_refusals:refusals,
    expected_ordinary_ABI:{records:4,bytes:1312,imports:0,external_call_records:0,exports:[
      {name:NAMES[0],parameters:[1,1],result:5,effects:0,contract:1},
      {name:NAMES[1],parameters:[1,1],result:5,effects:0,contract:1},
      {name:NAMES[2],parameters:[1,1],result:5,effects:0,contract:1},
      {name:NAMES[3],parameters:[7,1,1],result:3,effects:12,contract:1}
    ],observed_compiler_metadata:false},
    qualification:{HIA_evaluation:false,compiler_calls:0,target_calls:0,native_calls:0,guest_calls:0,old_method_calls:0,whole_machine_semantics:false,syscall_integration:false,full_time_subsystem:false,whole_system_gates_closed:0,existing_catalog_modified:false}
  };
}
function stableStat(s) {
  return Object.fromEntries(["dev","ino","nlink","mode","size","mtimeNs","ctimeNs"].map(k=>[k,s[k].toString()]));
}
function checkedAncestors(path) {
  need(path.startsWith("/")&&!path.includes("\0"),"absolute input/output path");
  const parts=path.split("/").filter(Boolean);let current="";
  for(const part of parts.slice(0,-1)){need(part!=="."&&part!=="..","no dot path");current+="/"+part;const st=fs.lstatSync(current);need(st.isDirectory()&&!st.isSymbolicLink(),"ordinary parent directory");}
  need(parts.length>0 && ![".",".."].includes(parts.at(-1)),"ordinary leaf");
}
function readWhole(path) {
  checkedAncestors(path);
  const st=fs.lstatSync(path,{bigint:true});
  need(st.isFile()&&!st.isSymbolicLink()&&st.nlink===1n&&st.size<=262144n&&(st.mode&0o777n)===0o600n,"bounded 0600 regular input "+path);
  const fd=fs.openSync(path,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);
  try {
    same(stableStat(st),stableStat(fs.fstatSync(fd,{bigint:true})),"opened exact input");
    const raw=fs.readFileSync(fd);
    same(stableStat(st),stableStat(fs.fstatSync(fd,{bigint:true})),"descriptor stable read");
    same(stableStat(st),stableStat(fs.lstatSync(path,{bigint:true})),"path stable read");
    need(raw.length===Number(st.size),"whole input length");
    return {path,raw,receipt:{path,...identity(raw),stat:stableStat(st)}};
  } finally {fs.closeSync(fd);}
}
function writeFresh(path,value) {
  const raw=Buffer.from(JSON.stringify(value,null,2)+"\n","utf8");
  need(raw.length<=262144,"bounded report");
  const fd=fs.openSync(path,fs.constants.O_WRONLY|fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_NOFOLLOW,0o600);
  try {fs.writeFileSync(fd,raw);fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
  const got=readWhole(path);need(got.raw.equals(raw),"report whole readback");return got.receipt;
}
function parseArgs(args) {
  const names=["--source","--time64","--vdso","--output","--self-sha256"],out={};
  need(args.length===10,"exact CLI arity");
  for(let i=0;i<args.length;i+=2){need(names.includes(args[i])&&!(args[i] in out),"unique allowed CLI flag");out[args[i]]=args[i+1];}
  need(/^[0-9a-f]{64}$/.test(out["--self-sha256"]),"self SHA256");return out;
}
export function main(args=process.argv.slice(2)) {
  let output=null,made=false;
  try {
    const opts=parseArgs(args),self=readWhole(fileURLToPath(import.meta.url));
    need(hash(self.raw)===opts["--self-sha256"],"complete method identity");
    const input=Object.fromEntries(["source","time64","vdso"].map(role=>[role,readWhole(opts["--"+role])]));
    const paths=[self.path,...Object.values(input).map(x=>x.path),opts["--output"]];
    need(new Set(paths).size===paths.length,"distinct files and output");
    output=opts["--output"];checkedAncestors(output);
    need(!fs.existsSync(output),"new output only");
    fs.mkdirSync(output,{mode:0o700});made=true;
    const report=checkTimespec64Source(input.source.raw,input.time64.raw,input.vdso.raw);
    const all={method:self,...input},reread=[];
    for(const [role,first] of Object.entries(all)) {
      const again=readWhole(first.path);
      need(first.raw.equals(again.raw),"whole postread "+role);
      same(first.receipt.stat,again.receipt.stat,"stable postread stat "+role);
      reread.push({role,before:first.receipt,after:again.receipt,equal:true});
    }
    report.method=self.receipt;report.whole_four_postreads=reread;
    const saved=writeFresh(output+"/static-report.json",report);
    process.stdout.write(JSON.stringify({status:report.status,functions:4,blocks:report.complete_structure.blocks,operations:report.complete_structure.operations,edges:report.complete_structure.edges,refusals:report.metadata_refusals.length,report:saved,whole_four_postreads_equal:true,HIA_evaluations:0,compiler_calls:0,target_calls:0})+"\n");
  } catch(e) {
    if(made)try{writeFresh(output+"/failure.json",{schema:"heptakernel.linux-timespec64-checked-source-static-failure.v1",status:"FAILED",error:String(e.stack||e),author_HIA_compiler_target_calls:0});}catch(inner){process.stderr.write("failure retention: "+String(inner)+"\n");}
    process.stderr.write(String(e.stack||e)+"\n");process.exitCode=1;
  }
}
if(process.argv[1] && fileURLToPath(import.meta.url)===process.argv[1]) main();
