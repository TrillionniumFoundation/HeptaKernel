"use strict";
// Pure source/data relations. No I/O, compiler, native or HIA entry.

function utf8(s){const a=[];for(const c of s){const n=c.codePointAt(0);if(n<128)a.push(n);else if(n<2048)a.push(192|(n>>6),128|(n&63));else if(n<65536)a.push(224|(n>>12),128|((n>>6)&63),128|(n&63));else a.push(240|(n>>18),128|((n>>12)&63),128|((n>>6)&63),128|(n&63));}return a;}
function padded(a){const b=a.slice(),n=a.length*8;b.push(128);while(b.length%64!==56)b.push(0);for(let k=7;k>=0;k--)b.push(Math.floor(n/2**(8*k))&255);return b;}
function hex(a){return a.map(v=>(v>>>0).toString(16).padStart(8,"0")).join("");}
function sha1(a){const b=padded(a),h=[0x67452301,0xefcdab89,0x98badcfe,0x10325476,0xc3d2e1f0],rol=(v,n)=>(v<<n)|(v>>>(32-n));for(let at=0;at<b.length;at+=64){const w=[];for(let i=0;i<16;i++)w[i]=(b[at+i*4]<<24)|(b[at+i*4+1]<<16)|(b[at+i*4+2]<<8)|b[at+i*4+3];for(let i=16;i<80;i++)w[i]=rol(w[i-3]^w[i-8]^w[i-14]^w[i-16],1);let [A,B,C,D,E]=h;for(let i=0;i<80;i++){const f=i<20?(B&C)|(~B&D):i<40?B^C^D:i<60?(B&C)|(B&D)|(C&D):B^C^D;const k=i<20?0x5a827999:i<40?0x6ed9eba1:i<60?0x8f1bbcdc:0xca62c1d6;const t=(rol(A,5)+f+E+k+w[i])|0;E=D;D=C;C=rol(B,30);B=A;A=t;}for(const [i,v]of [A,B,C,D,E].entries())h[i]=(h[i]+v)|0;}return hex(h);}
function sha256(a){const K=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2],b=padded(a),h=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19],rr=(x,n)=>(x>>>n)|(x<<(32-n));for(let at=0;at<b.length;at+=64){const w=[];for(let i=0;i<16;i++)w[i]=(b[at+i*4]<<24)|(b[at+i*4+1]<<16)|(b[at+i*4+2]<<8)|b[at+i*4+3];for(let i=16;i<64;i++){const s0=rr(w[i-15],7)^rr(w[i-15],18)^(w[i-15]>>>3),s1=rr(w[i-2],17)^rr(w[i-2],19)^(w[i-2]>>>10);w[i]=(w[i-16]+s0+w[i-7]+s1)|0;}let[A,B,C,D,E,F,G,H]=h;for(let i=0;i<64;i++){const S1=rr(E,6)^rr(E,11)^rr(E,25),ch=(E&F)^(~E&G),t1=(H+S1+ch+K[i]+w[i])|0,S0=rr(A,2)^rr(A,13)^rr(A,22),maj=(A&B)^(A&C)^(B&C),t2=(S0+maj)|0;H=G;G=F;F=E;E=(D+t1)|0;D=C;C=B;B=A;A=(t1+t2)|0;}for(const[i,v]of[A,B,C,D,E,F,G,H].entries())h[i]=(h[i]+v)|0;}return hex(h);}
function identity(s){const b=utf8(s);return {bytes:b.length,sha256:sha256(b),git_blob:sha1(utf8("blob "+b.length+"\0").concat(b))};}

const TARGET="native_disk_init_brk_mlock_syscall";
const EXTRACT=["mw_cfg_start","mw_cfg_transport","bm_cfg_start","bm_cfg_configuration","bm_cfg_state","bm_cfg_table","bm_cfg_phase","bm_cfg_number","bm_cfg_plan","bm_cfg_byte_done","bm_cfg_epoch","bm_cfg_prepare","bm_cfg_proposal","bm_cfg_count","bm_cfg_packet","bm_cfg_publish","bm_cfg_commit","bm_cfg_internal","bm_cfg_nomem","bm_cfg_overflow","bm_growth_select","bm_mlock_refused"];
function need(x,s){if(!x)throw Error(s);}
function pairs(s){return s?s.split(",").map(x=>{const a=x.split(":");need(a.length===2,"pair");return {name:a[0],type:a[1]};}):[];}
function fnmap(s){const ms=[...s.matchAll(/^fn (\w+)\([^\n]*\n[\s\S]*?^end\n/gm)];need(ms.length>0,"functions");return Object.fromEntries(ms.map(m=>[m[1],m[0]]));}
function parseTerm(s){let m;if(m=/^  jump (\w+)\(([^)]*)\)$/.exec(s))return {kind:"jump",edges:[{name:m[1],args:m[2]?m[2].split(","):[]}]};if(m=/^  branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)$/.exec(s))return {kind:"branch",condition:m[1],edges:[{name:m[2],args:m[3]?m[3].split(","):[]},{name:m[4],args:m[5]?m[5].split(","):[]}]};if(m=/^  ret\((\w+)\)$/.exec(s))return {kind:"ret",value:m[1],edges:[]};throw Error("terminator");}
function termText(t){if(t.kind==="ret")return "  ret("+t.value+")";const es=t.edges.map(e=>e.name+"("+e.args.join(",")+")");return t.kind==="jump"?"  jump "+es[0]:"  branch "+t.condition+" "+es.join(" ");}
function blocks(f){const header=f.slice(0,f.indexOf("\n"));const rest=f.slice(f.indexOf("\n")+1,-4);const positions=[...rest.matchAll(/^block /gm)].map(m=>m.index);need(positions.length>0&&positions[0]===0,"block positions");const ms=positions.map((at,i)=>rest.slice(at,positions[i+1]??rest.length));need(ms.join("")===rest,"block completeness");return {header,rows:ms.map(t=>{const ls=t.trimEnd().split("\n"),m=/^block (\w+)\(([^)]*)\)$/.exec(ls[0]);need(m,"block header");return {name:m[1],params:pairs(m[2]),body:ls.slice(1,-1),term:parseTerm(ls.at(-1))};})};}
function bodyDefs(b){return b.flatMap(l=>{const m=/^  (\w+):(\w+) = /.exec(l);return m?[{name:m[1],type:m[2]}]:[]});}
function sigs(s){const a={};for(const l of s.split("\n")){const m=/^(fn|import) (\w+)\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\)/.exec(l);if(m)a[m[2]]={params:m[1]==="fn"?pairs(m[3]).map(p=>p.type):(m[3]?m[3].split(","):[]),result:m[4],effects:m[5]?m[5].split(","):[]};}return a;}
function identifiers(s,names){return (s.match(/\b[A-Za-z_]\w*\b/g)??[]).filter(v=>names.has(v));}
function renderFunction(header,rows){return header+"\n"+rows.map(b=>"block "+b.name+"("+b.params.map(p=>p.name+":"+p.type).join(",")+")\n"+b.body.join("\n")+(b.body.length?"\n":"")+termText(b.term)+"\n").join("")+"end\n";}
function inferEffects(body,signatures){const set=new Set();for(const l of body){const m=/ = ([a-z][a-z0-9_.]*)\(([^)]*)\)(?: (\{.*\}))?$/.exec(l);need(m,"instruction");const op=m[1];if(op==="call"){const q=JSON.parse(m[3]);need(signatures[q.function],"call signature");for(const e of signatures[q.function].effects)set.add(e);}else if(op.startsWith("borrow.")){set.add("read");set.add("trap");}else if(op==="buffer.len")set.add("read");else if(op.endsWith(".checked"))set.add("trap");else need(["const","loan.end","select","bool.and","bool.or"].includes(op)||op.startsWith("compare.")||op.endsWith(".wrap"),"effect op");}return ["privilege","read","write","trap"].filter(x=>set.has(x));}
function transform(base){
 need(base.endsWith("\n")&&base.split("\n").slice(0,-1).every(x=>x.trim()),"canonical");
 const fm=fnmap(base);need(Object.keys(fm).length===92,"92 original functions");
 const original=fm[TARGET],parsed=blocks(original),rows=parsed.rows,bm=Object.fromEntries(rows.map(b=>[b.name,b]));
 need(rows.length===45,"45 original blocks");
 const defs=rows.flatMap(b=>b.params.concat(bodyDefs(b.body))),names=new Set(defs.map(x=>x.name));
 need(names.size===defs.length&&defs.length===486,"486 unique original SSA");
 const keep={};for(const b of rows){const used=new Set(b.body.flatMap(l=>identifiers(l,names)));if(b.term.condition)used.add(b.term.condition);if(b.term.value)used.add(b.term.value);keep[b.name]=new Set(b.params.filter(p=>used.has(p.name)).map(p=>p.name));}
 let changed=true;while(changed){changed=false;for(const b of rows)for(const e of b.term.edges){const d=bm[e.name];need(d&&e.args.length===d.params.length,"edge");for(let i=0;i<e.args.length;i++)if(keep[d.name].has(d.params[i].name)&&b.params.some(p=>p.name===e.args[i])&&!keep[b.name].has(e.args[i])){keep[b.name].add(e.args[i]);changed=true;}}}
 const dead=[];for(const b of rows)for(const p of b.params)if(!keep[b.name].has(p.name)){const uses=b.term.edges.flatMap(e=>e.args.flatMap((arg,i)=>arg===p.name?[{target_block:e.name,target_parameter:bm[e.name].params[i].name,target_parameter_dead:!keep[e.name].has(bm[e.name].params[i].name)}]:[]));need(uses.every(x=>x.target_parameter_dead),"dead only forwarded");dead.push({block:b.name,name:p.name,type:p.type,direct_body_use:false,condition_or_return_use:false,forwarding_uses:uses});}
 need(dead.length===51,"51 dead parameters");
 const out=rows.map(b=>({name:b.name,params:b.params.filter(p=>keep[b.name].has(p.name)),body:b.body.slice(),term:{...b.term,edges:b.term.edges.map(e=>({name:e.name,args:e.args.filter((arg,i)=>keep[e.name].has(bm[e.name].params[i].name))}))}}));
 const signatures=sigs(base),helpers=[],extractions=[];
 for(const name of EXTRACT){
  const old=bm[name],row=out.find(x=>x.name===name),ds=bodyDefs(old.body),used=new Set(old.body.flatMap(l=>identifiers(l,names)));
  const liveout=new Set([old.term.condition,old.term.value,...old.term.edges.flatMap(e=>e.args)].filter(Boolean));
  const outputs=ds.filter(x=>liveout.has(x.name));need(outputs.length===1,"single result");
  const result=outputs[0],params=old.params.filter(p=>used.has(p.name));
  const words=params.reduce((s,p)=>s+(/buf$/.test(p.type)?2:1),0);need(words<=6,"six-word helper");
  const helper="bms_"+name,effects=inferEffects(old.body,signatures),ps=params.map(p=>p.name+":"+p.type).join(",");
  const body="fn "+helper+"("+ps+") -> ("+result.type+") effects("+effects.join(",")+") entry(start)\nblock start("+ps+")\n"+old.body.join("\n")+"\n  ret("+result.name+")\nend\n";
  helpers.push({name:helper,source:body,params,result,effects,original_block:name});
  row.body=["  "+result.name+":"+result.type+" = call("+params.map(p=>p.name).join(",")+") {\"function\":\""+helper+"\"}"];
  extractions.push({kind:"whole_block",block:name,helper,result,parameters:params,machine_argument_words:words,body_exact:true});
 }
 const span=bm.bm_cfg_span,spanrow=out.find(x=>x.name==="bm_cfg_span"),begin=span.body.findIndex(x=>x.startsWith("  bm_value_route_v679:")),end=span.body.findIndex(x=>x.startsWith("  bm_value_route_v690:"));
 need(begin>=0&&end===begin+11,"12 exact scalar statements");
 const segment=span.body.slice(begin,end+1),local=new Set(bodyDefs(segment).map(x=>x.name)),used=[];
 for(const l of segment)for(const v of identifiers(l,names))if(!local.has(v)&&!used.includes(v))used.push(v);
 const types=Object.fromEntries(defs.map(x=>[x.name,x.type])),params=used.map(name=>({name,type:types[name]}));
 need(params.length===3&&params.every(p=>p.type==="u64"),"three scalar inputs");
 const helper="bms_span_valid",result={name:"bm_value_route_v690",type:"bool"},ps=params.map(p=>p.name+":"+p.type).join(",");
 const body="fn "+helper+"("+ps+") -> (bool) effects() entry(start)\nblock start("+ps+")\n"+segment.join("\n")+"\n  ret("+result.name+")\nend\n";
 helpers.push({name:helper,source:body,params,result,effects:[],original_block:"bm_cfg_span"});
 spanrow.body.splice(begin,12,"  "+result.name+":bool = call("+params.map(p=>p.name).join(",")+") {\"function\":\""+helper+"\"}");
 extractions.push({kind:"scalar_slice",block:"bm_cfg_span",helper,result,parameters:params,machine_argument_words:3,first_statement:"bm_value_route_v679",last_statement:"bm_value_route_v690",body_exact:true});
 const newfn=renderFunction(parsed.header,out);
 const candidate=base.replace(original,newfn)+helpers.map(x=>x.source).join("");
 need(fnmap(candidate)[TARGET]===newfn,"candidate entry");
 // Reconstruct the original from the candidate, inspecting actual helper bytes.
 const cfm=fnmap(candidate),inverseRows=blocks(cfm[TARGET]).rows;
 for(let i=0;i<inverseRows.length;i++){
  const old=rows[i],row=inverseRows[i];need(row.name===old.name,"block order");
  need(JSON.stringify(row.params)===JSON.stringify(out[i].params)&&termText(row.term)===termText(out[i].term),"dead-parameter edges");
  row.params=old.params;row.term=old.term;
  for(const extraction of extractions.filter(x=>x.block===row.name)){
   const h=blocks(cfm[extraction.helper]);need(h.rows.length===1&&h.rows[0].name==="start","one-block helper");
   const hb=h.rows[0];need(JSON.stringify(hb.params)===JSON.stringify(extraction.parameters)&&hb.term.kind==="ret"&&hb.term.value===extraction.result.name,"helper interface");
   const expected="  "+extraction.result.name+":"+extraction.result.type+" = call("+extraction.parameters.map(p=>p.name).join(",")+") {\"function\":\""+extraction.helper+"\"}";
   const k=row.body.indexOf(expected);need(k>=0&&row.body.filter(x=>x===expected).length===1,"exact splice");
   row.body.splice(k,1,...hb.body);
  }
 }
 const recovered=renderFunction(parsed.header,inverseRows);
 need(recovered===original,"full old entry inverse");
 const cf=fnmap(candidate);need(Object.keys(cf).length===115,"115 functions");
 need(Object.entries(fm).filter(([n])=>n!==TARGET).every(([n,s])=>cf[n]===s),"91 exact unchanged bodies");
 const count=blocks(newfn).rows.reduce((n,b)=>n+b.params.length+bodyDefs(b.body).length,0);
 need(count===238,"238 root values");
 return {source:candidate,original_fn:original,new_fn:newfn,helpers,dead,extractions,root_ssa:count,original_entry_recovered:recovered,rows:out};
}

function auditNew(source,names){
 const fm=fnmap(source),ss=sigs(source),records=[];
 for(const name of names){
  const f=blocks(fm[name]),signature=ss[name],seen=new Set(),entry=/entry\((\w+)\)$/.exec(f.header)?.[1];
  need(entry&&f.rows.some(b=>b.name===entry),"entry");
  const bm=Object.fromEntries(f.rows.map(b=>[b.name,b])),blockRecords=[];
  need(JSON.stringify(bm[entry].params.map(p=>p.type))===JSON.stringify(signature.params),"entry types");
  const words=signature.params.reduce((n,t)=>n+(/buf$/.test(t)?2:1),0);need(words<=6,"machine words");
  let totalLoans=0,totalCalls=0;
  for(const b of f.rows){
   const types={},views={},constants={},live=new Map(),loans=[],ends=[],calls=[];
   for(const p of b.params){need(!seen.has(p.name),"unique block parameter");seen.add(p.name);types[p.name]=p.type;if(/buf$/.test(p.type))views[p.name]={root:p.name,parent:null,start:0,end:p.type==="mutbuf"?65600:192,mutable:p.type==="mutbuf"};}
   function accessible(v){need(![...live.values()].some(x=>x.parent===v),"parent with live child");}
   function ancestor(a,b){let q=views[b]?.parent;while(q!==null&&q!==undefined){if(q===a)return true;q=views[q].parent;}return false;}
   for(const line of b.body){
    const m=/^  (?:(\w+):(\w+)|(_)) = ([a-z][a-z0-9_.]*)\(([^)]*)\)(?: (\{.*\}))?$/.exec(line);need(m,"typed syntax");
    const out=m[1],type=m[2],op=m[4],args=m[5]?m[5].split(","):[],attrs=m[6],ats=args.map(x=>types[x]);
    need(args.every(x=>types[x]),"known local operand");need(args.every(x=>!views[x]||views[x].parent===null||live.has(x)),"active derived operand");
    if(out){need(!seen.has(out),"unique SSA result");seen.add(out);}
    if(op==="const"){
     const c=/^\{"value":(\d+|true|false)\}$/.exec(attrs??"");need(args.length===0&&c&&["bool","u32","u64","usize"].includes(type),"literal");
     if(type==="bool")need(c[1]==="true"||c[1]==="false","boolean literal");else {need(/^\d+$/.test(c[1]),"integer literal");const n=BigInt(c[1]);need(n<(1n<<BigInt(type==="u32"?32:64)),"full integer range");constants[out]=n;}
    }else if(op.startsWith("borrow.")){
     need(["borrow.read","borrow.mut","borrow.read_range","borrow.mut_range"].includes(op)&&!attrs&&out&&views[args[0]],"borrow syntax");
     const parent=args[0],pv=views[parent],mutable=op.startsWith("borrow.mut");
     need(type===(mutable?"mutbuf":"readbuf")&&(!mutable||pv.mutable),"borrow type");
     let offset=0,length=pv.end-pv.start;
     if(op.endsWith("_range")){need(args.length===3&&ats[1]==="usize"&&ats[2]==="usize"&&constants[args[1]]!==undefined&&constants[args[2]]!==undefined,"constant ranges");need(constants[args[1]]<=BigInt(length)&&constants[args[2]]<=BigInt(length),"range representable");offset=Number(constants[args[1]]);length=Number(constants[args[2]]);}else need(args.length===1,"whole range");
     need(offset>=0&&length>=0&&offset<=pv.end-pv.start&&length<=pv.end-pv.start-offset,"range in root");
     const v={root:pv.root,parent,start:pv.start+offset,end:pv.start+offset+length,mutable};views[out]=v;
     for(const[prior,p]of live){if(p.root!==v.root||ancestor(prior,out))continue;if(p.mutable||v.mutable)need(p.parent===parent&&(v.end<=p.start||p.end<=v.start),"disjoint mutable siblings");}
     live.set(out,v);loans.push({value:out,...v});
    }else if(op==="loan.end"){need(!out&&args.length===1&&!attrs&&live.has(args[0]),"end loan");accessible(args[0]);live.delete(args[0]);ends.push(args[0]);
    }else if(op==="call"){
     const a=JSON.parse(attrs??"null");need(a&&Object.keys(a).length===1&&typeof a.function==="string"&&ss[a.function],"call attrs");const to=ss[a.function];
     need(JSON.stringify(ats)===JSON.stringify(to.params)&&type===to.result,"call types");
     need(to.effects.every(e=>signature.effects.includes(e)),"callee effects");
     const vs=args.filter(x=>views[x]);for(const v of vs)accessible(v);
     for(let i=0;i<vs.length;i++)for(let k=i+1;k<vs.length;k++){const a=views[vs[i]],z=views[vs[k]];if(a.root===z.root&&(a.mutable||z.mutable))need(a.parent!==null&&a.parent===z.parent&&(a.end<=z.start||z.end<=a.start),"disjoint call views");}
     calls.push(a.function);
    }else if(op==="buffer.len"){need(args.length===1&&views[args[0]]&&type==="usize"&&!attrs,"len");accessible(args[0]);
    }else if(op.startsWith("compare.")){need(["compare.eq","compare.ne","compare.lt","compare.le","compare.gt","compare.ge"].includes(op)&&ats.length===2&&ats[0]===ats[1]&&["bool","u32","u64","usize"].includes(ats[0])&&type==="bool"&&!attrs,"compare");
    }else if(["bool.and","bool.or"].includes(op)){need(JSON.stringify(ats)==='["bool","bool"]'&&type==="bool"&&!attrs,"bool");
    }else if(["int.add.wrap","int.sub.wrap","int.mul.wrap","int.shr.checked","int.shl.checked"].includes(op)){need(ats.length===2&&ats[0]===type&&ats[1]===type&&["u64","usize"].includes(type)&&!attrs,"integer op");
    }else if(op==="select"){need(ats.length===3&&ats[0]==="bool"&&ats[1]===type&&ats[2]===type&&!attrs,"select");
    }else throw Error("unsupported op "+op);
    if(out)types[out]=type;
   }
   need(live.size===0,"no escaping loan");
   if(b.term.kind==="ret")need(types[b.term.value]===signature.result,"return type");else{
    if(b.term.condition)need(types[b.term.condition]==="bool","condition");
    for(const e of b.term.edges){need(bm[e.name]&&e.args.every(x=>types[x]),"edge vars");need(JSON.stringify(e.args.map(x=>types[x]))===JSON.stringify(bm[e.name].params.map(p=>p.type)),"edge types");need(e.args.every(x=>!views[x]||views[x].parent===null),"only roots on edges");}
   }
   totalLoans+=loans.length;totalCalls+=calls.length;
   blockRecords.push({block:b.name,instructions:b.body.length,loans,ended:ends,live_at_terminator:0,calls_in_order:calls});
  }
  need(seen.size<2048,"SSA cap");
  records.push({function:name,parameters:signature.params,result:signature.result,effects:signature.effects,machine_argument_words:words,blocks:f.rows.length,ssa_names:seen.size,derived_loans:totalLoans,call_sites:totalCalls,block_records:blockRecords});
 }
 return {scope:"TEXT_TYPE_AND_FIXED_RANGE_RELATION_ONLY",functions:records,all_derived_loans_end_in_their_original_block:true,public_root_alias_contract_unchanged:true,compiler_validation:false,subject_entries:0};
}

function allocationPrediction(change,rawReport){
 const report=JSON.parse(rawReport),rows=report.stack.functions;
 need(report.schema==="heptakernel.brk-mlock-component-stack.v1"&&report.status==="PASS","original report");
 const original=rows.find(x=>x.object==="brk-mlock-vm-frame"&&x.object_offset===169234);
 const sourceCalls=[...change.original_fn.matchAll(/"function":"([^"]+)"/g)].map(m=>m[1]);
 const nativeCalls=[...original.calls].sort((a,b)=>a.address-b.address);
 need(sourceCalls.length===nativeCalls.length&&sourceCalls.length===56&&nativeCalls.every(c=>c.caller_debt===8376),"old calls");
 const old={};
 for(let i=0;i<sourceCalls.length;i++){const name=sourceCalls[i],address=nativeCalls[i].target,bytes=rows.find(x=>x.start===address).bytes;if(old[name])need(old[name].address===address&&old[name].bytes===bytes,"old child");old[name]={address,bytes};}
 const count=f=>blocks(f).rows.reduce((n,b)=>n+b.params.length+bodyDefs(b.body).length,0),helpers={};
 for(const h of change.helpers){
  const n=count(h.source),own=(n+1)*16+584,calls=[...h.source.matchAll(/"function":"([^"]+)"/g)].map(m=>m[1]);
  const edges=calls.map(target=>({target,original_child_bound_bytes:old[target].bytes,caller_debt_prediction:own,call_return_bytes:8,composed_bound_prediction:own+8+old[target].bytes}));
  helpers[h.name]={ssa_values:n,own_debt_prediction_bytes:own,transitive_bound_prediction_bytes:Math.max(own,...edges.map(x=>x.composed_bound_prediction)),call_edges:edges};
 }
 const own=(change.root_ssa+1)*16+584,edges=[...change.new_fn.matchAll(/"function":"([^"]+)"/g)].map(m=>m[1]).map(target=>{const child=helpers[target]?.transitive_bound_prediction_bytes??old[target].bytes;return {target,child_bound_source:helpers[target]?"new_helper_prediction":"unchanged_original_report",child_bound_bytes:child,caller_debt_prediction:own,call_return_bytes:8,composed_bound_prediction:own+8+child};});
 const bound=Math.max(own,...edges.map(x=>x.composed_bound_prediction));
 const wrapper=rows.find(x=>x.object==="brk-mlock-vm-frame"&&x.object_offset===192446);
 need(wrapper.calls.length===1&&wrapper.calls[0].caller_debt===120,"wrapper hypothesis");
 return {scope:"UNCOMPILED_SOURCE_ALLOCATION_PREDICTION",formula:"own=(distinct_function_SSA_names+1)*16+576+8; each CALL adds 8; original export wrapper debt 120",helper_count:change.helpers.length,helpers,root:{ssa_values:change.root_ssa,own_debt_prediction_bytes:own,call_edges:edges,private_bound_prediction_bytes:bound,original_export_wrapper_debt_bytes:120,wrapper_call_return_bytes:8,incoming_external_call_return_bytes:8,incoming_inclusive_prediction_bytes:bound+136,standalone_policy_prediction_bytes:3*(bound+136)+4096,owner_witness_incoming_prediction_bytes:own+8+15608+136,owner_witness_policy_prediction_bytes:3*(own+8+15608+136)+4096},anonymous_map_or_compiler_changed:false,subject_entries:0,native_compiler_invocations:0,actual_stack_analysis_of_candidate:false};
}

if (typeof module !== "undefined") module.exports = { identity, transform, auditNew, allocationPrediction };
