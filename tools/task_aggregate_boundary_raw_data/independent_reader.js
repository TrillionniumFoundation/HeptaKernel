function createIndependentAggregateBoundaryRawVerifier(T,I) {
"use strict";
/* Pure data only: no Python/HIA/VM execution or dispatch. The shared old math
   helper supplies lossless JSON/serialization only; neither its reference
   model nor its staticProgram is used. Original complete capture/report
   binding is separately required. Component tests are explicitly synthetic. */
const PINS={"driver":{"bytes":41962,"sha256":"32a005d4df2d23c6a52ade5524e52cc32b79c0595482b7040825017ca50f7786","git_blob":"dddada14a637ba0b556c088e9c541ac02455d793","mode":420},"vm":{"bytes":41198,"sha256":"c246d5c8884de1a53bde28603a10cccebaae5f2e8fb00d84e42e5e3c9ed6bdc6","git_blob":"7704818d957f205892305e6d6560899382b31ce8","mode":420},"subject":{"bytes":116990,"sha256":"b5e25b8a5ef971d43bed6ab24ad3c7921190ade08d1292508ffab7a66e655600","git_blob":"61e004b33c91a8a4e34abd02273dd14a0f01aa49","mode":420},"fixture":{"bytes":484786,"sha256":"79838ce9e5f1e7f0cd6430f2e4fc21b33c4c1f4ce1752b0ceb3665a6a687ddec","git_blob":"d9bcc3e899a61cb6a6130a0bd331d22e092a31aa","mode":420},"math":{"bytes":12980,"sha256":"da0f8a5de3fab1c8910c4dac93058c94dcf7a0afac749c356532cd0108ae03b0","git_blob":"96ee9bb667c7ac7162e8863df6148e9b4e6ed711","mode":420}},ENTRIES=["native_task_aggregate_owner_check_v1","native_task_aggregate_rearm_plan_v1"];
const COUNTERS=["parses","calls","returns","instructions","blocks","internal_calls","loads","stores","loans_started","loans_ended"];
const RESULT=["return","active_loans_final","instructions","blocks","loads","stores","memory_events","loan_events","block_visits","active_frames_max","loans_started","loans_ended","instruction_fuel","block_fuel","root_lengths"];
const WORDS=[16,24,32,40,48,56,96,104,120,152,256,264,272,280,288,296,304,312,688,696,704,712,720,728,736,744,752,760,656,1360,1368,1376,1384,1392,1400,1408,1416,1424,1432,1440,1448,1456,1464,1472,1480,1488,1496];
const LIMITS=[{instructions:22948,blocks:884,loads:2912,stores:0},{instructions:37631,blocks:2817,loads:5952,stores:3096}];
let checks=0,caseNext=0,checkNext=0,failed=false,finished=false;
const require=(ok,message)=>{checks++;if(!ok)throw Error("independent-boundary-raw: "+message);};
for(const [role,pin]of Object.entries(PINS)){
 require(typeof T[role]==="string","complete source "+role);
 require(I.canonical(I.identity(T[role]))===I.canonical(pin),"immutable identity "+role);
}
const M=(eval("("+T.math+")"))(I),F=JSON.parse(T.fixture);
const same=(a,b)=>M.stringify(a)===M.stringify(b);
function shape(v,keys,label){require(v!==null&&typeof v==="object"&&!Array.isArray(v)&&same(Object.keys(v).sort(),keys.slice().sort()),label+" exact keys");}
function integer(v,limit,label){require(typeof v==="bigint"&&v>=0n&&v<=BigInt(limit),label+" exact lossless integer");return Number(v);}
function array(v,max,label){require(Array.isArray(v)&&v.length<=max,label+" bounded array");return v;}
function bytes(h,n,label){require(typeof h==="string"&&h.length===n*2&&/^[0-9a-f]*$/.test(h),label+" complete bytes");return Uint8Array.from(h.match(/../g)||[],x=>parseInt(x,16));}
const hex=b=>Array.from(b,v=>v.toString(16).padStart(2,"0")).join("");
const id3=s=>{const v=I.identity(s);return{bytes:v.bytes,sha256:v.sha256,git_blob:v.git_blob};};
const zeroCounters=()=>Object.fromEntries(COUNTERS.map(k=>[k,0n]));
require(F.schema==="heptakernel.task-aggregate-owner-boundary-supplement.v1"&&F.cases.length===34&&F.expected_counts.planned_subject_calls===68,"exact34 fixture");
require(F.status==="PURE_JS_EXPECTATIONS_ONLY_SUBJECT_UNEXECUTED","fixture is not execution");
const totals=zeroCounters(),summaries=[],checkIdentities=[],outcomes=Object.fromEntries(ENTRIES.map(e=>[e,{}]));
/* Count frozen source lines, bulk-length constants, call sites and CFG
   endpoints; never evaluate a scalar instruction or a branch predicate. */
function inventory(text){
 const funcs=Object.create(null),blocks=Object.create(null);let fn=null,b=null,ir=0;
 for(const line of text.split("\n")){
  if(line===""||line.startsWith("hia-asm.")||line.startsWith("exports("))continue;
  let m=/^fn ([A-Za-z_]\w*)\(([^)]*)\) -> \(([^)]+)\) effects\([^)]*\) entry\(start\)$/.exec(line);
  if(m){require(fn===null&&!funcs[m[1]],"unique static function");fn={name:m[1],blocks:[]};funcs[fn.name]=fn;b=null;continue;}
  if(line==="end"){require(fn&&b&&b.terminal,"closed static function");fn=null;b=null;continue;}
  m=/^block ([A-Za-z_]\w*)\(([^)]*)\)$/.exec(line);
  if(m){require(fn&&(!b||b.terminal),"complete prior block");const key=fn.name+":"+m[1];require(!blocks[key],"unique block");b={key,fn:fn.name,name:m[1],params:m[2]?m[2].split(",").map(p=>p.split(":")):[],lines:0,loads:0,stores:0,copies:0,fills:0,calls:[],borrows:[],ends:0,constants:Object.create(null),terminal:null,targets:[]};blocks[key]=b;fn.blocks.push(key);continue;}
  require(fn&&b&&line.startsWith("  ")&&!b.terminal,"static instruction placement");
  const q=line.slice(2);b.lines++;ir++;
  m=/^([A-Za-z_]\w*):(u64|usize|u32|u8|bool|readbuf|mutbuf) = ([a-z._]+)\(([^)]*)\)(?: (\{.*\}))?$/.exec(q);
  if(m){
   const target=m[1],type=m[2],op=m[3],args=m[4]?m[4].split(","):[];
   if(op==="const"){const obj=M.exactJSON(m[5]).value;shape(obj,["value"],"literal");b.constants[target]={type,value:obj.value};}
   else if(op==="buffer.load")b.loads++;
   else if(op==="call"){const obj=M.exactJSON(m[5]).value;shape(obj,["function"],"call");require(typeof obj.function==="string","callee");b.calls.push(obj.function);}
   else if(op==="borrow.read_range"){
    require(args.length===3&&b.params[0]&&args[0]===b.params[0][0]&&ENTRIES.includes(fn.name),"canonical public root0 borrow");
    const a=b.constants[args[1]],n=b.constants[args[2]];require(a&&n&&a.type==="usize"&&n.type==="usize"&&a.value===640n&&n.value===128n,"exact ledger extent");b.borrows.push(target);
   }else require(["buffer.len","int.add.wrap","int.sub.wrap","int.mul.wrap","int.shl.checked","int.shr.checked","bit.and","bit.or","bool.and","bool.or","compare.eq","compare.ne","compare.lt","compare.le","compare.gt","compare.ge","select","int.cast"].includes(op),"known counted operation");
   continue;
  }
  m=/^_ = buffer\.(store|copy_range|fill_range)\(([^)]*)\)$/.exec(q);
  if(m){const args=m[2].split(",");if(m[1]==="store")b.stores++;else{const c=b.constants[args[m[1]==="copy_range"?4:2]];require(c&&c.type==="usize"&&typeof c.value==="bigint"&&c.value>=0n&&c.value<=1960n,"complete bulk count");b[m[1]==="copy_range"?"copies":"fills"]+=Number(c.value);}continue;}
  m=/^_ = loan\.end\(([^)]*)\)$/.exec(q);if(m){require(b.borrows.includes(m[1]),"canonical local loan end");b.ends++;continue;}
  m=/^branch \w+ (\w+)\([^)]*\) (\w+)\([^)]*\)$/.exec(q);if(m){b.terminal="branch";b.targets=[m[1],m[2]];continue;}
  m=/^jump (\w+)\([^)]*\)$/.exec(q);if(m){b.terminal="jump";b.targets=[m[1]];continue;}
  if(/^ret\(\w+\)$/.test(q)){b.terminal="return";continue;}
  require(false,"unclassified frozen line");
 }
 require(fn===null&&Object.keys(funcs).length===24&&Object.keys(blocks).length===189&&ir===2737,"full24/189/2737 census");
 for(const x of Object.values(blocks)){require(x.lines>0&&x.lines<=61&&x.terminal,"bounded source block");for(const t of x.targets)require(blocks[x.fn+":"+t],"known CFG destination");for(const c of x.calls)require(funcs[c],"known callee");}
 return{funcs,blocks,ir};
}
const S=inventory(T.subject);
/* Integral flow is a necessary consistency test on block multiplicities,
   not instruction execution and not a proof of branch predicates/order. */
function cfgFeasible(nodes,entry,visits,invocations){
 const n=nodes.length,ix=new Map(nodes.map((b,i)=>[b.name,i])),source=2*n,sink=source+1,g=Array.from({length:sink+1},()=>[]);
 const edge=(u,v,cap)=>{g[u].push({to:v,cap,rev:g[v].length});g[v].push({to:u,cap:0,rev:g[u].length-1});};
 let supply=0,demand=0,returns=0;
 for(let i=0;i<n;i++){
  const b=nodes[i],v=visits[b.name]||0,w=v-(b.name===entry?invocations:0);if(w<0)return false;
  edge(n+i,sink,w);demand+=w;
  if(b.terminal==="return")returns+=v;else{edge(source,i,v);supply+=v;for(const t of new Set(b.targets)){if(!ix.has(t))return false;edge(i,n+ix.get(t),8192);}}
 }
 if(supply!==demand||returns!==invocations)return false;
 const positive=new Set(nodes.filter(b=>(visits[b.name]||0)>0).map(b=>b.name)),seen=new Set(),pending=positive.has(entry)?[entry]:[];
 while(pending.length){const k=pending.pop();if(seen.has(k))continue;seen.add(k);for(const t of nodes[ix.get(k)].targets)if(positive.has(t))pending.push(t);}
 if([...positive].some(k=>!seen.has(k)))return false;
 let flow=0;
 for(;;){
  const level=Array(g.length).fill(-1),q=[source];level[source]=0;
  for(let at=0;at<q.length;at++)for(const e of g[q[at]])if(e.cap>0&&level[e.to]<0){level[e.to]=level[q[at]]+1;q.push(e.to);}
  if(level[sink]<0)break;
  const next=Array(g.length).fill(0);
  function dfs(u,w){if(u===sink)return w;for(;next[u]<g[u].length;next[u]++){const e=g[u][next[u]];if(e.cap>0&&level[e.to]===level[u]+1){const f=dfs(e.to,Math.min(w,e.cap));if(f){e.cap-=f;g[e.to][e.rev].cap+=f;return f;}}}return 0;}
  for(;;){const f=dfs(source,8192);if(!f)break;flow+=f;}
 }
 return flow===supply;
}

function expected(ordinal){
 require(Number.isSafeInteger(ordinal)&&ordinal>=0&&ordinal<68,"call ordinal");
 const ci=Math.floor(ordinal/2),ei=ordinal%2,c=F.cases[ci],entry=ENTRIES[ei];require(c.ordinal===ci,"fixture ordinal");
 const roots=ei===0?["authority"]:["authority","request","output"],raw={authority:c.input.authority_hex,request:c.input.request_hex,output:c.input.initial_output_hex};
 const before=roots.map(k=>bytes(raw[k],k==="request"?304:1960,"fixed "+k)),after=before.map(x=>x.slice()),status=BigInt(ei===0?c.expected_reference.owner_check.status:c.expected_reference.rearm_plan.status),stores=[];
 if(ei===1)after[2]=bytes(c.expected_reference.rearm_plan.output_hex,1960,"expected output");
 if(ei===1&&status===0n){
  const parts=[[0,new Uint8Array(8)],[8,before[0].slice(8)],[856,new Uint8Array(120)],[1360,new Uint8Array(384)],[480,before[1].slice(144,304)],[1872,before[0].slice(768,856)]];
  for(const at of WORDS)parts.push([at,after[2].slice(at,at+8)]);parts.push([0,after[2].slice(0,8)]);
  for(const [at,value]of parts)for(let j=0;j<value.length;j++)stores.push([2n,BigInt(at+j),BigInt(value[j])]);
  const replay=before[2].slice();for(const [,at,v]of stores)replay[Number(at)]=Number(v);
  require(stores.length===3096&&hex(replay)===hex(after[2]),"complete54-part expected stores");
 }else require(before.every((b,i)=>hex(b)===hex(after[i])),"fixed readonly/refusal image");
 const loans=[];
 if(c.expected_reference.owner_check.status==="0"){
  const blocks=ei===0?["ledger"]:["ledger","rearm_check"];
  for(let i=0;i<blocks.length;i++){const at=entry+":"+blocks[i];loans.push(["borrow.read_range",BigInt(i+1),null,0n,640n,128n,at],["loan.end",BigInt(i+1),at]);}
 }else require(["resource numeric","TLS identity","accounting","phase"].includes(c.expected_reference.owner_check.reason),"six invalid inputs fail before ledger");
 return{ci,ei,c,entry,roots,before,after,status,stores,loans};
}
const expectations=Array.from({length:68},(_,n)=>expected(n));
function guardCheck(guards,x){
 array(guards,x.roots.length,"guards");require(guards.length===x.roots.length,"one guard per root");
 guards.forEach((g,i)=>{
  shape(g,["offset","before_hex","after_hex"],"guard");
  const offset=16+(x.ci+i+x.ei)%8;require(g.offset===BigInt(offset),"exact guard offset");
  const length=offset+x.before[i].length+17,before=bytes(g.before_hex,length,"guard before"),after=bytes(g.after_hex,length,"guard after");
  const prefix=hex(new Uint8Array(offset).fill(0xa0+i)),suffix=hex(new Uint8Array(17).fill(0xd0+i));
  require(hex(before)===prefix+hex(x.before[i])+suffix,"entire original guard and payload");
  require(hex(after)===prefix+hex(x.after[i])+suffix,"entire resulting guard and payload");
 });
}
function memoryCheck(result,x,loadFunctions){
 array(result.loads,LIMITS[x.ei].loads,"loads");array(result.stores,LIMITS[x.ei].stores,"stores");array(result.memory_events,LIMITS[x.ei].loads+LIMITS[x.ei].stores,"memory events");
 require(same(result.stores,x.stores),"every expected store in order");
 for(const row of result.loads){
  require(Array.isArray(row)&&row.length===4&&typeof row[0]==="string"&&loadFunctions.has(row[0]),"load function has visited load/copy site");
  const root=integer(row[1],x.roots.length-1,"load root");integer(row[2],x.before[root].length-1,"load offset");integer(row[3],255,"load value");
 }
 const replay=x.before.map(b=>b.slice());let li=0,si=0;
 for(const e of result.memory_events){
  require(Array.isArray(e)&&e.length===4&&(e[0]==="load"||e[0]==="store"),"typed byte event");
  const root=integer(e[1],x.roots.length-1,"event root"),at=integer(e[2],replay[root].length-1,"event offset"),value=integer(e[3],255,"event value");
  if(e[0]==="load"){require(value===replay[root][at],"recorded current byte");require(li<result.loads.length&&same(result.loads[li].slice(1),e.slice(1)),"ordered load projection");li++;}
  else{require(x.ei===1&&root===2,"readonly roots cannot be stored");require(si<result.stores.length&&same(result.stores[si],e.slice(1)),"ordered store projection");replay[root][at]=value;si++;}
 }
 require(li===result.loads.length&&si===result.stores.length,"no omitted or extra events");
 require(replay.every((b,i)=>hex(b)===hex(x.after[i])),"events reconstruct all roots");
}
function visitCheck(result,x){
 const bound=LIMITS[x.ei],counts=zeroCounters(),callsTo=Object.fromEntries(Object.keys(S.funcs).map(k=>[k,0n])),loadFunctions=new Set(),visited=Object.create(null);
 require(result.block_visits&&typeof result.block_visits==="object"&&!Array.isArray(result.block_visits)&&Object.keys(result.block_visits).length<=189,"complete bounded visit map");
 for(const [key,value]of Object.entries(result.block_visits)){
  const b=S.blocks[key];require(!!b,"known source block");
  const v=integer(value,bound.blocks,"block multiplicity");require(v>0,"omit zero visits");visited[key]=v;
  counts.blocks+=value;counts.instructions+=BigInt(b.lines)*value;
  counts.loads+=BigInt(b.loads+b.copies)*value;counts.stores+=BigInt(b.stores+b.copies+b.fills)*value;
  counts.internal_calls+=BigInt(b.calls.length)*value;counts.loans_started+=BigInt(b.borrows.length)*value;counts.loans_ended+=BigInt(b.ends)*value;
  if(b.loads||b.copies)loadFunctions.add(b.fn);for(const f of b.calls)callsTo[f]+=value;
 }
 require(counts.instructions===result.instructions&&counts.blocks===result.blocks,"complete instruction/terminal counts");
 require(counts.loads===BigInt(result.loads.length)&&counts.stores===BigInt(result.stores.length),"scalar and bulk byte counts");
 require(counts.loans_started===result.loans_started&&counts.loans_ended===result.loans_ended,"source-derived loan counts");
 for(const fn of Object.values(S.funcs)){
  const starts=BigInt(visited[fn.name+":start"]||0),calls=callsTo[fn.name]+(fn.name===x.entry?1n:0n);
  require(starts===calls,"call/start conservation "+fn.name);
  if(starts>0n){const fv=Object.fromEntries(fn.blocks.map(k=>[S.blocks[k].name,visited[k]||0]));require(cfgFeasible(fn.blocks.map(k=>S.blocks[k]),"start",fv,Number(starts)),"CFG visit-flow conservation "+fn.name);}
  else require(fn.blocks.every(k=>!visited[k]),"no orphan function visits "+fn.name);
 }
 counts.calls=1n;counts.returns=1n;return{counts,loadFunctions};
}
function checkPassRow(row,ordinal,summary){
 shape(row,["call_ordinal","status","return_u64","byte_stores","complete_expected_roots","full_prefix_suffix_guards","exact_ordered_stores","ordinary_result_and_counters"],"PASS check row");
 require(row.call_ordinal===BigInt(ordinal)&&row.status==="PASS","corresponding observer row");
 require(typeof row.return_u64==="string"&&row.return_u64===summary.status_u64,"cross-stream full-u64 status");
 require(row.byte_stores===BigInt(summary.stores),"cross-stream store count");
 for(const f of ["complete_expected_roots","full_prefix_suffix_guards","exact_ordered_stores","ordinary_result_and_counters"])require(row[f]===true,"explicit observer boolean "+f);
}
function validateCase(envelope,ordinal){
 const x=expectations[ordinal];shape(envelope,["schema","call_ordinal","returned","record"],"case envelope");
 require(envelope.schema==="heptakernel.task-aggregate-owner-boundary-source.actual-call.v1"&&envelope.call_ordinal===BigInt(ordinal),"schema and call identity");
 require(envelope.returned===true,"runtime exception cannot qualify as ordinary result");
 const r=envelope.record;shape(r,["ordinal","id","entry","result","after","guards","counter_delta"],"ordinary record");
 require(r.ordinal===BigInt(x.ci)&&r.id===x.c.id&&r.entry===x.entry,"full fixture/entry identity");
 shape(r.after,x.roots.map(k=>k+"_hex"),"complete roots");x.roots.forEach((k,i)=>require(r.after[k+"_hex"]===hex(x.after[i]),"all expected "+k+" bytes"));guardCheck(r.guards,x);
 const q=r.result;shape(q,RESULT,"ordinary result");
 require(typeof q.return==="bigint"&&q.return>=0n&&q.return<(1n<<64n)&&q.return===x.status,"exact full-u64 return");
 require(q.active_loans_final===0n&&q.instruction_fuel===65536n&&q.block_fuel===8192n,"unchanged fuel and closed loans");
 const bound=LIMITS[x.ei];require(integer(q.instructions,bound.instructions,"instructions")>0&&integer(q.blocks,bound.blocks,"blocks")>0,"positive bounded call");
 require(integer(q.active_frames_max,4,"frames")>=1,"four frames");integer(q.loans_started,2,"loans started");integer(q.loans_ended,2,"loans ended");
 shape(q.root_lengths,x.roots.map((_,i)=>String(i)),"root lengths");x.before.forEach((b,i)=>require(q.root_lengths[String(i)]===BigInt(b.length),"full root extent"));
 array(q.loads,bound.loads,"loads");array(q.stores,bound.stores,"stores");
 const derived=visitCheck(q,x);memoryCheck(q,x,derived.loadFunctions);
 array(q.loan_events,4,"loan events");require(same(q.loan_events,x.loans),"complete fixed ledger borrow/end sequence");
 require(q.loans_started===BigInt(x.loans.length/2)&&q.loans_ended===q.loans_started,"preflight loan census");
 shape(r.counter_delta,COUNTERS,"counter delta");for(const k of COUNTERS){integer(r.counter_delta[k],65536,"counter "+k);require(r.counter_delta[k]===derived.counts[k],"derived counter "+k);}
 if(x.ei===0||x.status!==0n)require(q.stores.length===0&&x.before.every((b,i)=>hex(b)===hex(x.after[i])),"ordinary refusal/read-only call has zero writes");
 return{ordinal,id:x.c.id,entry:x.entry,status_u64:q.return.toString(),stores:q.stores.length,counts:derived.counts,frames:Number(q.active_frames_max),identity:id3(M.stringify(envelope)+"\n")};
}

function protect(fn){require(!failed&&!finished,"one live nonfailed pass");try{return fn();}catch(e){failed=true;throw e;}}
function acceptCases(envelope,ordinal){
 return protect(()=>{require(ordinal===caseNext&&caseNext<68&&checkNext===0,"ordered complete cases before checks");
  const s=validateCase(envelope,ordinal);summaries.push(s);for(const k of COUNTERS)totals[k]+=s.counts[k];
  const by=outcomes[s.entry];by[s.status_u64]=(by[s.status_u64]||0)+1;caseNext++;
  return{accepted_call_ordinal:ordinal,status_u64:s.status_u64,stores:s.stores};
 });
}
function acceptCheck(row,ordinal){
 return protect(()=>{require(caseNext===68&&ordinal===checkNext&&checkNext<68,"ordered checks after complete cases");
  checkPassRow(row,ordinal,summaries[ordinal]);checkIdentities.push(id3(M.stringify(row)+"\n"));checkNext++;return{accepted_check_ordinal:ordinal};
 });
}
function parseLine(text){require(typeof text==="string"&&text.length>0&&text.length<=6971989&&/^[\x20-\x7e]+$/.test(text),"one original ASCII JSONL line without LF");const v=M.exactJSON(text).value;require(M.stringify(v)===text,"canonical JSON with original exact integers");return v;}
function finish(){
 return protect(()=>{
  require(caseNext===68&&checkNext===68,"all136 original rows");
  require(totals.calls===68n&&totals.returns===68n&&totals.parses===0n&&totals.stores===40248n&&totals.loans_started===84n&&totals.loans_ended===84n,"independent68-call closure");
  require(same(outcomes,{[ENTRIES[0]]:{"0":28,"18446744073709551611":6},[ENTRIES[1]]:{"0":13,"18446744073709551605":8,"18446744073709551541":1,"18446744073709551594":4,"18446744073709551611":6,"18446744073709551502":2}}),"exact per-entry outcomes");
  const counters=Object.fromEntries(COUNTERS.map(k=>[k,Number(totals[k]+(k==="parses"?1n:0n))]));
  finished=true;
  return{schema:"heptakernel.independent-aggregate-boundary-raw-review.v1",status:"COMPLETE_DATA_CONSISTENT",checks,case_rows:68,check_rows:68,original_fixture_rows:34,source_report_expected:{tests_run:3,errors:0,failures:0,actual_attempts:68,actual_returns:68,observer_passes:68,observed_outcomes:outcomes,counters,attempt_summaries:summaries.map(s=>({call_ordinal:s.ordinal,id:s.id,entry:s.entry,returned:true,counter_delta:Object.fromEntries(COUNTERS.map(k=>[k,Number(s.counts[k])])),observer_passed:true,status_u64:s.status_u64}))},canonical_case_record_identities:summaries.map(s=>s.identity),canonical_check_record_identities:checkIdentities,original_complete_file_capture_required:true,execution_attested_by_this_checker:false,source_load_order_proved:false,memory_loan_cross_list_order_proved:false,python_vm_hia_executed:false};
 });
}
function selfTest(){
 require(caseNext===0&&checkNext===0&&!failed&&!finished,"component tests require fresh verifier");
 const start=checks,negatives=[];let guardRows=0,memoryRows=0,passCheckRows=0,testedExtraStore=false;
 function rejected(name,fn){let caught=null;try{fn();}catch(e){caught=String(e);}require(caught!==null,"reject synthetic "+name);negatives.push({name,rejected:true});}
 require(M.exactJSON('{"x":18446744073709551615}').value.x===(1n<<64n)-1n,"lossless max u64");
 rejected("rounded-JS-number",()=>integer(Number((1n<<64n)-1n),(1n<<64n)-1n,"forged integer"));
 rejected("duplicate-JSON-key",()=>M.exactJSON('{"x":1,"x":2}'));
 rejected("signed-return-token",()=>M.exactJSON('{"return":-1}'));
 rejected("fractional-counter-token",()=>M.exactJSON('{"instructions":1.0}'));
 for(let n=0;n<68;n++){
  const x=expectations[n],guards=x.roots.map((_,i)=>{const at=16+(x.ci+i+x.ei)%8,prefix=hex(new Uint8Array(at).fill(0xa0+i)),suffix=hex(new Uint8Array(17).fill(0xd0+i));return{offset:BigInt(at),before_hex:prefix+hex(x.before[i])+suffix,after_hex:prefix+hex(x.after[i])+suffix};});
  guardCheck(guards,x);guardRows++;
  if(n===0||n===1){const bad=guards.map(g=>({...g}));bad[bad.length-1].after_hex=bad[bad.length-1].after_hex.slice(0,-2)+"00";rejected("suffix-guard/"+n,()=>guardCheck(bad,x));}
  // Synthetic BYTE-REPLAY COMPONENT only: deliberately not a full subject
  // record. These invented component events never enter acceptCases/finish.
  const load=["gao_read",0n,0n,BigInt(x.before[0][0])],events=[["load",...load.slice(1)],...x.stores.map(s=>["store",...s])];
  const partial={loads:[load],stores:x.stores.map(s=>s.slice()),memory_events:events};
  memoryCheck(partial,x,new Set(["gao_read"]));memoryRows++;
  if(x.stores.length&&!testedExtraStore){const last=x.stores[x.stores.length-1].slice(),bad={loads:partial.loads,stores:[...partial.stores,last],memory_events:[...partial.memory_events,["store",...last]]};rejected("paired-idempotent-extra-store",()=>memoryCheck(bad,x,new Set(["gao_read"])));testedExtraStore=true;}
  if(n===0||n===1){const bad={...partial,memory_events:partial.memory_events.map(a=>a.slice())};bad.memory_events[0][3]^=1n;rejected("wrong-live-byte/"+n,()=>memoryCheck(bad,x,new Set(["gao_read"])));}
  const row={call_ordinal:BigInt(n),status:"PASS",return_u64:x.status.toString(),byte_stores:BigInt(x.stores.length),complete_expected_roots:true,full_prefix_suffix_guards:true,exact_ordered_stores:true,ordinary_result_and_counters:true},summary={status_u64:x.status.toString(),stores:x.stores.length};
  checkPassRow(row,n,summary);passCheckRows++;
  if(n===0){rejected("check-status-number",()=>checkPassRow({...row,return_u64:x.status},n,summary));rejected("check-extra-field",()=>checkPassRow({...row,extra:true},n,summary));rejected("check-boolean-integer",()=>checkPassRow({...row,complete_expected_roots:1n},n,summary));}
 }
 const stub={schema:"heptakernel.task-aggregate-owner-boundary-source.actual-call.v1",call_ordinal:0n,returned:true,record:{}};
 rejected("envelope-extra-field",()=>validateCase({...stub,extra:true},0));
 rejected("old-flat-R1-record-is-not-new-envelope",()=>validateCase({ordinal:0n,id:F.cases[0].id,entry:ENTRIES[0],result:{}},0));
 rejected("Number-call-ordinal",()=>validateCase({...stub,call_ordinal:0},0));
 rejected("actual-exception-cannot-be-ordinary-return",()=>validateCase({...stub,returned:false,record:{exception:{message:"synthetic exception"}}},0));
 rejected("ordinary-record-extra-exception-field",()=>validateCase({...stub,record:{ordinal:0n,id:F.cases[0].id,entry:ENTRIES[0],result:{},after:{},guards:[],counter_delta:{},exception:{}}},0));
 require(expectations.reduce((n,x)=>n+x.loans.length/2,0)===84,"84 is a static fixture/source expectation only");
 const fresh=createIndependentAggregateBoundaryRawVerifier(T,I);
 rejected("malformed-original-line",()=>fresh.acceptCaseLine("{",0));
 let poisoned=false;try{fresh.acceptCases(stub,0);}catch(e){poisoned=String(e).includes("one live nonfailed pass");}
 require(poisoned,"line parse failure permanently poisons that data pass");
 const graph=[{name:"start",terminal:"branch",targets:["loop","done"]},{name:"loop",terminal:"branch",targets:["loop","done"]},{name:"done",terminal:"return",targets:[]}];
 let graphCases=0;
 for(let invocations=1;invocations<=3;invocations++)for(let loops=0;loops<=6;loops++){
  require(cfgFeasible(graph,"start",{start:invocations,loop:loops,done:invocations},invocations),"synthetic integral loop/call flow");
  require(!cfgFeasible(graph,"start",{start:invocations,loop:loops,done:invocations-1},invocations),"missing return violates graph conservation");graphCases+=2;
 }
 require(!cfgFeasible(graph,"start",{start:0,loop:7,done:1},1),"missing entry rejected");graphCases++;
 rejected("components-cannot-qualify-a-stream",()=>{require(caseNext===68&&checkNext===68,"actual complete streams absent");});
 return{schema:"heptakernel.independent-aggregate-boundary-raw-component-review.v1",status:"STATIC_COMPONENT_CHECKS_ONLY",checks:checks-start,total_checks_including_original_source_inventory:checks,static_source_inventory:{functions:24,blocks:189,instruction_terminal_lines:2737},fixture_rows:34,synthetic_guard_component_rows:guardRows,synthetic_byte_replay_component_rows:memoryRows,synthetic_pass_check_component_rows:passCheckRows,synthetic_cfg_flow_cases:graphCases,negative_tests:negatives,full_actual_case_rows_verified:0,full_actual_check_rows_verified:0,actual_raw_streams:null,complete_stream_finish_not_called:true,source_load_order_proved:false,memory_loan_cross_list_order_proved:false,python_vm_hia_executed:false};
}
return{acceptCases,acceptCheck,acceptCaseLine:(text,n)=>protect(()=>acceptCases(parseLine(text),n)),acceptCheckLine:(text,n)=>protect(()=>acceptCheck(parseLine(text),n)),finish,selfTest,contract:{cases_first:68,checks_second:68,lossless_integer_type:"BigInt",original_capture_and_report_binding:"separate required step",actual_data_bound:false}};
}
