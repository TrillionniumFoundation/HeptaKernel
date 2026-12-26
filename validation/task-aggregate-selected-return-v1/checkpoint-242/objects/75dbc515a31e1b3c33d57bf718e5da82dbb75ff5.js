function createSelectedFrameOriginalDataConsumer(T,I){
"use strict";
const PINS={math:"96ee9bb667c7ac7162e8863df6148e9b4e6ed711",parent_reader:"8a4c3b4906054ef164db7195bc8293f511dec778",framer:"0f879ed57f82fa17e40e4167be38ae6d8a8f9582",jssha:"65dc584be7ff14356dd2a9936c37605141b28283",driver:"5e629f59cb1d0b2979fc37b5ec7a197368b49886",subject:"fa219016c21c981d020a7c20e587512825ff8759",vm:"7704818d957f205892305e6d6560899382b31ce8",fixture:"8a579b8bc31262e71c8b894aba477f1ec07b4b22",abi:"897bf3579184f9bf4f312b6ef6e2a84242b2263c"};
const assert=(v,s)=>{if(!v)throw Error("selected-frame-data: "+s);};
assert(T&&Object.keys(T).length===Object.keys(PINS).length,"exact complete material role count");
for(const[role,pin]of Object.entries(PINS))assert(typeof T[role]==="string"&&I.gitBlob(T[role])===pin,"fixed complete public material "+role);
const M=eval("("+T.math+")")(I),need=M.need,same=M.same,shape=M.shape,N=M.integer,U64=(1n<<64n)-1n;
const COUNTERS=["parses","calls","returns","instructions","blocks","internal_calls","loads","stores","loans_started","loans_ended"],RESULT=["return","active_loans_final","instructions","blocks","loads","stores","memory_events","loan_events","block_visits","active_frames_max","loans_started","loans_ended","instruction_fuel","block_fuel","root_lengths"],ENTRY="native_task_aggregate_selected_frame_v1",MAX_LINE=6971989;
const helperSpans={};
function whole(name,next){
 const marker=" function "+name+"(",at=T.parent_reader.indexOf(marker),end=T.parent_reader.indexOf("\n function "+next+"(",at);
 assert(at>=0&&end>at&&T.parent_reader.indexOf(marker,at+marker.length)<0,"one complete preserved data helper "+name);
 const text=T.parent_reader.slice(at,end);helperSpans[name]=I.identity(text);return text;
}
const exactCounters=eval("("+whole("exactCounters","readLine")+")");
const readLine=eval("("+whole("readLine","dataObject")+")");
const dataObject=eval("("+whole("dataObject","operationCensus")+")");
const operationCensus=eval("("+whole("operationCensus","verifyReturned")+")");
const verifyReturned=eval("("+whole("verifyReturned","task")+")");
const program=M.staticProgram(T.subject),fixture=JSON.parse(T.fixture),abi=JSON.parse(T.abi);
assert(fixture.schema==="heptakernel.task-aggregate-selected-frame-cases.v1"&&fixture.cases.length===462,"all462 frozen inputs");
assert(abi.source.identity.git_blob===PINS.subject&&abi.ordinary_source.fixture.git_blob===PINS.fixture,"exact source/ABI/corpus closure");
function W(b,o){assert(o>=0&&o+8<=b.length,"complete data word");let v=0n;for(let j=7;j>=0;j--)v=v*256n+BigInt(b[o+j]);return v;}
const SHAPE="18446744073709551594",INVALID="18446744073709551611",PENDING="18446744073709551605",MAGIC=3544425563450458440n;
function relation(a,r){
 const no=(status,stage)=>({return_u64:status,kind:"REFUSE",stage,frame_prefix:0,frame_offset:null});
 if(a.length!==1960||r.length!==304)return no(SHAPE,"shape");
 const parent=M.reference({authority_hex:M.hex(a),request_hex:M.hex(r),output_hex:"00".repeat(1960)},"native_task_aggregate_owner_check_v1");
 if(parent.status_u64!=="0")return no(INVALID,"aggregate");
 if(W(r,0)!==MAGIC||W(r,8)!==1n||W(r,128)!==0n||W(r,136)!==0n)return no(SHAPE,"format");
 const slot=W(a,24),p=slot===0n,t=p?192:256,o=p?1040:1424,fo=p?320:480;
 if(slot>=2n||W(a,56)!==slot||W(a,t+40)!==1n||W(a,o+8)!==2n||W(a,o+48)===0n)return no(PENDING,"selected");
 const fields=[[16,W(a,16)],[24,W(a,656)],[32,slot],[40,W(a,t)],[48,W(a,t+8)],[56,W(a,o+40)],[64,W(a,o+48)],[72,W(a,1744)],[80,W(a,1744)+BigInt(fo)],[88,W(a,p?1752:1760)],[96,W(a,t+48)],[104,W(a,o+56)],[112,W(a,o+64)],[120,W(a,o+72)]];
 const byOffset=new Map(fields),groups=[[16,24,32,72],[40,48,56,64],[88,96,104,112],[120,80]];
 for(let g=0;g<groups.length;g++)if(groups[g].some(q=>W(r,q)!==byOffset.get(q)))return{...no(PENDING,"identity"),identity_group:g};
 for(let j=0;j<160;j++)if(r[144+j]!==a[fo+j])return{return_u64:PENDING,kind:"REFUSE",stage:"frame",frame_prefix:j+1,frame_offset:fo};
 return{return_u64:(W(a,1744)+BigInt(fo)).toString(),kind:"FRAME_ADDRESS",stage:"address",frame_prefix:160,frame_offset:fo};
}
function id3(v){return{bytes:v.bytes,sha256:v.sha256,git_blob:v.git_blob};}
const cases=[],ids=new Set(),expectedCounts={FRAME_ADDRESS:0,REFUSE:0};
for(const[cid,row]of fixture.cases.entries()){
 assert(row.ordinal===cid&&!ids.has(row.id),"fixed unique corpus order");ids.add(row.id);
 const roots={},template=fixture.templates[row.template];
 for(const role of["authority","request"]){const old=M.bytes(template[role+"_hex"]),length=row.lengths[role];assert(Number.isSafeInteger(length)&&length>=0&&length<=1961,"fixed extent");roots[role]=Array(length).fill(0);for(let j=0;j<Math.min(length,old.length);j++)roots[role][j]=old[j];}
 for(const e of row.edits){assert(Object.hasOwn(roots,e.root),"fixed edit root");const old=M.bytes(template[e.root+"_hex"]),before=M.bytes(e.before_hex),after=M.bytes(e.after_hex);assert(e.offset>=0&&e.offset+after.length<=roots[e.root].length&&M.hex(old.slice(e.offset,e.offset+before.length))===e.before_hex,"entire frozen before span");for(let j=0;j<after.length;j++)roots[e.root][e.offset+j]=after[j];}
 for(const role of["authority","request"])assert(same(id3(I.identity(roots[role])),id3(row.input_identity[role])),"entire fixed input identity "+cid+"/"+role);
 const expected=relation(roots.authority,roots.request);
 assert(expected.return_u64===row.expected.return_u64&&expected.kind===row.expected.kind&&row.expected.stores===0&&row.expected.roots_unchanged===true,"independent relation agrees with fixed input plan "+cid);
 if(row.shared_backing){const o=row.shared_backing.request_authority_offset;assert(Number.isSafeInteger(o)&&o>=0&&o+roots.request.length<=roots.authority.length&&M.hex(roots.authority.slice(o,o+roots.request.length))===M.hex(roots.request),"exact shared readonly contents");}
 cases.push({ordinal:cid,id:row.id,roots,shared_backing:row.shared_backing??null,expected});expectedCounts[expected.kind]++;
}
assert(expectedCounts.FRAME_ADDRESS===45&&expectedCounts.REFUSE===417,"independent complete45/417 census");
const reachable=new Set(),todo=[ENTRY];while(todo.length){const n=todo.pop();if(reachable.has(n))continue;reachable.add(n);const f=program.functions[n];assert(f,"fixed called function");for(const b of Object.values(f.blocks))for(const ins of b.instructions){assert(!["store","copy_range","fill_range"].includes(ins.op),"reachable source zero writes");if(ins.op==="call")todo.push(ins.target);}}

const CHECK_FIELDS=["ordinal","id","return_u64","kind","complete_roots_unchanged","stores","ordered_load_bytes","instructions","blocks","observer_passed"];
const BOUNDS={fuel:65536,block_fuel:8192,instructions:27106,blocks:1267};
const SCOPE={
 proved:"Fixed complete input bytes and independent aggregate/selected-handle/frame relation; exact readonly backing/guards and full-u64 return; every recorded load and its source-function frequency; complete frame-comparison prefix; original block charges and canonical ledger-loan closure; two full raw byte identities and row order.",
 not_proved:"Complete preflight source-load order, chronology across separate memory and loan lists, physical address provenance, installed TLS or hardware state, native/guest execution, or process authority. These are not inferred from a data result.",
 actual_inputs:"No actual report, raw metadata, raw byte identity, or execution result is built into this static consumer."
};
function at(n){assert(Number.isSafeInteger(n)&&n>=0&&n<462,"fixed case ordinal");return cases[n];}
function guardLayout(c){
 const roots=[c.roots.authority,c.roots.request],guards=[],views={},backingHex=[];
 if(c.shared_backing){
  const first=16+c.ordinal%8,off=c.shared_backing.request_authority_offset;
  const h=M.hex([...Array(first).fill(165),...roots[0],...Array(17).fill(213)]);backingHex.push(h);
  for(let j=0;j<2;j++){const offset=first+(j?off:0);guards.push({offset,before_hex:h,after_hex:h});views[j]={backing:0,offset,length:roots[j].length,readonly:true,mutable:false};}
 }else for(let j=0;j<2;j++){
  const offset=16+(c.ordinal+j)%8,h=M.hex([...Array(offset).fill(160+j),...roots[j],...Array(17).fill(208+j)]);
  guards.push({offset,before_hex:h,after_hex:h});views[j]={backing:j,offset,length:roots[j].length,readonly:true,mutable:false};backingHex.push(h);
 }
 return{guards,views,backingHex};
}
function frameLoads(c){
 const v=[];for(let j=0;j<c.expected.frame_prefix;j++)v.push(["asr_frame_equal",0,c.expected.frame_offset+j,c.roots.authority[c.expected.frame_offset+j]],["asr_frame_equal",1,144+j,c.roots.request[144+j]]);
 return v;
}
function frameCheck(c,result){
 const actual=result.loads.filter(x=>x[0]==="asr_frame_equal");
 assert(same(actual,frameLoads(c)),"complete independently derived frame comparison prefix");
 const visits={};for(const[k,v]of Object.entries(result.block_visits))if(k.startsWith("asr_frame_equal:"))visits[k.slice(16)]=v;
 const n=c.expected.frame_prefix,wanted=n?{start:1,loop:n+(c.expected.kind==="FRAME_ADDRESS"?1:0),byte:n,[c.expected.kind==="FRAME_ADDRESS"?"yes":"no"]:1}:{};
 assert(same(visits,wanted),"exact frame-loop block multiplicity from the first actual mismatch");
}
function gateVisits(c,result){
 const visits={};for(const[k,v]of Object.entries(result.block_visits)){
  const fn=k.split(":")[0];assert(reachable.has(fn),"visited readonly call closure");
  if(fn===ENTRY){assert(v===1n,"nonloop gate block visited exactly once");visits[k.slice(ENTRY.length+1)]=1;}
 }
 const e=c.expected,wanted={start:1};
 if(e.stage==="shape")wanted.shape=1;
 else if(e.stage==="aggregate"){
  const prefix=Array.from({length:9},(_,j)=>"c"+j).concat("ledger");
  let seen=0;while(seen<prefix.length&&Object.hasOwn(visits,prefix[seen])){wanted[prefix[seen]]=1;seen++;}
  assert(seen>=1,"invalid aggregate still records first original preflight");wanted.invalid=1;
 }else{
  for(let j=0;j<9;j++)wanted["c"+j]=1;wanted.ledger=1;wanted.request_format=1;
  if(e.stage==="format")wanted.shape=1;
  else{
   wanted.selected=1;
   if(e.stage!=="selected"){
    for(let j=0;j<=(e.stage==="identity"?e.identity_group:3);j++)wanted["identity"+j]=1;
    if(e.stage!=="identity")wanted.frame=1;
   }
   wanted[e.stage==="address"?"address":"pending"]=1;
  }
 }
 assert(same(visits,wanted),"new gate branch-prefix multiplicities agree with independent input relation");
}
function inspectObservation(value,ordinal){
 const c=at(ordinal),v=dataObject(value);
 shape(v,["schema","call_ordinal","returned","record"],"exact original call envelope");
 assert(v.schema==="heptakernel.task-aggregate-selected-frame-source.actual-call.v1"&&v.call_ordinal===BigInt(ordinal),"original envelope schema and order");
 assert(v.returned===true,"unexpected SOURCE exception is retained evidence, not an ordinary refusal or fabricated returned context");
 const r=v.record;shape(r,["ordinal","id","entry","result","guards","counter_delta"],"complete ordinary gate record");
 assert(r.ordinal===BigInt(ordinal)&&r.id===c.id&&r.entry===ENTRY,"complete fixed case and entry");
 const g=guardLayout(c);assert(Array.isArray(r.guards)&&r.guards.length===2,"two original guards");
 for(let j=0;j<2;j++){shape(r.guards[j],["offset","before_hex","after_hex"],"exact complete original guard");N(r.guards[j].offset,4096,"exact guard offset");assert(same(r.guards[j],g.guards[j]),"complete immutable input and exact driver prefix/suffix/shared backing");}
 const result=r.result;shape(result,RESULT,"complete ordinary returned context");
 assert(Array.isArray(result.stores)&&result.stores.length===0&&Array.isArray(result.loads)&&result.loads.length<=3536,"zero stores and proved load bound");
 const checked=verifyReturned(result,r.counter_delta,program,ENTRY,g.views,g.backingHex,g.backingHex,BigInt(c.expected.return_u64),BOUNDS);
 assert(checked.loans===0n||checked.loans===1n,"at most one original ledger loan");
 const loans=checked.loans===0n?[]:[["borrow.read_range",1,null,0,640,128,ENTRY+":ledger"],["loan.end",1,ENTRY+":ledger"]];
 assert(same(result.loan_events,loans),"exact readonly ledger interval, source site and closure");
 gateVisits(c,result);frameCheck(c,result);
 const check={ordinal:BigInt(ordinal),id:c.id,return_u64:c.expected.return_u64,kind:c.expected.kind,complete_roots_unchanged:true,stores:0n,ordered_load_bytes:checked.loads,instructions:r.counter_delta.instructions,blocks:r.counter_delta.blocks,observer_passed:true};
 return{check,counter_delta:checked.delta,frames:checked.frames,frame_prefix:c.expected.frame_prefix,stage:c.expected.stage};
}
function inspectCheck(value,ordinal,summary){
 const v=dataObject(value),c=at(ordinal);shape(v,CHECK_FIELDS,"complete successful observer check");
 assert(v.ordinal===BigInt(ordinal)&&v.id===c.id&&v.observer_passed===true,"check fixed identity and ordinary success");
 assert(typeof v.return_u64==="string"&&/^(0|[1-9][0-9]*)$/.test(v.return_u64)&&BigInt(v.return_u64)<=U64,"full-width decimal return string");
 for(const k of["ordinal","stores","ordered_load_bytes","instructions","blocks"])N(v[k],65536,"exact check integer "+k);
 assert(summary&&same(v,summary.check),"all original check fields agree with independent complete observation");
 return v;
}
function completeIdentity(v,label){
 shape(v,["bytes","sha256","git_blob"],label);
 assert(Number.isSafeInteger(v.bytes)&&v.bytes>=0&&/^[0-9a-f]{64}$/.test(v.sha256)&&/^[0-9a-f]{40}$/.test(v.git_blob),label+" exact values");
 return v;
}
function counterZero(){return Object.fromEntries(COUNTERS.map(k=>[k,0n]));}

const makeFramer=eval("("+T.framer+")");
const JsSHA=(()=>{const module={exports:{}},exports=module.exports;eval(T.jssha);return module.exports;})();
assert(typeof JsSHA==="function","pinned incremental SHA implementation");
function inspectReport(reportText,reportIdentity){
 completeIdentity(reportIdentity,"entire original report identity");
 assert(typeof reportText==="string"&&reportText.endsWith("\n")&&same(id3(I.identity(reportText)),reportIdentity),"entire separately qualified report body");
 const rp=readLine(reportText.slice(0,-1)),r=rp.value;
 const rkeys=["schema","status","last_stage","fatal_error","tests_run","errors","failures","error_details","failure_details","inputs","expected_counts","actual_attempts","actual_returns","observer_passes","attempt_summaries","synthetic_observer_rejections","counters","bounds","static_gate_bound","files","scope","observer_scope","failure_scope","physical_origin_attested","hardware_tls_installed","native_or_guest_qualification","default_runtime_integrated"];
 shape(r,rkeys,"complete fixed driver report");
 assert(r.schema==="heptakernel.task-aggregate-selected-frame-source.actual-report.v1"&&r.status==="PASS"&&r.last_stage==="ordinary-source-completed"&&r.fatal_error===null&&r.tests_run===3n&&r.errors===0n&&r.failures===0n&&same(r.error_details,[])&&same(r.failure_details,[]),"actual ordinary SOURCE report successful");
 assert(r.actual_attempts===462n&&r.actual_returns===462n&&r.observer_passes===462n&&same(r.expected_counts,{cases:462,frame_addresses:45,refusals:417})&&Array.isArray(r.attempt_summaries)&&r.attempt_summaries.length===462,"complete actual report row census");
 shape(r.inputs,["subject","vm","fixture","abi","driver"],"all complete original input roles");
 for(const role of["subject","vm","fixture","abi","driver"])assert(same(r.inputs[role].identity,id3(I.identity(T[role]))),"report exact source dependency "+role);
 exactCounters(r.counters,"actual complete report counters");
 assert(r.counters.parses===1n&&r.counters.calls===462n&&r.counters.returns===462n&&r.counters.stores===0n,"one subject parse and all readonly calls");
 assert(same(r.bounds,{instructions:65536,blocks:8192,active_frames:4,component_bytes:131072,component_lines:4096,component_functions:32,blocks_per_function:96,instructions_per_block:64,physical_parameters:16,public_physical_parameters:6})&&same(r.static_gate_bound,{instructions:27106,blocks:1267,loads:3536,stores:0}),"original capacities and conservative per-call bound");
 for(const k of["physical_origin_attested","hardware_tls_installed","native_or_guest_qualification","default_runtime_integrated"])assert(r[k]===false,"original qualification boundary "+k);
 const negativeIds=["return","store","load-byte","guard","instruction-charge","loan-end","root-length","block-charge"];
 assert(Array.isArray(r.synthetic_observer_rejections)&&r.synthetic_observer_rejections.length===8,"eight source observer controls");
 r.synthetic_observer_rejections.forEach((x,j)=>{shape(x,["id","rejected","scope"],"source synthetic observer control");assert(x.id===negativeIds[j]&&x.rejected===true&&x.scope==="synthetic observer mutation only","source control identity and limited scope");});
 shape(r.files,["inputs.json","observations.jsonl","checks.jsonl","unittest.stdout.txt","unittest.stderr.txt","unittest.log"],"six driver files preceding report creation");
 return{report:r,report_numeric_tokens:rp.numbers.length};
}
function bindActual(b){
 shape(b,["schema","base","report_text","report_identity","root_source_review_identity","raw_metadata_index_identity","raw_files"],"explicit actual original binding");
 assert(b.schema==="heptakernel.selected-frame-original-data-binding.v1"&&typeof b.base==="string"&&b.base.startsWith("/")&&b.base.endsWith("/task-aggregate-selected-frame-v1-source-r1")&&!b.base.includes("//")&&!b.base.split("/").some(x=>x==="."||x===".."),"fixed actual fresh output base");
 for(const k of["report_identity","root_source_review_identity","raw_metadata_index_identity"])completeIdentity(b[k],k);
 const{report:r,report_numeric_tokens}=inspectReport(b.report_text,b.report_identity);
 const names=["observations.jsonl","checks.jsonl"];
 assert(Array.isArray(b.raw_files)&&b.raw_files.length===2,"two original metadata pairs");
 const pins=b.raw_files.map((p,j)=>{
  shape(p,["name","rows","before","after"],"complete original raw binding");assert(p.name===names[j]&&p.rows===462,"fixed raw order and rows");
  const reported=r.files[p.name];shape(reported,["path","identity","mode","before","after","rows"],"exact driver raw file record");
  assert(reported.path===b.base+"/"+p.name&&reported.rows===462n&&reported.mode===384n,"direct original output path, rows and mode");
  for(const side of["before","after"]){
   const s=reported[side];shape(s,["bytes","ctime_ns","device","inode","mode","mtime_ns","nlink","st_mode"],"complete eight raw stat fields");
   for(const k of Object.keys(s))assert(typeof s[k]==="bigint"&&s[k]>=0n&&s[k]<=U64,"exact unsigned raw stat integer "+k);
   assert(s.mode===384n&&s.st_mode===33152n&&s.nlink===1n&&s.bytes===reported.identity.bytes,"original regular0600 single-link raw");
   const m=p[side];shape(m,["path","identity","mode","nlink","version","original_response_identity"],"normalized original metadata "+side);
   completeIdentity(m.identity,"raw complete identity");completeIdentity(m.original_response_identity,"full original metadata reply identity");
   assert(m.path===reported.path&&m.mode===384&&m.nlink===1&&same(m.identity,reported.identity),"original raw metadata agrees with report");
   assert(m.identity.bytes>0&&m.identity.bytes<=462*(MAX_LINE+1)&&typeof m.version==="string"&&/^(0|[1-9][0-9]*):(0|[1-9][0-9]*):(0|[1-9][0-9]*):(0|[1-9][0-9]*):(0|[1-9][0-9]*)$/.test(m.version),"complete original stable-version spelling");
   const expected=[s.device,s.inode,s.bytes,s.mtime_ns,s.ctime_ns].map(String).join(":");
   assert(m.version===expected,"exact original version including wide nanosecond lexemes");
  }
  const stable=x=>({path:x.path,identity:x.identity,mode:x.mode,nlink:x.nlink,version:x.version});
  assert(same(stable(p.before),stable(p.after))&&same(reported.before,reported.after),"unchanged actual raw file across both captures");
  return{name:p.name,rows:p.rows,...p.before.identity,mode:384,version:p.before.version};
 });
 return{report:r,pins,report_numeric_tokens};
}
function createStream(binding,hooks={}){
 const{report,pins}=bindActual(binding);
 assert(hooks&&typeof hooks==="object"&&!Array.isArray(hooks)&&Object.keys(hooks).every(k=>["onObservationLine","onCheckLine"].includes(k))&&Object.values(hooks).every(x=>typeof x==="function"),"optional independent original-line callbacks only");
 const sums=counterZero();sums.parses=1n;
 const counts={observations:0,checks:0,frame_addresses:0,refusals:0,zero_store_calls:0},summaries=[],files=[];
 let phase=0,current=null,done=false,failed=false,numeric=0,wide=0,maxLine=0,maxChunk=0,maxFrames=0n;
 const protect=fn=>{assert(!done&&!failed,"single unfailed consumer");try{return fn();}catch(e){failed=true;throw e;}};
 function line(text,ordinal){
  const parsed=readLine(text);numeric+=parsed.numbers.length;wide+=parsed.numbers.filter(x=>BigInt(x.raw)>9007199254740991n).length;maxLine=Math.max(maxLine,text.length);
  if(phase===0){
   const s=inspectObservation(parsed.value,ordinal),attempt={...s.check,returned:true};
   assert(same(attempt,report.attempt_summaries[ordinal]),"complete original report attempt equals independent raw observation");
   summaries.push(s);for(const k of COUNTERS)sums[k]+=s.counter_delta[k];maxFrames=maxFrames>s.frames?maxFrames:s.frames;
   counts.observations++;counts[s.check.kind==="FRAME_ADDRESS"?"frame_addresses":"refusals"]++;counts.zero_store_calls++;
   if(hooks.onObservationLine)hooks.onObservationLine(text,ordinal);
  }else{
   inspectCheck(parsed.value,ordinal,summaries[ordinal]);counts.checks++;
   if(hooks.onCheckLine)hooks.onCheckLine(text,ordinal);
  }
  current.rows++;
 }
 return{
  begin:name=>protect(()=>{
   assert(current===null&&phase<2&&name===pins[phase].name,"one original stream at a time in fixed order");
   const p=pins[phase],sha=new JsSHA("SHA-256","UINT8ARRAY"),git=new JsSHA("SHA-1","UINT8ARRAY");git.update(Uint8Array.from("blob "+p.bytes+"\0",c=>c.charCodeAt(0)));
   current={pin:p,sha,git,bytes:0,rows:0,chunks:0,framer:makeFramer(MAX_LINE,462,line)};
   return{stream:name,expected_bytes:p.bytes,expected_rows:462};
  }),
  push:(chunk,offset)=>protect(()=>{
   assert(current&&chunk instanceof Uint8Array&&chunk.length>0&&chunk.length<=65536,"bounded original raw byte chunk");
   assert(Number.isSafeInteger(offset)&&offset===current.bytes&&offset+chunk.length<=current.pin.bytes,"contiguous original byte offsets");
   current.sha.update(chunk);current.git.update(chunk);current.bytes+=chunk.length;current.chunks++;maxChunk=Math.max(maxChunk,chunk.length);current.framer.push(chunk);
   return{stream:current.pin.name,bytes:current.bytes,rows:current.rows};
  }),
  end:()=>protect(()=>{
   assert(current&&current.bytes===current.pin.bytes&&current.rows===462,"complete raw byte and row counts");
   const framing=current.framer.finish(),got={name:current.pin.name,bytes:current.bytes,rows:current.rows,sha256:current.sha.getHash("HEX"),git_blob:current.git.getHash("HEX"),chunks:current.chunks};
   assert(framing.bytes===got.bytes&&framing.rows===462&&got.sha256===current.pin.sha256&&got.git_blob===current.pin.git_blob,"complete actual raw identity and final LF");
   files.push(got);current=null;phase++;return got;
  }),
  finish:()=>protect(()=>{
   assert(current===null&&phase===2&&files.length===2,"both complete original streams verified");
   assert(same(counts,{observations:462,checks:462,frame_addresses:45,refusals:417,zero_store_calls:462}),"independent complete finite census");
   assert(same(sums,report.counters)&&sums.loans_started===sums.loans_ended,"all original counters and one parse close exactly");
   summaries.length=0;done=true;
   return{schema:"heptakernel.selected-frame-original-data.actual-result.v1",status:"PASS_COMPLETE_ORIGINAL_BYTES_AND_BOUNDED_DATA_SEMANTICS",
    source_report_identity:binding.report_identity,root_source_review_identity:binding.root_source_review_identity,raw_metadata_index_identity:binding.raw_metadata_index_identity,
    files,counts,counters_decimal:Object.fromEntries(COUNTERS.map(k=>[k,sums[k].toString()])),numeric_tokens_preserved:numeric,numeric_tokens_above_js_safe_integer:wide,
    maximum_line_bytes:maxLine,maximum_chunk_bytes:maxChunk,maximum_actual_frames:Number(maxFrames),raw_bytes_retained_after_finish:0,retained_observation_summaries:0,
    source_pins:PINS,scope:SCOPE,process_originals:"Separately root-qualified report and metadata identities; this reader creates no H/process evidence.",
    compressed_byte_gate:"Opaque gzip capture, compressed identities, CRC and ISIZE are a separate preceding byte gate.",
    H_calls:0,subject_VM_or_native_executions:0};
  })
 };
}
return{
 schema:"heptakernel.selected-frame-original-data.consumer.v1",
 createStream,bindActual,inspectReport,inspectObservation,inspectCheck,readLine,
 componentCase:ordinal=>{const c=at(ordinal),g=guardLayout(c);return{ordinal:c.ordinal,id:c.id,authority_hex:M.hex(c.roots.authority),request_hex:M.hex(c.roots.request),shared_backing:c.shared_backing,expected:{...c.expected},guards:g.guards,expected_frame_loads:frameLoads(c)};},
 checkFramePrefix:(ordinal,result)=>frameCheck(at(ordinal),result),
 describe:()=>({source_pins:PINS,whole_preserved_data_helpers:helperSpans,raw_order:["observations.jsonl","checks.jsonl"],raw_rows:[462,462],frozen_cases:462,expected_counts:expectedCounts,maximum_chunk_bytes:65536,maximum_line_bytes:MAX_LINE,actual_binding:null,scope:SCOPE})
};
}
