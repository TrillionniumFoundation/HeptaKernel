function createOwnerIrqOriginalDataConsumer(T,I){
"use strict";
const PINS={"math":"96ee9bb667c7ac7162e8863df6148e9b4e6ed711","parent_reader":"8a4c3b4906054ef164db7195bc8293f511dec778","framer":"0f879ed57f82fa17e40e4167be38ae6d8a8f9582","jssha":"65dc584be7ff14356dd2a9936c37605141b28283","driver":"c08396e29fcc02de9da023779c7cb2d816810019","subject":"1355fe8e4ce8daeb8a868452f459ee4cbcfa2799","vm":"7704818d957f205892305e6d6560899382b31ce8","fixture":"310f65d3c0f751e471224b1440feeddb324141e2","abi":"53973c3f81b8c61092c85332a93b22db11d782b8"};
const assert=(v,s)=>{if(!v)throw Error("owner-irq-data: "+s);};
assert(T&&Object.keys(T).length===Object.keys(PINS).length&&Object.keys(T).every(role=>Object.hasOwn(PINS,role)),"exact complete material role count");
for(const[role,pin]of Object.entries(PINS))assert(typeof T[role]==="string"&&I.gitBlob(T[role])===pin,"fixed complete public material "+role);
T=Object.freeze({...T});
const M=eval("("+T.math+")")(I),need=M.need,same=M.same,shape=M.shape,N=M.integer,U64=(1n<<64n)-1n;
const COUNTERS=["parses","calls","returns","instructions","blocks","internal_calls","loads","stores","loans_started","loans_ended"],RESULT=["return","active_loans_final","instructions","blocks","loads","stores","memory_events","loan_events","block_visits","active_frames_max","loans_started","loans_ended","instruction_fuel","block_fuel","root_lengths"],ENTRY="native_task_owner_irq_eligibility_v1",ROOTS=["binding","request","raw"],MAX_LINE=6971989;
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
assert(fixture.schema==="heptakernel.owner-irq-eligibility-cases.v1"&&fixture.cases.length===782,"all782 complete frozen inputs");
assert(abi.source_identity.git_blob===PINS.subject&&abi.finite_data.cases.git_blob===PINS.fixture,"exact subject/ABI/corpus closure");
assert(abi.export.name===ENTRY&&abi.export.physical_words===6&&abi.export.result_type==="u32"&&abi.export.effect_mask===10,"fixed readonly public6 u32 contract");
function id3(v){return{bytes:v.bytes,sha256:v.sha256,git_blob:v.git_blob};}
function independentIrqEligibilityData(B,Q,R){
 const rejected=s=>({status_u32:s,stores:0,all_roots_unchanged:true,physical_origin_proved:false,real_irq_return_ready:false});
 if(!(B instanceof Uint8Array)||!(Q instanceof Uint8Array)||!(R instanceof Uint8Array))throw Error("three readonly finite byte images");
 if(B.length!==464||Q.length!==304||R.length!==160)return rejected(1);
 const v=a=>new DataView(a.buffer,a.byteOffset,a.byteLength),bv=v(B),qv=v(Q),rv=v(R);
 const b=p=>bv.getBigUint64(p,true),q=p=>qv.getBigUint64(p,true),r=p=>rv.getBigUint64(p,true);
 if(b(0)!==3552848952062857032n||b(8)!==1n||b(144)!==0n||b(152)!==0n)return rejected(2);
 const generation=b(16),epoch=b(32);
 if(generation!==b(24)||epoch===0n||epoch!==b(40)||generation>18446744073709551613n||b(136)!==generation+1n)return rejected(3);
 const ceiling=1073741824n,physical=[b(88),b(96)],tops=[b(104),b(112)],cells=[b(48),b(56),b(64)],mapping=[b(72),b(80)];
 const windows=[];
 for(let i=0;i<2;i++){
  if(tops[i]<=16376n||tops[i]>ceiling||tops[i]%8n!==0n||physical[i]===0n||physical[i]%8n!==0n)return rejected(4);
  const low=tops[i]-16376n,high=tops[i];
  if(physical[i]<low||physical[i]>high-160n)return rejected(4);
  windows.push({low,high});
 }
 const intersects=(a,b)=>a.low<b.high&&b.low<a.high;
 if(intersects(windows[0],windows[1]))return rejected(4);
 for(let i=0;i<3;i++){
  const c=cells[i];
  if(c===0n||c%8n!==0n||c>ceiling-8n||cells.slice(0,i).includes(c))return rejected(4);
  if(windows.some(w=>intersects({low:c,high:c+8n},w)))return rejected(4);
 }
 if(!((mapping[0]===0n&&mapping[1]===1n)||(mapping[0]===1n&&mapping[1]===0n)))return rejected(4);
 const active=generation%2n===0n?0:1,target=1-active,observed=[b(120),b(128)];
 if(observed[active]!==0n||observed[target]!==physical[target])return rejected(4);
 if(q(32)!==mapping[target]||physical[target]%16n!==0n)return rejected(4);
 if(q(0)!==3544425563450458440n||q(8)!==1n||q(128)!==0n||q(136)!==0n)return rejected(5);
 if(!Q.every((byte,i)=>byte===B[160+i]))return rejected(6);
 if(!R.every((byte,i)=>byte===Q[144+i]))return rejected(7);
 const top=140737488355328n;
 if(r(120)===0n||r(120)>=top)return rejected(8);
 if(r(144)===0n||r(144)>=top)return rejected(9);
 if(r(128)!==67n||r(152)!==59n)return rejected(10);
 const flags=r(136);
 if((flags|2428887n)!==2428887n||(flags&514n)!==514n)return rejected(11);
 return{...rejected(0),derived:{old_generation:String(generation),next_generation:String(generation+1n),binding_epoch:String(epoch),target_physical_slot:target,target_logical_slot:String(mapping[target]),slot_cell_u64:String(cells[target+1]),physical_frame_u64:String(physical[target]),physical_stack_top_u64:String(tops[target])}};
}
function prefix(left,at,right,bt,n){for(let j=0;j<n;j++)if(left[at+j]!==right[bt+j])return j+1;return n;}
function relation(roots){
 const v=independentIrqEligibilityData(...ROOTS.map(n=>Uint8Array.from(roots[n])));
 const s=v.status_u32,request_started=s===0||s>=6,raw_started=s===0||s>=7;
 return{...v,request_started,raw_started,request_prefix:request_started?prefix(roots.binding,160,roots.request,0,304):0,raw_prefix:raw_started?prefix(roots.raw,0,roots.request,144,160):0};
}
const images=Object.create(null),referenced=new Set();
assert(Object.keys(fixture.images).length===1082,"all1082 complete input images");
for(const[key,v]of Object.entries(fixture.images)){
 assert(same(Object.keys(v).sort(),["hex","hex_text_identity","raw_bytes"]),"complete image fields");
 const bytes=M.bytes(v.hex);
 assert(Number.isSafeInteger(v.raw_bytes)&&bytes.length===v.raw_bytes&&bytes.length<=512,"bounded whole image");
 assert(same(I.identity(v.hex),v.hex_text_identity)&&v.hex_text_identity.git_blob===key,"whole ASCII image identity");
 images[key]=bytes;
}
const cases=[],ids=new Set(),expectedCounts={data_eligible:0,ordinary_refusals:0,by_status:{}};
let aliasCases=0,retainedPlanCases=0;
for(const[ordinal,row]of fixture.cases.entries()){
 assert(typeof row.id==="string"&&!ids.has(row.id),"fixed unique original order");ids.add(row.id);
 assert(same(Object.keys(row).sort(),["expected","id","input","origin"]),"complete row fields");
 assert(same(Object.keys(row.input).sort(),["binding_image","layout","raw_image","request_image"]),"three exact input roles");
 const roots={};for(const name of ROOTS){const key=row.input[name+"_image"];assert(Object.hasOwn(images,key),"full referenced input image");referenced.add(key);roots[name]=images[key];}
 const expected=relation(roots),claimed=Object.fromEntries(Object.entries(row.expected).filter(([k])=>k!=="reason"));
 const {request_started,raw_started,request_prefix,raw_prefix,...semantic}=expected;
 assert(same(semantic,claimed),"independent full input relation and derived tuple "+ordinal);
 let shared=null;
 if(row.input.layout!==null){
  const layout=row.input.layout;aliasCases++;
  assert(same(Object.keys(layout).sort(),["backing_image","guards_preserved","kind","physical_pointer_origin","views"])&&layout.kind==="one-backing-readonly-subviews"&&layout.guards_preserved===true&&layout.physical_pointer_origin===false,"complete readonly alias layout");
  assert(Object.hasOwn(images,layout.backing_image)&&same(Object.keys(layout.views).sort(),ROOTS.slice().sort()),"complete alias backing and all views");
  referenced.add(layout.backing_image);shared={backing:images[layout.backing_image],views:layout.views};
  for(const name of ROOTS){const v=layout.views[name];assert(same(Object.keys(v).sort(),["length","offset"])&&Number.isSafeInteger(v.offset)&&v.offset>=0&&v.length===roots[name].length&&v.offset+v.length<=shared.backing.length&&same(shared.backing.slice(v.offset,v.offset+v.length),roots[name]),"entire coherent shared readonly root");}
 }
 if(row.origin.kind==="frozen-owner-plan-success")retainedPlanCases++;
 cases.push({ordinal,id:row.id,roots,shared,expected});
 expectedCounts[expected.status_u32===0?"data_eligible":"ordinary_refusals"]++;
 const s=String(expected.status_u32);expectedCounts.by_status[s]=(expectedCounts.by_status[s]||0)+1;
}
assert(same([...referenced].sort(),Object.keys(images).sort()),"every complete original image referenced");
assert(aliasCases===7&&retainedPlanCases===71&&expectedCounts.data_eligible===162&&expectedCounts.ordinary_refusals===620&&same(expectedCounts.by_status,fixture.counts.by_status),"independent entire782 census");
const reachable=new Set(),todo=[ENTRY];while(todo.length){const n=todo.pop();if(reachable.has(n))continue;reachable.add(n);const f=program.functions[n];assert(f,"fixed complete called function");for(const b of Object.values(f.blocks))for(const ins of b.instructions){assert(!["store","copy_range","fill_range","borrow.read","borrow.read_range","end"].includes(ins.op),"readonly source has no write or loan operations");if(ins.op==="call")todo.push(ins.target);}}
assert(reachable.size===7&&Object.keys(program.functions).length===7,"complete seven-function call closure");
const CHECK_FIELDS=["ordinal","id","status_u32","complete_roots_unchanged","stores","ordered_load_bytes","instructions","blocks","internal_calls","request_compare_bytes","raw_compare_bytes","observer_passed","physical_origin_attested","real_irq_return_ready","call_ordinal"];
const BOUNDS={fuel:65536,block_fuel:8192,instructions:8160,blocks:1020};
const SCOPE={
 proved:"Fixed complete B464/Q304/raw160 input bytes and independent data predicate; exact three readonly views, complete physical backings and guards including seven coherent aliases; full-u32 status; every recorded load byte and source-function frequency; complete304/160 comparison prefixes and their exact loop multiplicities; original block/call/return charges; zero stores and loans; complete raw byte identities and row order.",
 not_proved:"Complete preflight source-load chronology, cross-function comparison interleaving, same prior owner-plan/gate success, authentic physical capture address or stability, current physical owner transaction, live IRQ state, process authority, native or guest behavior. A u32 status is not a callback pointer.",
 actual_inputs:"No actual report, raw metadata, raw byte identity, successful VM context or execution result is built into this consumer."
};
function at(n){assert(Number.isSafeInteger(n)&&n>=0&&n<782,"fixed original case ordinal");return cases[n];}
function guardLayout(c){
 const guards=[],views={},reportedViews=[],backingHex=[];
 if(c.shared){
  const prefix=16+c.ordinal%8,h=M.hex([...Array(prefix).fill(165),...c.shared.backing,...Array(17).fill(213)]);backingHex.push(h);
  for(let j=0;j<3;j++){const name=ROOTS[j],offset=prefix+c.shared.views[name].offset,length=c.roots[name].length;guards.push({offset,before_hex:h,after_hex:h});views[j]={backing:0,offset,length,readonly:true,mutable:false};reportedViews.push({root:j,backing_index:0,offset,length,readonly:true});}
 }else for(let j=0;j<3;j++){
  const name=ROOTS[j],offset=16+(c.ordinal+j)%8,length=c.roots[name].length,h=M.hex([...Array(offset).fill(160+j),...c.roots[name],...Array(17).fill(208+j)]);
  guards.push({offset,before_hex:h,after_hex:h});views[j]={backing:j,offset,length,readonly:true,mutable:false};reportedViews.push({root:j,backing_index:j,offset,length,readonly:true});backingHex.push(h);
 }
 return{guards,views,reportedViews,backingHex};
}
function comparisonLoads(c,kind){
 const request=kind==="request",n=request?c.expected.request_prefix:c.expected.raw_prefix,fn=request?"oir_request_equal":"asr_frame_equal",left=request?"binding":"raw",leftRoot=request?0:2,leftAt=request?160:0,rightAt=request?0:144,out=[];
 for(let j=0;j<n;j++)out.push([fn,leftRoot,leftAt+j,c.roots[left][leftAt+j]],[fn,1,rightAt+j,c.roots.request[rightAt+j]]);
 return out;
}
function comparisonCheck(c,result){
 for(const kind of["request","raw"]){
  const fn=kind==="request"?"oir_request_equal":"asr_frame_equal",n=kind==="request"?c.expected.request_prefix:c.expected.raw_prefix,match=c.expected.status_u32!==(kind==="request"?6:7);
  const actual=result.loads.filter(x=>x[0]===fn),wanted=comparisonLoads(c,kind);
  assert(same(actual,wanted),"entire independent "+kind+" first-mismatch byte sequence");
  const visits={};for(const[k,v]of Object.entries(result.block_visits))if(k.startsWith(fn+":"))visits[k.slice(fn.length+1)]=v;
  const expected=n?{start:1,loop:n+(match?1:0),byte:n,[match?"yes":"no"]:1}:{};
  assert(same(visits,expected),"exact "+kind+" comparison-loop block multiplicity");
 }
}
function inspectException(value,ordinal){
 const v=dataObject(value),c=at(ordinal);
 shape(v,["schema","call_ordinal","returned","record"],"complete original exception envelope");
 assert(v.schema==="heptakernel.task-owner-irq-eligibility-source.actual-call.v1"&&v.call_ordinal===BigInt(ordinal)&&v.returned===false,"original exception ordinal and schema");
 const r=v.record;shape(r,["ordinal","id","entry","views","guards","counter_delta","exception","failure_context_returned"],"actual exception record has no returned context");
 assert(r.ordinal===BigInt(ordinal)&&r.id===c.id&&r.entry===ENTRY&&r.failure_context_returned===false&&!Object.hasOwn(r,"result"),"no fabricated successful failure context");
 shape(r.exception,["type","module","message","traceback"],"entire original exception");
 for(const k of["type","module","message","traceback"])assert(typeof r.exception[k]==="string","original exception string "+k);
 exactCounters(r.counter_delta,"original exception counter delta");
 assert(Array.isArray(r.views)&&r.views.length===3&&Array.isArray(r.guards)&&r.guards.length===3,"all original failure views/backings retained");
 return{schema:"heptakernel.owner-irq-original-data.exception-evidence.v1",qualification:"FAIL_NOT_AN_ORDINARY_RETURN",ordinal,id:c.id,original_envelope:v,source_context_present:false,source_context_synthesized:false,canonical_original_line_identity:id3(I.identity(M.stringify(v)))};
}
function inspectObservation(value,ordinal){
 const c=at(ordinal),v=dataObject(value);
 shape(v,["schema","call_ordinal","returned","record"],"exact original IRQ call envelope");
 assert(v.schema==="heptakernel.task-owner-irq-eligibility-source.actual-call.v1"&&v.call_ordinal===BigInt(ordinal),"original envelope schema and order");
 if(v.returned===false){const original=inspectException(v,ordinal),error=new Error("owner-irq-data: actual SOURCE exception preserved; not qualified as ordinary return");error.original_failure=original;throw error;}
 assert(v.returned===true,"canonical true returned flag");
 const r=v.record;shape(r,["ordinal","id","entry","views","result","guards","counter_delta"],"complete ordinary IRQ record");
 assert(r.ordinal===BigInt(ordinal)&&r.id===c.id&&r.entry===ENTRY,"complete fixed case identity and entry");
 const g=guardLayout(c);
 assert(Array.isArray(r.guards)&&r.guards.length===3&&Array.isArray(r.views)&&r.views.length===3,"all three actual views and backings");
 for(let j=0;j<3;j++){
  shape(r.guards[j],["offset","before_hex","after_hex"],"exact complete original guard");N(r.guards[j].offset,4096,"full guard offset");
  shape(r.views[j],["root","backing_index","offset","length","readonly"],"complete original readonly view");
  for(const k of["root","backing_index","offset","length"])N(r.views[j][k],4096,"strict view integer "+k);
  assert(same(r.guards[j],g.guards[j])&&same(r.views[j],g.reportedViews[j]),"whole immutable root/backing/prefix/suffix and coherent readonly alias");
 }
 const result=r.result;shape(result,RESULT,"complete actual returned context");
 N(result.return,4294967295,"full original u32 return");N(result.active_frames_max,3,"component three-frame bound");
 assert(Array.isArray(result.stores)&&result.stores.length===0&&Array.isArray(result.loads)&&result.loads.length<=1304,"zero stores and proved load bound");
 assert(Array.isArray(result.loan_events)&&result.loan_events.length===0&&result.loans_started===0n&&result.loans_ended===0n&&result.active_loans_final===0n,"zero loan operations and active loans");
 for(const site of Object.keys(result.block_visits)){assert(site.includes(":")&&reachable.has(site.split(":")[0]),"visited exact readonly call closure");}
 const checked=verifyReturned(result,r.counter_delta,program,ENTRY,g.views,g.backingHex,g.backingHex,BigInt(c.expected.status_u32),BOUNDS);
 assert(checked.stores===0n&&checked.loans===0n,"returned source confirms zero writes and loans");
 comparisonCheck(c,result);
 const check={ordinal:BigInt(ordinal),id:c.id,status_u32:BigInt(c.expected.status_u32),complete_roots_unchanged:true,stores:0n,ordered_load_bytes:checked.loads,instructions:r.counter_delta.instructions,blocks:r.counter_delta.blocks,internal_calls:r.counter_delta.internal_calls,request_compare_bytes:BigInt(c.expected.request_prefix),raw_compare_bytes:BigInt(c.expected.raw_prefix),observer_passed:true,physical_origin_attested:false,real_irq_return_ready:false,call_ordinal:BigInt(ordinal)};
 return{check,counter_delta:checked.delta,frames:checked.frames,request_prefix:c.expected.request_prefix,raw_prefix:c.expected.raw_prefix};
}
function inspectCheck(value,ordinal,summary){
 const v=dataObject(value),c=at(ordinal);shape(v,CHECK_FIELDS,"complete successful IRQ observer check");
 assert(v.ordinal===BigInt(ordinal)&&v.call_ordinal===BigInt(ordinal)&&v.id===c.id&&v.observer_passed===true,"fixed check identity and ordinary observer pass");
 for(const k of["ordinal","call_ordinal","status_u32","stores","ordered_load_bytes","instructions","blocks","internal_calls","request_compare_bytes","raw_compare_bytes"])N(v[k],65536,"exact check integer "+k);
 assert(v.complete_roots_unchanged===true&&v.physical_origin_attested===false&&v.real_irq_return_ready===false,"readonly proof and original physical boundaries");
 assert(summary&&same(v,summary.check),"all original check fields equal independent complete observation");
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
function originalIdentity(v,label){
 shape(v,["bytes","sha256","git_blob"],label);N(v.bytes,Number.MAX_SAFE_INTEGER,label+" exact byte count");
 assert(typeof v.sha256==="string"&&/^[0-9a-f]{64}$/.test(v.sha256)&&typeof v.git_blob==="string"&&/^[0-9a-f]{40}$/.test(v.git_blob),label+" full digests");return v;
}
function originalStat(v,identity,label){
 shape(v,["bytes","ctime_ns","device","inode","mode","mtime_ns","nlink","st_mode"],label);
 for(const k of Object.keys(v))assert(typeof v[k]==="bigint"&&v[k]>=0n&&v[k]<=U64,label+" exact unsigned integer "+k);
 assert(v.mode===384n&&v.st_mode===33152n&&v.nlink===1n&&v.bytes===identity.bytes,label+" complete regular0600 single-link identity");
 return v;
}
function originalPath(path,label){assert(typeof path==="string"&&path.startsWith("/")&&!path.includes("//")&&!path.split("/").some(x=>x==="."||x==="..")&&!/[\r\n\u0000]/.test(path),label+" absolute original path");return path;}
function inspectReport(reportText,reportIdentity){
 completeIdentity(reportIdentity,"entire original report identity");
 assert(typeof reportText==="string"&&reportText.endsWith("\n")&&same(id3(I.identity(reportText)),reportIdentity),"entire independently qualified original report body");
 const rp=readLine(reportText.slice(0,-1)),r=rp.value;
 const rkeys=["schema","status","last_stage","fatal_error","tests_run","errors","failures","error_details","failure_details","inputs","expected_counts","actual_attempts","actual_returns","observer_passes","actual_by_status","attempt_summaries","synthetic_observer_rejections","counters","bounds","static_IRQ_bound","files","scope","observer_scope","failure_scope","same_plan_gate_precondition_proved","physical_origin_attested","owner_transaction_proved","IRQ_live_state_proved","real_irq_return_ready","native_or_guest_qualification","default_runtime_integrated"];
 shape(r,rkeys,"complete fixed IRQ driver report");
 assert(r.schema==="heptakernel.task-owner-irq-eligibility-source.actual-report.v1"&&r.status==="PASS"&&r.last_stage==="ordinary-source-completed"&&r.fatal_error===null&&r.tests_run===3n&&r.errors===0n&&r.failures===0n&&same(r.error_details,[])&&same(r.failure_details,[]),"actual ordinary SOURCE report successful");
 const planned={cases:782,ordinary_returns:782,data_eligible:162,ordinary_refusals:620,VM_calls:782,VM_returns:782,stores:0,loans_started:0,loans_ended:0,by_status:expectedCounts.by_status};
 assert(r.actual_attempts===782n&&r.actual_returns===782n&&r.observer_passes===782n&&same(r.expected_counts,planned)&&same(r.actual_by_status,expectedCounts.by_status)&&Array.isArray(r.attempt_summaries)&&r.attempt_summaries.length===782,"complete actual report census");
 shape(r.inputs,["subject","vm","fixture","abi","driver"],"all complete actual input roles");
 const basenames={subject:"task-owner-irq-eligibility-v1.hepta",vm:"aggregate-owner-source-vm.py",fixture:"task-owner-irq-eligibility-v1-cases.json",abi:"task-owner-irq-eligibility-v1-abi.json"};let inputDirectory=null;
 for(const role of["subject","vm","fixture","abi","driver"]){
  const x=r.inputs[role];shape(x,["path","identity","before","after","complete",...(role==="driver"?["identity_source"]:[])],"complete original input record "+role);
  originalPath(x.path,"original input "+role);originalIdentity(x.identity,"original input identity "+role);
  assert(x.complete===true&&same(x.identity,id3(I.identity(T[role]))),"entire frozen input bytes "+role);
  originalStat(x.before,x.identity,"input before "+role);originalStat(x.after,x.identity,"input after "+role);
  assert(same(x.before,x.after),"complete original input unchanged "+role);
  if(role==="driver")assert(x.identity_source==="actual self-read; root dispatch must bind the frozen full driver","original self-read boundary");
  else{assert(x.path.endsWith("/"+basenames[role]),"exact frozen material basename");const dir=x.path.slice(0,-basenames[role].length-1);if(inputDirectory===null)inputDirectory=dir;else assert(dir===inputDirectory,"four exact materials share one input directory");}
 }
 exactCounters(r.counters,"complete actual report counters");
 assert(r.counters.parses===1n&&r.counters.calls===782n&&r.counters.returns===782n&&r.counters.stores===0n&&r.counters.loans_started===0n&&r.counters.loans_ended===0n,"one parse/all782 readonly calls/zero stores and loans");
 assert(same(r.bounds,{instructions:65536,blocks:8192,active_frames:4,component_bytes:131072,component_lines:4096,component_functions:32,blocks_per_function:96,instructions_per_block:64,physical_parameters:16,public_physical_parameters:6})&&same(r.static_IRQ_bound,{instructions:8160,blocks:1020,loads:1304,stores:0,active_frames:3}),"original capacities and conservative component bound");
 for(const k of["same_plan_gate_precondition_proved","physical_origin_attested","owner_transaction_proved","IRQ_live_state_proved","real_irq_return_ready","native_or_guest_qualification","default_runtime_integrated"])assert(r[k]===false,"original qualification boundary "+k);
 for(const k of["scope","observer_scope","failure_scope"]){const m=T.driver.slice(T.driver.indexOf("    report = {")).match(new RegExp('"'+k+'": "([^"]*)"'));assert(m&&r[k]===m[1],"exact frozen producer scope text "+k);}
 const negativeIds=["return-status","return-pointer","guard-byte","readonly-view","shared-provenance","root-length","load-byte","load-source","load-offset","request-order","raw-order","write-event","loan-event","fuel","active-frames","block-count","counter-call","counter-bool","extra-field","boolean-return","shape-refusal/guard-byte","shape-refusal/fabricated-load"];
 assert(Array.isArray(r.synthetic_observer_rejections)&&r.synthetic_observer_rejections.length===22,"all22 actual observer controls");
 r.synthetic_observer_rejections.forEach((x,j)=>{shape(x,["id","rejected","scope"],"actual source observer control");assert(x.id===negativeIds[j]&&x.rejected===true&&x.scope==="synthetic observer mutation only","source control identity and limited scope");});
 shape(r.files,["inputs.json","observations.jsonl","checks.jsonl","unittest.stdout.txt","unittest.stderr.txt","unittest.log"],"six output files before report creation");
 for(const[name,x]of Object.entries(r.files)){
  shape(x,["path","identity","mode","before","after","rows"],"complete original output record "+name);originalPath(x.path,"output "+name);originalIdentity(x.identity,"output identity "+name);
  assert(x.path.endsWith("/"+name)&&x.mode===384n,"original direct output basename/mode");
  originalStat(x.before,x.identity,"output before "+name);originalStat(x.after,x.identity,"output after "+name);assert(same(x.before,x.after),"full output unchanged "+name);
  assert(x.rows===(name.endsWith(".jsonl")?782n:null),"exact raw-only LF row count "+name);
 }
 const reconstructedInputs=M.stringify({schema:"heptakernel.task-owner-irq-eligibility-source.inputs.v1",inputs:r.inputs})+"\n";
 assert(same(id3(I.identity(reconstructedInputs)),r.files["inputs.json"].identity),"entire original inputs JSON identity reconstructed losslessly from actual report");
 return{report:r,report_numeric_tokens:rp.numbers.length};
}
function bindActual(b){
 shape(b,["schema","base","report_text","report_identity","root_source_review_identity","raw_metadata_index_identity","raw_files"],"explicit actual original binding");
 assert(b.schema==="heptakernel.owner-irq-original-data-binding.v1"&&typeof b.base==="string"&&b.base.startsWith("/")&&b.base.endsWith("/task-owner-irq-eligibility-v1-source-r1")&&!b.base.includes("//")&&!b.base.split("/").some(x=>x==="."||x===".."),"fixed actual fresh output base");
 for(const k of["report_identity","root_source_review_identity","raw_metadata_index_identity"])completeIdentity(b[k],k);
 const{report:r,report_numeric_tokens}=inspectReport(b.report_text,b.report_identity);
 for(const[name,x]of Object.entries(r.files))assert(x.path===b.base+"/"+name,"all six actual output paths belong to the bound base");
 const names=["observations.jsonl","checks.jsonl"];
 assert(Array.isArray(b.raw_files)&&b.raw_files.length===2,"two original metadata pairs");
 const pins=b.raw_files.map((p,j)=>{
  shape(p,["name","rows","before","after"],"complete original raw binding");assert(p.name===names[j]&&p.rows===782,"fixed raw order and rows");
  const reported=r.files[p.name];shape(reported,["path","identity","mode","before","after","rows"],"exact driver raw file record");
  assert(reported.path===b.base+"/"+p.name&&reported.rows===782n&&reported.mode===384n,"direct original output path, rows and mode");
  for(const side of["before","after"]){
   const s=reported[side];shape(s,["bytes","ctime_ns","device","inode","mode","mtime_ns","nlink","st_mode"],"complete eight raw stat fields");
   for(const k of Object.keys(s))assert(typeof s[k]==="bigint"&&s[k]>=0n&&s[k]<=U64,"exact unsigned raw stat integer "+k);
   assert(s.mode===384n&&s.st_mode===33152n&&s.nlink===1n&&s.bytes===reported.identity.bytes,"original regular0600 single-link raw");
   const m=p[side];shape(m,["path","identity","mode","nlink","version","original_response_identity"],"normalized original metadata "+side);
   completeIdentity(m.identity,"raw complete identity");completeIdentity(m.original_response_identity,"full original metadata reply identity");
   assert(m.path===reported.path&&m.mode===384&&m.nlink===1&&same(m.identity,reported.identity),"original raw metadata agrees with report");
   assert(m.identity.bytes>0&&m.identity.bytes<=782*(MAX_LINE+1)&&typeof m.version==="string"&&/^(0|[1-9][0-9]*):(0|[1-9][0-9]*):(0|[1-9][0-9]*):(0|[1-9][0-9]*):(0|[1-9][0-9]*)$/.test(m.version),"complete original stable-version spelling");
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
 const boundIdentities={report:{...binding.report_identity},sourceReview:{...binding.root_source_review_identity},rawMetadata:{...binding.raw_metadata_index_identity}};
 assert(hooks&&typeof hooks==="object"&&!Array.isArray(hooks)&&Object.keys(hooks).every(k=>["onObservationLine","onCheckLine"].includes(k))&&Object.values(hooks).every(x=>typeof x==="function"),"optional independent original-line callbacks only"); hooks=Object.freeze({...hooks});
 const sums=counterZero();sums.parses=1n;
 const counts={observations:0,checks:0,data_eligible:0,ordinary_refusals:0,zero_store_calls:0,zero_loan_calls:0,by_status:{}},summaries=[],files=[];
 let phase=0,current=null,done=false,failed=false,numeric=0,wide=0,maxLine=0,maxChunk=0,maxFrames=0n;
 const protect=fn=>{assert(!done&&!failed,"single unfailed consumer");try{return fn();}catch(e){failed=true;throw e;}};
 function line(text,ordinal){
  const parsed=readLine(text);numeric+=parsed.numbers.length;wide+=parsed.numbers.filter(x=>BigInt(x.raw)>9007199254740991n).length;maxLine=Math.max(maxLine,text.length);
  if(phase===0){
   const s=inspectObservation(parsed.value,ordinal),attempt={...s.check,returned:true};
   assert(same(attempt,report.attempt_summaries[ordinal]),"complete original report attempt equals independent raw observation");
   summaries.push(s);for(const k of COUNTERS)sums[k]+=s.counter_delta[k];maxFrames=maxFrames>s.frames?maxFrames:s.frames;
   counts.observations++;counts[s.check.status_u32===0n?"data_eligible":"ordinary_refusals"]++;counts.zero_store_calls++;counts.zero_loan_calls++;const status=String(s.check.status_u32);counts.by_status[status]=(counts.by_status[status]||0)+1;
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
   current={pin:p,sha,git,bytes:0,rows:0,chunks:0,framer:makeFramer(MAX_LINE,782,line)};
   return{stream:name,expected_bytes:p.bytes,expected_rows:782};
  }),
  push:(chunk,offset)=>protect(()=>{
   assert(current&&chunk instanceof Uint8Array&&chunk.length>0&&chunk.length<=65536,"bounded original raw byte chunk");
   assert(Number.isSafeInteger(offset)&&offset===current.bytes&&offset+chunk.length<=current.pin.bytes,"contiguous original byte offsets");
   current.sha.update(chunk);current.git.update(chunk);current.bytes+=chunk.length;current.chunks++;maxChunk=Math.max(maxChunk,chunk.length);current.framer.push(chunk);
   return{stream:current.pin.name,bytes:current.bytes,rows:current.rows};
  }),
  end:()=>protect(()=>{
   assert(current&&current.bytes===current.pin.bytes&&current.rows===782,"complete raw byte and row counts");
   const framing=current.framer.finish(),got={name:current.pin.name,bytes:current.bytes,rows:current.rows,sha256:current.sha.getHash("HEX"),git_blob:current.git.getHash("HEX"),chunks:current.chunks};
   assert(framing.bytes===got.bytes&&framing.rows===782&&got.sha256===current.pin.sha256&&got.git_blob===current.pin.git_blob,"complete actual raw identity and final LF");
   files.push(got);current=null;phase++;return got;
  }),
  finish:()=>protect(()=>{
   assert(current===null&&phase===2&&files.length===2,"both complete original streams verified");
   assert(same(counts,{observations:782,checks:782,data_eligible:162,ordinary_refusals:620,zero_store_calls:782,zero_loan_calls:782,by_status:expectedCounts.by_status}),"independent complete finite census");
   assert(same(sums,report.counters)&&sums.stores===0n&&sums.loans_started===0n&&sums.loans_ended===0n,"all original counters and one parse close exactly");
   summaries.length=0;done=true;
   return{schema:"heptakernel.owner-irq-original-data.actual-result.v1",status:"PASS_COMPLETE_ORIGINAL_BYTES_AND_BOUNDED_DATA_SEMANTICS",
    source_report_identity:boundIdentities.report,root_source_review_identity:boundIdentities.sourceReview,raw_metadata_index_identity:boundIdentities.rawMetadata,
    files,counts,counters_decimal:Object.fromEntries(COUNTERS.map(k=>[k,sums[k].toString()])),numeric_tokens_preserved:numeric,numeric_tokens_above_js_safe_integer:wide,
    maximum_line_bytes:maxLine,maximum_chunk_bytes:maxChunk,maximum_actual_frames:Number(maxFrames),raw_bytes_retained_after_finish:0,retained_observation_summaries:0,
    source_pins:{...PINS},scope:{...SCOPE},process_originals:"Separately root-qualified report and metadata identities; this reader creates no H/process evidence.",
    compressed_byte_gate:"Opaque gzip capture, compressed identities, CRC and ISIZE are a separate preceding byte gate.",
    H_calls:0,subject_VM_or_native_executions:0};
  })
 };
}
return{
 schema:"heptakernel.owner-irq-original-data.consumer.v1",
 createStream,bindActual,inspectReport,inspectObservation,inspectException,inspectCheck,readLine,
 componentCase:ordinal=>{const c=at(ordinal),g=guardLayout(c);return JSON.parse(JSON.stringify({ordinal:c.ordinal,id:c.id,binding_hex:M.hex(c.roots.binding),request_hex:M.hex(c.roots.request),raw_hex:M.hex(c.roots.raw),shared_backing:c.shared?{backing_hex:M.hex(c.shared.backing),views:c.shared.views}:null,expected:{...c.expected},guards:g.guards,views:g.reportedViews,expected_request_loads:comparisonLoads(c,"request"),expected_raw_loads:comparisonLoads(c,"raw")}));},
 checkComparisonPrefixes:(ordinal,result)=>comparisonCheck(at(ordinal),result),
 describe:()=>JSON.parse(JSON.stringify({source_pins:PINS,whole_preserved_data_helpers:helperSpans,raw_order:["observations.jsonl","checks.jsonl"],raw_rows:[782,782],frozen_cases:782,readonly_alias_layouts:7,expected_counts:expectedCounts,maximum_chunk_bytes:65536,maximum_line_bytes:MAX_LINE,actual_binding:null,scope:SCOPE}))
};
}
