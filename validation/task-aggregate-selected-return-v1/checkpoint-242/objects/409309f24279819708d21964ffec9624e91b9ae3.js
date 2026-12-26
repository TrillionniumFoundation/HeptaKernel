function reviewSelectedFrameOriginalDataConsumer(T,I,bindings){
"use strict";
const ORDER=["consumer","math","parent_reader","framer","jssha","driver","subject","vm","fixture","abi","actual_report_capture","actual_raw_metadata"],PINS={"consumer":"75dbc515a31e1b3c33d57bf718e5da82dbb75ff5","math":"96ee9bb667c7ac7162e8863df6148e9b4e6ed711","parent_reader":"8a4c3b4906054ef164db7195bc8293f511dec778","framer":"0f879ed57f82fa17e40e4167be38ae6d8a8f9582","jssha":"65dc584be7ff14356dd2a9936c37605141b28283","driver":"5e629f59cb1d0b2979fc37b5ec7a197368b49886","subject":"fa219016c21c981d020a7c20e587512825ff8759","vm":"7704818d957f205892305e6d6560899382b31ce8","fixture":"8a579b8bc31262e71c8b894aba477f1ec07b4b22","abi":"897bf3579184f9bf4f312b6ef6e2a84242b2263c","actual_report_capture":"899f2f803c52c84526c1791f847408b51829c936","actual_raw_metadata":"ccd2674cea568d51bc43b282ab6c2da95535792d"};

const checks=[],rejects=[],assert=(v,name,detail=null)=>{if(!v)throw Error("selected-frame-reader-review: "+name);checks.push({name,pass:true,detail});};
assert(T&&Object.keys(T).length===ORDER.length,"exact finite whole-input pool");
for(const role of ORDER)assert(typeof T[role]==="string"&&I.gitBlob(T[role])===PINS[role],"entire actual public input "+role,I.identity(T[role]));
assert(bindings&&Object.keys(bindings).length===1&&typeof bindings.workspace==="string","one explicitly provided private restoration binding");
const D=Object.fromEntries(ORDER.filter(k=>!["consumer","actual_report_capture","actual_raw_metadata"].includes(k)).map(k=>[k,T[k]]));
const C=eval("("+T.consumer+")")(D,I),M=eval("("+T.math+")")(I),describe=C.describe(),id3=v=>({bytes:v.bytes,sha256:v.sha256,git_blob:v.git_blob});
const clone=v=>M.exactJSON(M.stringify(v)).value;
function reject(name,fn){let message=null;try{fn();}catch(e){message=String(e.message||e);}assert(message!==null,"reject "+name);rejects.push({name,message});}
assert(describe.actual_binding===null&&describe.frozen_cases===462&&M.same(describe.expected_counts,{FRAME_ADDRESS:45,REFUSE:417}),"independent fixed-data census, no actual raw binding");
assert(describe.maximum_chunk_bytes===65536&&describe.maximum_line_bytes===6971989&&M.same(describe.raw_rows,[462,462]),"bounded original byte interface");
for(const name of["exactCounters","readLine","dataObject","operationCensus","verifyReturned"]){
 const names=["exactCounters","readLine","dataObject","operationCensus","verifyReturned","task"],next=names[names.indexOf(name)+1],at=T.parent_reader.indexOf(" function "+name+"("),end=T.parent_reader.indexOf("\n function "+next+"(",at);
 assert(at>=0&&end>at&&M.same(describe.whole_preserved_data_helpers[name],I.identity(T.parent_reader.slice(at,end))),"whole unchanged original data helper "+name);
}
const all=Array.from({length:462},(_,n)=>C.componentCase(n)),shapeCases=all.filter(c=>c.expected.stage==="shape"),frameCases=all.filter(c=>c.expected.frame_prefix>0),alias=all.filter(c=>c.shared_backing);
assert(shapeCases.length>0&&frameCases.length===365&&alias.length===2,"component partitions independently derived from fixed roots",{early_shape:shapeCases.length,frame_reached:frameCases.length,shared:alias.length});
const ENTRY="native_task_aggregate_selected_frame_v1";
function syntheticShape(c){
 const result={return:BigInt(c.expected.return_u64),active_loans_final:0,instructions:10,blocks:2,loads:[],stores:[],memory_events:[],loan_events:[],block_visits:{[ENTRY+":start"]:1,[ENTRY+":shape"]:1},active_frames_max:1,loans_started:0,loans_ended:0,instruction_fuel:65536,block_fuel:8192,root_lengths:{"0":c.authority_hex.length/2,"1":c.request_hex.length/2}};
 const counter_delta={parses:0,calls:1,returns:1,instructions:10,blocks:2,internal_calls:0,loads:0,stores:0,loans_started:0,loans_ended:0};
 return{schema:"heptakernel.task-aggregate-selected-frame-source.actual-call.v1",call_ordinal:c.ordinal,returned:true,record:{ordinal:c.ordinal,id:c.id,entry:ENTRY,result,guards:c.guards,counter_delta}};
}
const synthetic=[];
for(const c of shapeCases){
 const line=M.stringify(syntheticShape(c)),p=C.readLine(line),s=C.inspectObservation(p.value,c.ordinal);C.inspectCheck(M.stringify(s.check),c.ordinal,s);
 assert(s.check.return_u64==="18446744073709551594"&&s.counter_delta.loads===0n&&s.counter_delta.stores===0n&&s.frames===1n,"explicit synthetic early-shape record "+c.ordinal,{line_identity:I.identity(line),not_actual_SOURCE:true});
 synthetic.push({ordinal:c.ordinal,id:c.id,line_identity:I.identity(line),summary:M.stringify(s)});
}
const base=clone(syntheticShape(shapeCases[0])),n=shapeCases[0].ordinal;
function bad(name,edit){const v=clone(base);edit(v);reject(name,()=>C.inspectObservation(v,n));}
bad("envelope extra field",v=>v.extra=true);
bad("envelope wrong schema",v=>v.schema+="bad");
bad("envelope wrong ordinal",v=>v.call_ordinal++);
bad("unexpected exception cannot become normal refusal",v=>{v.returned=false;delete v.record.result;v.record.exception={type:"ValueError",module:"builtins",message:"synthetic",traceback:"synthetic"};v.record.failure_context_returned=false;});
bad("record wrong fixed id",v=>v.record.id+="bad");
bad("old exported entry substitution",v=>v.record.entry="native_task_aggregate_owner_check_v1");
bad("returned context missing root lengths",v=>delete v.record.result.root_lengths);
bad("return truncated to u32",v=>v.record.result.return&=0xffffffffn);
bad("return encoded as string",v=>v.record.result.return=String(v.record.result.return));
bad("return lossy Number",v=>v.record.result.return=Number(v.record.result.return));
bad("return error differs by one",v=>v.record.result.return++);
bad("complete after backing changes one guard byte",v=>v.record.guards[0].after_hex="00"+v.record.guards[0].after_hex.slice(2));
bad("both before and after forged together",v=>{v.record.guards[0].before_hex="00"+v.record.guards[0].before_hex.slice(2);v.record.guards[0].after_hex=v.record.guards[0].before_hex;});
bad("guard original offset changed",v=>v.record.guards[1].offset++);
bad("guard suffix truncated",v=>{v.record.guards[1].before_hex=v.record.guards[1].before_hex.slice(0,-2);v.record.guards[1].after_hex=v.record.guards[1].before_hex;});
bad("guard extra field",v=>v.record.guards[0].extra=0n);
bad("wrong logical root length",v=>v.record.result.root_lengths["1"]++);
bad("extra root argument",v=>v.record.result.root_lengths["2"]=0n);
bad("nonempty stores",v=>v.record.result.stores.push([0n,0n,0n]));
bad("fabricated memory store",v=>v.record.result.memory_events.push(["store",0n,0n,0n]));
bad("fabricated byte load",v=>{v.record.result.loads.push(["gao_read",0n,0n,0n]);v.record.result.memory_events.push(["load",0n,0n,0n]);});
bad("instruction charge changes",v=>v.record.result.instructions++);
bad("block charge changes",v=>v.record.result.blocks++);
bad("instruction fuel widened",v=>v.record.result.instruction_fuel=524288n);
bad("block fuel widened",v=>v.record.result.block_fuel=65536n);
bad("frames widened",v=>v.record.result.active_frames_max=5n);
bad("original counter key missing",v=>delete v.record.counter_delta.loads);
bad("call delta changed",v=>v.record.counter_delta.calls=2n);
bad("parse attributed to a raw call",v=>v.record.counter_delta.parses=1n);
bad("internal call delta fabricated",v=>v.record.counter_delta.internal_calls=1n);
bad("shape start visited twice",v=>v.record.result.block_visits[ENTRY+":start"]=2n);
bad("unknown source block",v=>v.record.result.block_visits[ENTRY+":absent"]=1n);
bad("unbalanced loan appended",v=>v.record.result.loan_events.push(["borrow.read_range",1n,null,0n,640n,128n,ENTRY+":ledger"]));
const valid=C.inspectObservation(base,n);
for(const[key,value]of[["ordinal",BigInt(n+1)],["id","different"],["return_u64","-22"],["kind","FRAME_ADDRESS"],["complete_roots_unchanged",false],["stores",1n],["ordered_load_bytes",1n],["instructions",11n],["blocks",3n],["observer_passed",false]]){
 const v=clone(valid.check);v[key]=value;reject("check field "+key,()=>C.inspectCheck(v,n,valid));
}
reject("duplicate numeric JSON key",()=>C.readLine('{"x":1,"x":2}'));
reject("exponent lexeme",()=>C.readLine('{"x":1e0}'));
reject("negative integer lexeme",()=>C.readLine('{"x":-1}'));
reject("noncanonical space",()=>C.readLine('{"x": 1}'));
reject("u64 overflow lexeme",()=>C.readLine('{"x":18446744073709551616}'));
const wideLine='{"x":18446744073709551615}',wideValue=C.readLine(wideLine);
assert(wideValue.value.x===18446744073709551615n&&wideValue.numbers[0].raw==="18446744073709551615","original full-width numeric token and BigInt preserved");
assert(BigInt(JSON.parse(wideLine).x)!==wideValue.value.x,"Number roundtrip demonstrably changes this integer");

for(const c of frameCases){
 const n=c.expected.frame_prefix,yes=c.expected.kind==="FRAME_ADDRESS";
 const result={loads:c.expected_frame_loads,block_visits:{"asr_frame_equal:start":1,"asr_frame_equal:loop":n+(yes?1:0),"asr_frame_equal:byte":n,["asr_frame_equal:"+(yes?"yes":"no")]:1}};
 C.checkFramePrefix(c.ordinal,result);
 assert(true,"synthetic frame-prefix component "+c.ordinal,{compared_bytes:n,return_class:c.expected.kind,not_actual_record:true});
}
const frameSamples=[frameCases.find(x=>x.expected.kind==="FRAME_ADDRESS"),frameCases.find(x=>x.expected.frame_prefix===1),frameCases.find(x=>x.expected.stage==="frame"&&x.expected.frame_prefix===160)];
for(const c of frameSamples){
 assert(!!c,"explicit first, last and successful full-frame components");
 const n=c.expected.frame_prefix,yes=c.expected.kind==="FRAME_ADDRESS",base={loads:c.expected_frame_loads,block_visits:{"asr_frame_equal:start":1,"asr_frame_equal:loop":n+(yes?1:0),"asr_frame_equal:byte":n,["asr_frame_equal:"+(yes?"yes":"no")]:1}};
 const alter=(name,f)=>{const v=clone(base);f(v);reject("frame "+c.ordinal+" "+name,()=>C.checkFramePrefix(c.ordinal,v));};
 alter("last byte omitted",v=>v.loads.pop());
 alter("root order swapped",v=>{[v.loads[0],v.loads[1]]=[v.loads[1],v.loads[0]];});
 alter("load byte corrupted",v=>v.loads[0][3]^=1n);
 alter("logical frame offset corrupted",v=>v.loads[0][2]++);
 alter("loop count differs",v=>v.block_visits["asr_frame_equal:loop"]++);
 alter("terminal swapped",v=>{delete v.block_visits["asr_frame_equal:"+(yes?"yes":"no")];v.block_visits["asr_frame_equal:"+(yes?"no":"yes")]=1n;});
}
for(const c of alias){
 assert(c.guards[0].before_hex===c.guards[1].before_hex&&c.guards[0].after_hex===c.guards[1].after_hex&&c.guards[1].offset-c.guards[0].offset===c.shared_backing.request_authority_offset,"complete shared readonly backing component "+c.ordinal);
 assert(c.guards[1].before_hex.slice(2*c.guards[1].offset,2*c.guards[1].offset+c.request_hex.length)===c.request_hex,"request subview content in original shared backing "+c.ordinal);
}
const makeFramer=eval("("+T.framer+")"),JsSHA=(()=>{const module={exports:{}},exports=module.exports;eval(T.jssha);return module.exports;})();
const shortLines=shapeCases.slice(0,4).map(c=>M.stringify(syntheticShape(c))),raw=Uint8Array.from(I.utf8(shortLines.join("\n")+"\n")),framed=[];
const framer=makeFramer(6971989,4,(line,n)=>{assert(line===shortLines[n],"synthetic original line survives bounded chunking "+n);framed.push(n);});
const sha=new JsSHA("SHA-256","UINT8ARRAY"),git=new JsSHA("SHA-1","UINT8ARRAY");git.update(I.utf8("blob "+raw.length+"\0"));
let offset=0,iteration=0;const sizes=[1,7,8192,65536];
while(offset<raw.length){const next=Math.min(raw.length,offset+sizes[iteration++%sizes.length]),chunk=raw.slice(offset,next);sha.update(chunk);git.update(chunk);framer.push(chunk);offset=next;}
const closed=framer.finish();
assert(closed.bytes===raw.length&&closed.rows===4&&closed.retained_bytes===0&&sha.getHash("HEX")===I.sha256(raw)&&git.getHash("HEX")===I.gitBlob(raw),"synthetic bounded framing and incremental whole-byte hashes");
reject("framer oversized incoming chunk",()=>makeFramer(6971989,1,()=>{}).push(new Uint8Array(65537)));
reject("framer truncated final LF",()=>{const f=makeFramer(10,1,()=>{});f.push(Uint8Array.from([123,125]));f.finish();});
reject("framer non-ASCII raw byte",()=>makeFramer(10,1,()=>{}).push(Uint8Array.from([255,10])));
reject("null actual evidence binding",()=>C.createStream(null));
assert(I.identity(bindings.workspace).sha256==="3d6770ca4226d9ec2e5c063a7a6ec0bf915ab2b454ebadaaaabeb6c7c610a1c7","caller explicitly supplies the exact report-restoration workspace");
const marker="<PRIVATE_AGGREGATE238_VALUE_00>",restore=s=>s.split(marker).join(bindings.workspace),capsule=JSON.parse(T.actual_report_capture),parts=[];
assert(capsule.schema==="heptakernel.complete-original-UTF8-from-binary-pages.v1"&&capsule.pages.length===2,"two captured original report byte pages");
let consumed=0;
for(const[pno,p]of capsule.pages.entries()){
 const u=I.U(JSON.parse(p.original_response_text)),part=restore(I.utf8Decode(I.base64Decode(u.data_base64)));
 assert(u.offset===consumed&&I.sha256(part)===u.chunk_sha256,"actual original report page restored completely "+pno,{bytes:I.bytes(part).length,sha256:u.chunk_sha256});
 consumed+=I.bytes(part).length;assert(u.next_offset===consumed,"actual original report page contiguous end "+pno);parts.push(part);
}
const reportText=parts.join(""),reportId=id3(I.identity(reportText));
assert(M.same(reportId,id3(capsule.identity))&&reportId.git_blob==="fdbe7dc86219099896b7d5f708a1483e3a8df6d6","complete actual report identity after marker restoration",reportId);
const inspected=C.inspectReport(reportText,reportId),r=inspected.report;
assert(r.actual_attempts===462n&&r.actual_returns===462n&&r.observer_passes===462n,"actual original report interface accepts without claiming raw semantics");
function badReport(name,edit){const v=clone(r);edit(v);const text=M.stringify(v)+"\n";reject("report "+name,()=>C.inspectReport(text,id3(I.identity(text))));}
badReport("extra field",v=>v.extra=true);
badReport("wrong SOURCE status",v=>v.status="FAIL");
badReport("wrong test count",v=>v.tests_run=4n);
badReport("fewer original rows",v=>v.actual_attempts=461n);
badReport("wrong input VM",v=>v.inputs.vm.identity.git_blob="0".repeat(40));
badReport("missing complete input",v=>delete v.inputs.abi);
badReport("parse count drift",v=>v.counters.parses=2n);
badReport("nonzero readonly stores",v=>v.counters.stores=1n);
badReport("wider fuel",v=>v.bounds.instructions=524288n);
badReport("unsupported static frame bound",v=>v.static_gate_bound.instructions=27107n);
badReport("hardware qualification promoted",v=>v.hardware_tls_installed=true);
badReport("missing synthetic observer control",v=>v.synthetic_observer_rejections.pop());
badReport("observer control treated as actual call",v=>v.counters.calls=470n);
badReport("old raw output name",v=>{v.files["boundary-cases.jsonl"]=v.files["observations.jsonl"];delete v.files["observations.jsonl"];});
const metadata=JSON.parse(T.actual_raw_metadata);
assert(metadata.schema==="heptakernel.selected-frame-source-raw-metadata-originals.v1"&&metadata.records.length===2,"actual raw metadata consists of two original single reads, not invented pairs");
const rawMetadata=[];
for(const [j,rec]of metadata.records.entries()){
 const name=["observations.jsonl","checks.jsonl"][j];assert(rec.name===name,"original raw metadata order "+j);
 const original=restore(rec.original_response_text);
 assert(M.same(I.identity(original),rec.original_response_identity),"entire original metadata response restored "+name,rec.original_response_identity);
 const wrapped=M.exactJSON(original).value;assert(wrapped.content.length===1&&wrapped.content[0].type==="text","original metadata text payload");
 const p=M.exactJSON(wrapped.content[0].text),m=p.value,f=r.files[name];
 assert(m.path===f.path&&m.size===f.identity.bytes&&m.sha256===f.identity.sha256&&m.mode===384n&&m.metadata.mode===384n&&m.metadata.link_count===1n,"actual metadata identity and mode agree with report "+name);
 const version=[f.before.device,f.before.inode,f.before.bytes,f.before.mtime_ns,f.before.ctime_ns].map(String).join(":");
 assert(m.version===version&&M.same(f.before,f.after),"actual complete version and wide nanoseconds agree "+name);
 assert(f.before.st_mode===33152n&&f.before.mode===384n&&f.before.nlink===1n,"original regular0600 stat fields retained "+name);
 rawMetadata.push({name,identity:{bytes:Number(m.size),sha256:m.sha256,git_blob:f.identity.git_blob},version:m.version,mode:384,rows:Number(f.rows),original_response_identity:rec.original_response_identity,complete_raw_bytes_verified:false});
}
return{
 schema:"heptakernel.selected-frame-original-data.static-review.v1",
 status:"PASS_STATIC_AND_SYNTHETIC_COMPONENTS_PLUS_ACTUAL_REPORT_INTERFACE",
 checks:checks.length,rejections:rejects.length,check_records:checks,targeted_rejections:rejects,
 source_materials:ORDER.map(role=>({role,...I.identity(T[role])})),
 consumer_description:describe,
 synthetic_data:{kind:"Hand-constructed early shape records and isolated frame/guard/hash components, never returned by the HIA interpreter",complete_early_shape_records:synthetic,frame_prefix_components:frameCases.length,actual_SOURCE_records:0},
 actual_report_interface:{identity:reportId,captured_pages:2,numeric_tokens:inspected.report_numeric_tokens,counters_decimal:Object.fromEntries(Object.entries(r.counters).map(([k,v])=>[k,String(v)])),raw_metadata:rawMetadata},
 actual_stream_result:null,actual_raw_bytes_read:0,H_calls:0,source_VM_or_native_executions:0,
 remaining_gate:"Root-qualified complete report/process and stable raw metadata pairs, then original decompressed bytes through createStream; compressed capture/CRC/ISIZE remains a separate gate."
};
}
