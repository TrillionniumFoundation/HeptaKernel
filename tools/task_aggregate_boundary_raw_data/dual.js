function createSupplementDualOriginalDataConsumer(T,I,input){
 "use strict";
 const need=(v,s)=>{if(!v)throw Error("supplement-dual-integration: "+s);},pin=(text,git,label)=>{need(typeof text==="string"&&I.gitBlob(text)===git,"complete fixed "+label);};
 pin(T.primary_entry,"107b8577196c63250f22410635f1ccde2550ad38","primary entry");
 pin(T.peer_reader,"c644cf895fa48a99a92c03fc11eab27f59351b6a","independent peer");
 pin(T.math,"96ee9bb667c7ac7162e8863df6148e9b4e6ed711","lossless JSON helper");
 pin(T.framer,"0f879ed57f82fa17e40e4167be38ae6d8a8f9582","bounded ASCII framer");
 const compile=s=>eval("("+s+")"),M=compile(T.math)(I),same=M.same;
 M.shape(input,["workspace","critical_capsule_text","selection_text","root_source_review_identity","raw_metadata_index_identity","raw_metadata"],"complete integration inputs");
 need(I.identity(input.workspace).bytes===38&&I.identity(input.workspace).sha256==="3d6770ca4226d9ec2e5c063a7a6ec0bf915ab2b454ebadaaaabeb6c7c610a1c7","existing exact workspace binding");
 pin(input.critical_capsule_text,"bd3bf19365dac9c11f7155ffbe8bbe592e05fa3e","root original five-file capsule");
 pin(input.selection_text,"bc104d30cd76f4f1248d1f5fb096568178dde732","actual supplementary selection");
 const markers=[...new Set(input.critical_capsule_text.match(/<PRIVATE_[A-Z0-9_]+>/g)||[])];
 need(same(markers,["<PRIVATE_AGGREGATE238_VALUE_00>"]),"only declared original capsule marker");
 const capsule=JSON.parse(input.critical_capsule_text.split(markers[0]).join(input.workspace));
 const id3=s=>{const x=I.identity(s);return{bytes:x.bytes,sha256:x.sha256,git_blob:x.git_blob};};
 function original(record,label){
  need(record&&typeof record.original_response_text==="string"&&record.original_response_identity,"original complete response "+label);
  const expected=record.original_response_identity;
  need(same(id3(record.original_response_text),{bytes:expected.bytes,sha256:expected.sha256,git_blob:expected.git_blob}),"original response identity "+label);
  const raw=JSON.parse(record.original_response_text);need(raw.isError===false,"original successful MCP response "+label);return I.U(raw);
 }
 const batch=original(capsule.batch_original_record,"critical batch").files;
 need(Array.isArray(batch)&&batch.length===5&&capsule.files.length===5,"complete five original critical files");
 const names={"report.json":"report","inputs.json":"inputs","unittest.stdout.txt":"unittest_stdout","unittest.stderr.txt":"unittest_stderr","unittest.log":"unittest_log"},criticalTexts={selection:input.selection_text},criticalPins={};
 for(const [j,f]of capsule.files.entries()){
  const b=batch[j];need(f.role===Object.keys(names)[j]&&b.path===f.path&&b.eof===true&&b.version===f.version&&f.binary_pages===null&&f.complete_original_read===true,"exact full UTF8 batch member "+j);
  need(same(id3(b.text),{bytes:f.identity.bytes,sha256:f.identity.sha256,git_blob:f.identity.git_blob}),"complete critical bytes "+j);
  const before=original(f.before_record,"critical before "+j),after=original(f.after_record,"critical after "+j);
  for(const m of [before,after])need(m.path===f.path&&m.version===f.version&&m.size===f.identity.bytes&&m.sha256===f.identity.sha256&&m.mode===384&&m.metadata.link_count===1,"critical stable metadata "+j);
  const role=names[f.role];criticalTexts[role]=b.text;criticalPins[role]={path:f.path,identity:id3(b.text),mode:384,nlink:1,version:f.version};
 }
 const base=input.workspace+"/task-aggregate-owner-boundary-supplement-v1-source-r1",report=M.exactJSON(criticalTexts.report).value,ordered=["boundary-cases.jsonl","boundary-checks.jsonl"];
 need(Array.isArray(input.raw_metadata)&&input.raw_metadata.length===2,"two ordered original raw metadata pairs");

 const rawFiles=input.raw_metadata.map((f,j)=>{
  M.shape(f,["name","before_record","after_record"],"minimal raw metadata pair");
  need(f.name===ordered[j],"raw file order");
  const path=base+"/source-controls-r1/"+f.name,declared=report.files[f.name];
  const identity={bytes:M.integer(declared.identity.bytes,474095320,"bounded report raw size"),sha256:declared.identity.sha256,git_blob:declared.identity.git_blob};
  need(declared.path===path&&declared.mode===384n,"actual reported raw path/mode");
  const out={name:f.name,rows:68};
  for(const [side,key]of [["before","before_record"],["after","after_record"]]){
   const record=f[key],meta=original(record,f.name+" "+side);
   need(typeof record.request_text==="string","original raw request string");
   const q=JSON.parse(record.request_text);need(q.host==="desktop"&&q.path===path,"exact original raw metadata request");
   need(meta.path===path&&meta.size===identity.bytes&&meta.sha256===identity.sha256&&meta.mode===384&&meta.metadata.mode===384&&meta.metadata.link_count===1,"original raw size/hash/mode/link");
   need(typeof meta.version==="string"&&/^[0-9]+:[0-9]+:[0-9]+:[0-9]+:[0-9]+$/.test(meta.version)&&BigInt(meta.version.split(":")[2])===BigInt(identity.bytes),"exact original raw version");
   out[side]={path,identity,mode:384,nlink:1,version:meta.version,original_response_identity:id3(record.original_response_text)};
  }
  need(out.before.version===out.after.version,"raw before/after fixed version");return out;
 });
 const actualBinding={schema:"heptakernel.aggregate-boundary-actual-output-binding.v1",
  root_source_review_identity:input.root_source_review_identity,raw_metadata_index_identity:input.raw_metadata_index_identity,
  critical_binding:{base,critical_pins:criticalPins,selection_identity:id3(input.selection_text)},raw_files:rawFiles};
 const coreRoles=["math","reader","critical","stream","framer","jssha","spec","driver","vm","subject","fixture"];
 M.shape(T,[...coreRoles,"primary_entry","peer_reader"],"exact dual-consumer complete code sources");
 const coreT=Object.fromEntries(coreRoles.map(role=>[role,T[role]]));
 const primary=compile(T.primary_entry)(coreT,I,criticalTexts,actualBinding);
 const peerT=Object.fromEntries(["driver","vm","subject","fixture","math"].map(role=>[role,T[role]]));
 const peer=compile(T.peer_reader)(peerT,I),makeFramer=compile(T.framer);
 let phase=0,current=null,failed=false,done=false,rawChunkBytes=0,maxChunk=0;
 const protect=f=>{need(!failed&&!done,"single live joint pass");try{return f();}catch(e){failed=true;throw e;}};
 function peerLine(line,ordinal){
  if(current.name==="boundary-cases.jsonl")peer.acceptCaseLine(line,ordinal);
  else peer.acceptCheckLine(line,ordinal);
 }
 return{
  critical_review:primary.critical_review,
  begin:name=>protect(()=>{
   need(current===null&&phase<2&&name===ordered[phase],"joint file order");const started=primary.begin(name);
   current={name,offset:0,framer:makeFramer(6971989,68,peerLine)};return started;
  }),
  push:(chunk,offset)=>protect(()=>{
   need(current&&chunk instanceof Uint8Array&&chunk.length>0&&chunk.length<=65536&&offset===current.offset,"bounded shared raw chunk and offset");
   const a=primary.push(chunk,offset);
   current.framer.push(chunk);
   current.offset+=chunk.length;rawChunkBytes+=chunk.length;maxChunk=Math.max(maxChunk,chunk.length);return a;
  }),
  end:()=>protect(()=>{
   need(current,"active joint file");const a=primary.end(),f=current.framer.finish();
   need(f.bytes===a.bytes&&f.rows===a.rows&&current.offset===a.bytes,"both independent framing totals");
   current=null;phase++;return a;
  }),
  finish:()=>protect(()=>{
   need(current===null&&phase===2,"both complete original streams");
   const a=primary.finish(),b=peer.finish(),expected=b.source_report_expected;
   for(const key of ["tests_run","errors","failures","actual_attempts","actual_returns","observer_passes","observed_outcomes","counters","attempt_summaries"])
    need(same(expected[key],report[key]),"independent peer result equals original report "+key);
   for(const [key,value]of Object.entries(expected.counters))
    need(Number.isSafeInteger(value)&&value>=0&&a.counters_decimal[key]===String(value),"both data-reader counters agree "+key);
   need(a.files.reduce((n,f)=>n+f.bytes,0)===rawChunkBytes,"complete shared raw byte census");done=true;
   return{schema:"heptakernel.supplement-joint-original-data-result.v1",status:"BOTH_INDEPENDENT_READERS_MATCH_COMPLETE_ORIGINAL_RAW_AND_REPORT",
    primary:a,independent_peer:b,total_raw_bytes:rawChunkBytes,maximum_raw_chunk_bytes:maxChunk,
    whole_compressed_buffers_created:0,whole_raw_buffers_created:0,
    framing_storage:"Two bounded current-line framers, no full-file raw or compression buffer. Both see the same Uint8Array synchronously.",
    compressed_capture_and_inflate_gate:"separately qualified by root; this helper accepts only emitted original raw bytes",
    process_attested_by_this_helper:false,H_calls:0,source_or_VM_runs:0};
  })
 };
}