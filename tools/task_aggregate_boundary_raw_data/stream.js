function createSupplementStreamingConsumer(I,M,reader,critical,spec,binding,JsSHA,makeFramer){
 "use strict";const need=M.need,same=M.same,shape=M.shape,ordered=["boundary-cases.jsonl","boundary-checks.jsonl"],keys=reader.COUNTERS.slice();
 need(typeof JsSHA==="function"&&typeof makeFramer==="function","fixed incremental hashes/framing");
 shape(binding,["schema","root_source_review_identity","raw_metadata_index_identity","critical_binding","raw_files"],"explicit actual original output binding");
 need(binding.schema==="heptakernel.aggregate-boundary-actual-output-binding.v1","actual original binding required");
 function id3(v,label){shape(v,["bytes","sha256","git_blob"],label);need(Number.isSafeInteger(v.bytes)&&v.bytes>=0&&/^[0-9a-f]{64}$/.test(v.sha256)&&/^[0-9a-f]{40}$/.test(v.git_blob),label+" exact values");return v;}
 id3(binding.root_source_review_identity,"separate root original/process qualification");
 id3(binding.raw_metadata_index_identity,"separate complete raw metadata qualification");
 need(same(binding.critical_binding.critical_pins.report.identity,critical.public_result.critical_identities.report)&&
      binding.critical_binding.base===critical.base,"critical output gate and original binding agree");
 need(Array.isArray(binding.raw_files)&&binding.raw_files.length===2&&same(spec.raw_order,ordered)&&same(spec.raw_rows,[68,68]),"two complete raw streams in original order");
 const pins=binding.raw_files.map((p,j)=>{
  shape(p,["name","rows","before","after"],"full two-sided raw pin");
  need(p.name===ordered[j]&&p.rows===68,"raw name and expected original rows");
  for(const when of ["before","after"]){
   const m=p[when];shape(m,["path","identity","mode","nlink","version","original_response_identity"],"raw "+when+" normalized metadata and original-response pin");
   id3(m.identity,"raw identity "+when);id3(m.original_response_identity,"full original metadata response "+when);
   need(m.path===critical.base+"/source-controls-r1/"+p.name&&m.mode===384&&m.nlink===1,"fixed raw path/private mode/link");
   need(m.identity.bytes>0&&m.identity.bytes<=68*(spec.maximum_line_bytes+1)&&typeof m.version==="string"&&
        /^[0-9]+:[0-9]+:[0-9]+:[0-9]+:[0-9]+$/.test(m.version)&&BigInt(m.version.split(":")[2])===BigInt(m.identity.bytes),"fixed raw version/complete bounded size");
   need(same(critical.report.files[p.name].identity,m.identity)&&critical.report.files[p.name].mode===BigInt(m.mode),"raw metadata agrees with complete actual SOURCE report");
  }
  const fields=x=>({path:x.path,identity:x.identity,mode:x.mode,nlink:x.nlink,version:x.version});
  need(same(fields(p.before),fields(p.after)),"raw unchanged before/after");
  return {name:p.name,rows:p.rows,...p.before.identity,mode:p.before.mode,version:p.before.version};
 });
 const sum=reader.zero();sum.parses=1n;
 const counts={cases:0,checks:0,check_zero:0,check_refused:0,plan_success:0,plan_refused:0,zero_store_calls:0};
 let phase=0,current=null,done=false,broken=false,numeric=0,wide=0,maxLine=0,maxChunk=0,maxFrames=0n;
 const summaries=[],files=[];
 const protect=f=>{need(!broken&&!done,"single active unfailed data consumer");try{return f();}catch(e){broken=true;throw e;}};
 const ascii=s=>Uint8Array.from(s,c=>c.charCodeAt(0));
 function record(line){
  const parsed=reader.readLine(line),ordinal=current.rows;numeric+=parsed.numbers.length;
  wide+=parsed.numbers.filter(x=>BigInt(x.raw)>9007199254740991n).length;maxLine=Math.max(maxLine,line.length);
  if(phase===0){
   const v=reader.caseEnvelope(parsed.value,ordinal);
   const reported={call_ordinal:v.call_ordinal,id:v.id,entry:v.entry,returned:true,counter_delta:v.counter_delta,observer_passed:true,status_u64:v.status_u64};
   need(same(reported,critical.call_summaries[ordinal]),"raw independently verified call equals original report summary");
   summaries.push(v);counts.cases++;counts[v.entry_index===0?(v.status_u64==="0"?"check_zero":"check_refused"):(v.admitted?"plan_success":"plan_refused")]++;
   if(v.byte_stores===0n)counts.zero_store_calls++;
   for(const key of keys)sum[key]+=v.counter_delta[key];
   if(v.frames>maxFrames)maxFrames=v.frames;
  }else{reader.checkRecord(parsed.value,ordinal,summaries[ordinal]);counts.checks++;}
  current.rows++;
 }

 return{
  begin:name=>protect(()=>{
   need(current===null&&phase<2&&name===ordered[phase],"fixed complete two-stream sequence");
   const pin=pins[phase],sha=new JsSHA("SHA-256","UINT8ARRAY"),git=new JsSHA("SHA-1","UINT8ARRAY");
   git.update(ascii("blob "+pin.bytes+"\0"));
   current={pin,sha,git,bytes:0,rows:0,chunks:0,framer:makeFramer(spec.maximum_line_bytes,pin.rows,record)};
   return{stream:name,expected_bytes:pin.bytes,expected_rows:pin.rows};
  }),
  push:(chunk,offset)=>protect(()=>{
   need(current!==null&&chunk instanceof Uint8Array&&chunk.length>0&&chunk.length<=65536&&chunk.length<=spec.maximum_chunk_bytes,"bounded original decompressed byte chunk");
   need(Number.isSafeInteger(offset)&&offset===current.bytes&&offset+chunk.length<=current.pin.bytes,"contiguous original raw byte offsets");
   current.sha.update(chunk);current.git.update(chunk);current.bytes+=chunk.length;current.chunks++;maxChunk=Math.max(maxChunk,chunk.length);
   current.framer.push(chunk);
   return{stream:current.pin.name,bytes:current.bytes,rows:current.rows,chunks:current.chunks};
  }),
  end:()=>protect(()=>{
   need(current!==null&&current.bytes===current.pin.bytes&&current.rows===68,"complete original stream bytes and rows");
   const framing=current.framer.finish();need(framing.bytes===current.bytes&&framing.rows===current.rows,"independent framing closure");
   const got={name:current.pin.name,bytes:current.bytes,rows:current.rows,sha256:current.sha.getHash("HEX"),git_blob:current.git.getHash("HEX"),input_chunks:current.chunks};
   need(got.sha256===current.pin.sha256&&got.git_blob===current.pin.git_blob,"all original raw bytes SHA256 and Git identities");
   files.push(got);current=null;phase++;return got;
  }),
  finish:()=>protect(()=>{
   need(current===null&&phase===2&&files.length===2,"both original raw streams fully verified");
   need(same(counts,{cases:68,checks:68,check_zero:28,check_refused:6,plan_success:13,plan_refused:21,zero_store_calls:55}),"complete independent34-case68-call outcome partitions");
   need(sum.parses===1n&&sum.calls===68n&&sum.returns===68n&&sum.stores===40248n&&sum.loans_started===sum.loans_ended,"complete bounded SOURCE count closure");
   need(same(sum,critical.counters),"all actual counters equal complete independently verified original rows and one subject parse");
   need(maxFrames>0n&&maxFrames<=4n,"actual maximum frame bound");
   summaries.length=0;done=true;
   return{schema:"heptakernel.aggregate-boundary-independent-raw-data.actual-result.v1",
    status:"PASS_COMPLETE_ORIGINAL_BYTES_AND_BOUNDED_DATA_SEMANTICS",
    source_report_identity:critical.public_result.critical_identities.report,
    root_source_review_identity:binding.root_source_review_identity,raw_metadata_index_identity:binding.raw_metadata_index_identity,
    files,row_partitions:counts,counters_decimal:Object.fromEntries(keys.map(k=>[k,sum[k].toString()])),
    explicit_pre_row_subject_parses:1,numeric_tokens_preserved:numeric,numeric_tokens_above_js_safe_integer:wide,
    maximum_raw_chunk_bytes:maxChunk,maximum_line_bytes:maxLine,maximum_task_frames:Number(maxFrames),raw_bytes_retained_after_finish:0,
    scope:reader.scope,original_metadata_and_process_gate:"separate root-qualified original captures referenced; no H response or process execution synthesized",
    byte_gate:"exact decompressed raw SHA256, Git, byte count, row order and final LF; opaque gzip capture, CRC and ISIZE remain separate",
    H_calls:0,subject_or_VM_runs:0};
  })
 };
}