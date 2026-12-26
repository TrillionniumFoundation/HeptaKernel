function createAggregateRawStreamingConsumer(I,M,reader,spec,actualBinding,JsSHA,makeFramer){
 "use strict";
 const need=M.need,same=M.same,keys=reader.COUNTERS.slice(),ordered=["task-cases.jsonl","language-conformance.jsonl","observer-refusals.jsonl"];
 need(typeof JsSHA==="function"&&typeof makeFramer==="function","frozen streaming SHA and ASCII framing implementations");
 const id3=(value,label)=>{M.shape(value,["bytes","sha256","git_blob"],label);need(Number.isSafeInteger(value.bytes)&&value.bytes>=0&&/^[0-9a-f]{64}$/.test(value.sha256)&&/^[0-9a-f]{40}$/.test(value.git_blob),label+" identity values");return value;};
 need(actualBinding&&actualBinding.schema==="heptakernel.aggregate-actual-original-data-binding.v1","explicit actual binding; static spec cannot dispatch");
 const reportText=actualBinding.report_text,sourceReport=id3(actualBinding.report_identity,"actual complete SOURCE report"),rid=I.identity(reportText);
 need(rid.bytes===sourceReport.bytes&&rid.sha256===sourceReport.sha256&&rid.git_blob===sourceReport.git_blob,"complete actual successful source report identity");
 id3(actualBinding.root_source_review_identity,"separate root original-file qualification");id3(actualBinding.raw_metadata_index_identity,"separate root metadata qualification");
 const report=M.exactJSON(reportText).value;
 need(report.schema==="heptakernel.task-aggregate-source-validation.actual-report.v1"&&report.status==="PASS"&&report.tests_run===5n&&report.errors===0n&&report.failures===0n&&same(report.error_details,[])&&same(report.failure_details,[]),"actual five-method SOURCE result, not synthetic claims");
 need(same(report.source_identity,spec.materials.subject)&&same(report.consumer_identity,spec.materials.vm)&&same(report.complete_cases_identity,spec.materials.cases),"actual report uses all exact frozen source materials");
 need(report.original_inputs===260n&&report.task_cases_returned===520n&&report.language_records===134n&&report.observer_refusals===13n&&same(report.entries,reader.fixtureInfo.entries)&&same(report.task_outcomes,spec.expected_task_outcomes),"exact actual row and outcome census");
 need(report.native_or_privileged_qualification===false&&report.counters.parses===135n&&report.counters.calls===578n&&report.counters.returns===554n&&report.counters.stores===170308n&&report.counters.loans_started-report.counters.loans_ended===2n,"precise static counts and two actual unclosed exceptional loans");
 need(same(report.bounds,{instruction_fuel:65536,block_fuel:8192,active_frames:4,physical_parameters:16,public_physical_parameters:6,instructions_per_block:64}),"unchanged actual source execution bounds");
 M.shape(report.counters,reader.COUNTERS,"all actual counters");for(const k of reader.COUNTERS)M.integer(report.counters[k],1000000000,"bounded actual counter "+k);
 need(same(spec.declared_stream_order,ordered)&&actualBinding.raw_files.length===3,"three fixed semantic streams");
 const pins=actualBinding.raw_files.map((p,j)=>{
  need(p.name===ordered[j]&&p.rows===[520,134,13][j],"actual pin order and original row count");
  id3({bytes:p.bytes,sha256:p.sha256,git_blob:p.git_blob},"original raw byte identity");
  need(typeof p.version==="string"&&p.version.length>0&&Number.isSafeInteger(p.mode)&&p.mode>=0&&p.mode<=511,"complete unnormalized version and permission bits");
  id3(p.metadata_before_identity,"complete raw before-response identity");id3(p.metadata_after_identity,"complete raw after-response identity");
  need(same(report.files[p.name].identity,{bytes:p.bytes,sha256:p.sha256,git_blob:p.git_blob})&&report.files[p.name].mode===BigInt(p.mode),"raw identity exactly bound to actual SOURCE report");
  return {...p};
 });
 const sum=reader.zero(),languageSum=reader.zero(),failedDelta=reader.zero(),counts={task:0,check_zero:0,check_refused:0,plan_success:0,plan_refused:0,zero_store_calls:0,language_return:0,entered_failure:0,preentry_refusal:0,parser_refusal:0,observer_refusal:0};
 let phase=0,current=null,broken=false,done=false,firstAdmitted=null,observerRejections=null,maximumLine=0,maximumChunk=0,totalNumericLexemes=0,wideNumericLexemes=0,maximumTaskFrames=0n,taskStores=0n;
 const files=[];
 const protectedCall=f=>{need(!broken&&!done,"active unfailed single-use data consumer");try{return f();}catch(e){broken=true;throw e;}};
 const ascii=s=>Uint8Array.from(s,c=>c.charCodeAt(0));
 function record(line){
  const parsed=reader.readLine(line),row=parsed.value,ordinal=current.rows;
  totalNumericLexemes+=parsed.numbers.length;wideNumericLexemes+=parsed.numbers.filter(n=>BigInt(n.raw)>9007199254740991n).length;
  maximumLine=Math.max(maximumLine,line.length);
  let result;
  if(phase===0){
   result=reader.task(row,ordinal);counts.task++;counts[result.entry_index===0?(result.status_u64==="0"?"check_zero":"check_refused"):(result.admitted?"plan_success":"plan_refused")]++;if(result.delta.stores===0n)counts.zero_store_calls++;taskStores+=result.delta.stores;maximumTaskFrames=result.frames>maximumTaskFrames?result.frames:maximumTaskFrames;
   if(result.admitted&&firstAdmitted===null)firstAdmitted=line;
  }else if(phase===1){
   result=reader.language(row,ordinal);counts[result.kind]++;
   for(const k of keys){languageSum[k]+=result.delta[k];if(result.kind==="entered_failure")failedDelta[k]+=result.delta[k];}
  }else{
   if(observerRejections===null){need(firstAdmitted!==null,"actual admitted task donor precedes observer rows");observerRejections=reader.observerMutations(firstAdmitted);}
   result=reader.observer(row,ordinal);counts.observer_refusal++;
  }
  for(const k of keys)sum[k]+=result.delta[k];
  current.rows++;need(current.rows<=current.pin.rows,"no extra original rows");
 }
 return{
  begin:function(name){return protectedCall(()=>{
   need(current===null&&phase<3&&name===ordered[phase],"fixed complete stream sequence");const pin=pins[phase],sha=new JsSHA("SHA-256","UINT8ARRAY"),git=new JsSHA("SHA-1","UINT8ARRAY");
   git.update(ascii("blob "+pin.bytes+"\0"));current={pin,sha,git,bytes:0,rows:0,chunks:0,framer:makeFramer(spec.max_line_bytes,pin.rows,record)};return{stream:name,expected_bytes:pin.bytes,expected_rows:pin.rows};
  });},
  push:function(chunk,offset){return protectedCall(()=>{
   need(current!==null&&chunk instanceof Uint8Array&&chunk.length>0&&chunk.length<=65536,"bounded actual decompressed byte chunk");
   need(Number.isSafeInteger(offset)&&offset===current.bytes&&offset+chunk.length<=current.pin.bytes,"complete original raw byte offsets");
   current.sha.update(chunk);current.git.update(chunk);current.bytes+=chunk.length;current.chunks++;maximumChunk=Math.max(maximumChunk,chunk.length);
   current.framer.push(chunk);
   return{stream:current.pin.name,bytes:current.bytes,rows:current.rows,chunks:current.chunks};
  });},
  end:function(){return protectedCall(()=>{
   need(current!==null&&current.bytes===current.pin.bytes&&current.rows===current.pin.rows,"complete file and rows");
   const framing=current.framer.finish();need(framing.bytes===current.bytes&&framing.rows===current.rows,"independent bounded framing totals");
   const got={name:current.pin.name,bytes:current.bytes,rows:current.rows,sha256:current.sha.getHash("HEX"),git_blob:current.git.getHash("HEX"),input_chunks:current.chunks};
   need(got.sha256===current.pin.sha256&&got.git_blob===current.pin.git_blob,"all original raw bytes SHA256 and Git identities");
   files.push(got);current=null;phase++;return got;
  });},
  finish:function(){return protectedCall(()=>{
   need(current===null&&phase===3&&files.length===3,"all three actual streams are complete");
   need(same(counts,{task:520,check_zero:103,check_refused:157,plan_success:55,plan_refused:205,zero_store_calls:465,language_return:34,entered_failure:24,preentry_refusal:13,parser_refusal:63,observer_refusal:13}),"all independent row partitions");
   need(taskStores===170280n&&maximumTaskFrames===4n,"actual task store census and maximum frame depth");
   need(same(failedDelta,{parses:0,calls:24,returns:0,instructions:90,blocks:26,internal_calls:2,loads:4,stores:10,loans_started:2,loans_ended:0}),"twenty-four entered failures include actual work, writes and unfinished loans");
   need(languageSum.calls===58n&&languageSum.returns===34n&&languageSum.instructions===282n&&languageSum.blocks===66n&&languageSum.loads===25n&&languageSum.stores===28n&&languageSum.loans_started===17n&&languageSum.loans_ended===15n&&languageSum.parses===63n,"all language deltas and all sixty-three parser refusals");
   const extra={subject_parse:1,pre_row_runtime_parses:71};sum.parses+=72n;
   need(same(sum,report.counters),"every global counter equals all complete original rows plus explicit pre-row parses");
   need(observerRejections&&observerRejections.length===13&&observerRejections.every(x=>x.rejected),"all thirteen original corruption controls independently rejected");
   firstAdmitted=null;done=true;
   return{schema:"heptakernel.aggregate-independent-raw-data.actual-result.v1",status:"PASS_COMPLETE_ORIGINAL_BYTES_AND_BOUNDED_DATA_SEMANTICS",source_report_identity:sourceReport,source_root_review_identity:actualBinding.root_source_review_identity,raw_metadata_index_identity:actualBinding.raw_metadata_index_identity,files,row_partitions:counts,counters_decimal:Object.fromEntries(keys.map(k=>[k,sum[k].toString()])),language_counters_decimal:Object.fromEntries(keys.map(k=>[k,languageSum[k].toString()])),entered_failure_counters_decimal:Object.fromEntries(keys.map(k=>[k,failedDelta[k].toString()])),explicit_pre_row_parses:extra,observer_corruption_rechecks:observerRejections,numeric_tokens_preserved:totalNumericLexemes,numeric_tokens_above_js_safe_integer:wideNumericLexemes,maximum_raw_chunk_bytes:maximumChunk,maximum_line_bytes:maximumLine,maximum_task_frames:Number(maximumTaskFrames),raw_bytes_retained_after_finish:0,scope:reader.scope,byte_gate:"exact raw SHA256, Git, byte counts, original row order and LF; opaque gzip capture and CRC/ISIZE gate remains separately required",H_calls:0,subject_or_VM_runs:0};
  });}
 };
}
