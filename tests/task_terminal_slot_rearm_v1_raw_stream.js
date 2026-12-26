function createTaskSlotRawStreamingConsumer(I,M,reader,spec,reportText,JsSHA,makeFramer){
 "use strict";
 const need=M.need,same=M.same,keys=reader.COUNTERS.slice(),ordered=["task-cases.jsonl","language-conformance.jsonl","observer-refusals.jsonl"];
 need(typeof JsSHA==="function"&&typeof makeFramer==="function","frozen streaming SHA and ASCII framing implementations");
 const rid=I.identity(reportText);need(rid.bytes===spec.source_report.bytes&&rid.sha256===spec.source_report.sha256&&rid.git_blob===spec.source_report.git_blob,"complete actual successful source report identity");
 const report=M.exactJSON(reportText).value;
 need(report.status==="PASS"&&report.tests_run===5n&&report.errors===0n&&report.failures===0n,"actual source result, not synthetic claims");
 need(same(report.counters,{blocks:369789,calls:562,instructions:2356812,internal_calls:20794,loads:135504,loans_ended:1247,loans_started:1247,parses:80,returns:555,stores:17284}),"complete pinned original report counters");
 need(same(spec.declared_stream_order,ordered)&&spec.raw_files.length===3,"three fixed semantic streams");
 const pins=spec.raw_files.map((p,j)=>{need(p.name===ordered[j]&&p.rows===[535,79,10][j],"actual pin order and rows");need(same(report.files[p.name].identity,{bytes:p.bytes,sha256:p.sha256,git_blob:p.git_blob})&&report.files[p.name].mode===BigInt(p.mode),"raw identity exactly bound to actual report");return {...p};});
 const sum=reader.zero(),languageSum=reader.zero(),failedDelta=reader.zero(),counts={task:0,admitted:0,refused:0,language_return:0,entered_failure:0,preentry_refusal:0,parser_refusal:0,observer_refusal:0};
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
   result=reader.task(row,ordinal);counts.task++;counts[result.admitted?"admitted":"refused"]++;taskStores+=result.delta.stores;maximumTaskFrames=result.frames>maximumTaskFrames?result.frames:maximumTaskFrames;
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
   need(same(counts,{task:535,admitted:144,refused:391,language_return:20,entered_failure:7,preentry_refusal:10,parser_refusal:42,observer_refusal:10}),"all independent row partitions");
   need(taskStores===17280n&&maximumTaskFrames===4n,"actual task store census and maximum frame depth");
   need(same(failedDelta,{parses:0,calls:7,returns:0,instructions:19,blocks:9,internal_calls:2,loads:0,stores:1,loans_started:0,loans_ended:0}),"seven entered failures include actual charged work and prior write");
   need(languageSum.calls===27n&&languageSum.returns===20n&&languageSum.instructions===111n&&languageSum.blocks===35n&&languageSum.loads===7n&&languageSum.stores===4n&&languageSum.loans_started===7n&&languageSum.loans_ended===7n&&languageSum.parses===42n,"all language row deltas and 42 parser refusals");
   const extra={subject_parse:1,pre_row_runtime_parses:37};sum.parses+=38n;
   need(same(sum,report.counters),"every global counter equals complete original row aggregation plus explicit pre-row parses");
   need(observerRejections&&observerRejections.length===10&&observerRejections.every(x=>x.rejected),"all ten frozen corruption controls independently rejected");
   firstAdmitted=null;done=true;
   return{schema:"heptakernel.task-slot-r2-independent-raw-data.actual-result.v1",status:"PASS_COMPLETE_ORIGINAL_BYTES_AND_BOUNDED_DATA_SEMANTICS",source_report_identity:spec.source_report,files,row_partitions:counts,counters_decimal:Object.fromEntries(keys.map(k=>[k,sum[k].toString()])),language_counters_decimal:Object.fromEntries(keys.map(k=>[k,languageSum[k].toString()])),entered_failure_counters_decimal:Object.fromEntries(keys.map(k=>[k,failedDelta[k].toString()])),explicit_pre_row_parses:extra,observer_corruption_rechecks:observerRejections,numeric_tokens_preserved:totalNumericLexemes,numeric_tokens_above_js_safe_integer:wideNumericLexemes,maximum_raw_chunk_bytes:maximumChunk,maximum_line_bytes:maximumLine,maximum_task_frames:Number(maximumTaskFrames),raw_bytes_retained_after_finish:0,scope:reader.scope,byte_gate:"exact raw SHA256, Git, byte counts, original row order and LF; opaque gzip capture and CRC/ISIZE gate remains separately required",H_calls:0,subject_or_VM_runs:0};
  });}
 };
}
