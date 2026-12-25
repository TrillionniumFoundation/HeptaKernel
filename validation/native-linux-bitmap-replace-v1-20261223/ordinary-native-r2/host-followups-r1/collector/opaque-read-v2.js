async function collectOpaqueArchivePart(name,partNumber,start,end){
 const P="replace64_host_followups_collection:",I=eval(load("standard_integrity_util_v2")),O=eval(load(P+"opaque_helper").text),capture=eval("("+load(P+"record_source")+")"),seal=eval("("+load(P+"seal_capture_source")+")");
 const before=load(P+"archive_before:"+name),m=I.U(JSON.parse(before.original_response_text)),role="opaque_"+name.replace(/[^a-z0-9]/g,"_")+"_part_"+String(partNumber).padStart(3,"0");
 if(!Number.isSafeInteger(start)||!Number.isSafeInteger(end)||start<0||end<=start||end>m.size||end-start>458752||start%65536!==0)throw Error("explicit bounded original part interval");
 if(load(P+role+":binary_create_dispatched"))throw Error("existing binary create dispatch; inspect original recorded ACK, never repeat");
 const pages=[],body=new Uint8Array(end-start);let offset=start;
 while(offset<end){
  const key=P+"archive_page:"+name+":"+offset;let record=load(key+":recovery_record")||load(key);
  if(!record){
   if(load(key+":pending"))throw Error("prior pending original read has no response; retain unknown");
   const request={host:"desktop",path:m.path,expected_version:m.version,offset,limit:65536};
   store(key+":pending",{kind:"binary",request,request_text:JSON.stringify(request)});
   const raw=await tools.mcp__codex_apps__h_binary_read(request);record=capture("binary",request,raw,I);store(key,record);
   if(raw.isError)throw Error("original opaque page error; preserved");
  }
  const p=I.U(JSON.parse(record.original_response_text)),bytes=I.base64Decode(p.data_base64);
  if(p.path!==m.path||p.version!==m.version||p.offset!==offset||p.size!==m.size||p.next_offset!==offset+bytes.length||p.next_offset>end||I.sha256(bytes)!==p.chunk_sha256||p.eof!==(p.next_offset===m.size))throw Error("opaque original fixed page identity");
  body.set(bytes,offset-start);pages.push(record);offset=p.next_offset;
 }
 const cap={schema:"heptakernel.opaque-original-pages-part.v1",original_file_before:before,original_archive_report_identity:load(P+"gzip_report_capture").identity,source_file_name:name+".gz",part_number:partNumber,part_range:{start,end},part_identity:I.identity(body),opaque_part_base64:I.base64Encode(body),pages:pages.map(r=>O.factorPage(r,start,I)),new_H_writes:0,binary_UTF8_decoding:false};
 const restored=O.restorePart(cap,I);
 for(let n=0;n<pages.length;n++)if(restored.pages[n].original_response_text!==pages[n].original_response_text||restored.pages[n].request_text!==pages[n].request_text)throw Error("complete actual original page roundtrip");
 cap.restoration_checks=restored.checks;store(P+role+"_private",cap);
 const publicId=await seal(P,role+"_capture",cap,load(P+"binding_aliases"));
 const request={repository_full_name:"TrillionniumFoundation/HeptaKernel",content:cap.opaque_part_base64,encoding:"base64"};
 store(P+role+":binary_create_dispatched",true);store(P+role+":original_create_request_text",JSON.stringify(request));
 const raw=await tools.mcp__codex_apps__github_create_blob(request);store(P+role+":binary_create_reply",{original_response_text:JSON.stringify(raw),original_response_identity:I.identity(JSON.stringify(raw))});
 const ack=O.factorCreate(request,raw,I),verified=O.verifyCreate(ack,cap,I);
 const ackCap={schema:"heptakernel.opaque-original-binary-git-create.v1",opaque_helper:load(P+"opaque_helper").identity,part_public_envelope:publicId,part_identity:cap.part_identity,part_range:cap.part_range,source_file_name:cap.source_file_name,original_create:ack,verification_checks:verified.checks,whole_opaque_binary_UTF8_GET_performed:false};
 const ackText=I.canonical(ackCap);store(P+role+"_ack",{text:ackText,identity:I.identity(ackText)});
 const ackId=await eval("("+load("safe_git_create_read_function_v3")+")")(P,role+"_ack");
 const row={source_file_name:cap.source_file_name,part_number:partNumber,part_range:cap.part_range,part_identity:cap.part_identity,original_pages:pages.length,capture:publicId,ack:ackId,opaque_restore_checks:restored.checks.length,actual_ACK_checks:verified.checks.length};
 store(P+role+"_row",row);const all=load(P+"opaque_part_rows")||[];all.push(row);store(P+"opaque_part_rows",all);
 const F=eval("("+load("complete_git_get_factor_source")+")");
 for(const r of [role+"_capture",role+"_ack"]){const back=load(P+r+":READBACK");if(back){store(P+r+":READBACK_factored",F(back,load(P+r),I));store(P+r+":READBACK",null);}}
 store(P+role+":original_create_request_text",null);
 return row;
}
