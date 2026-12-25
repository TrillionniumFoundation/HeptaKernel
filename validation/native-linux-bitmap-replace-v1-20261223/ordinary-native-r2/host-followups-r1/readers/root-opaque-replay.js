function verifyReplaceOpaqueArchives(indexText,metadataEnvelopeText,partTexts,reportText,bindings,I,P,N,O){
 const same=(a,b)=>I.canonical(a)===I.canonical(b),checks=[],ck=(check,pass)=>{if(!pass)throw Error(check);checks.push({check,pass:true});};
 const index=JSON.parse(indexText),report=JSON.parse(reportText),metaEnvelope=JSON.parse(metadataEnvelopeText),metaText=P(metaEnvelope.projection,bindings,"restore",I).text,metadata=JSON.parse(metaText);
 ck("whole metadata envelope inverse",same(I.identity(metaText),metaEnvelope.original_identity));
 ck("complete metadata envelope identity",same(I.identity(metadataEnvelopeText),index.metadata_originals));
 ck("exact original actual gzip report",same(I.identity(reportText,384),index.actual_gzip_process_decompression_bound_by_report));
 ck("exact opaque helper identity",index.opaque_helper.git_blob==="2ae1c69f6862e55a233dc8a57814a9e2f3398a1a");
 ck("archive collector makes no new producer or UTF8 binary claim",index.new_producer_starts===0&&index.binary_UTF8_Git_GET_performed===false&&index.collector_binary_UTF8_decode===false&&index.collector_decompression_executed===false);
 ck("all four original metadata pairs",metadata.files.length===4&&metadata.new_H_writes===0&&metadata.new_producer_starts===0&&metadata.raw_body_downloaded_by_collector===false);
 const metas={};
 for(const [n,f]of metadata.files.entries()){
  const pin=report.files.find(x=>x.original_identity.name===f.name);ck("metadata "+n+" exact named raw source",!!pin&&["archive","raw"].includes(f.group));
  const path=f.group==="archive"?pin.archive:pin.source,expected=f.group==="archive"?pin.archive_identity:pin.original_identity;
  for(const [when,r]of [["before",f.before],["after",f.after]]){
   ck("metadata "+n+" "+when+" exact original identity",same(I.identity(r.original_response_text),r.original_response_identity));
   ck("metadata "+n+" "+when+" exact original request",r.kind==="info"&&same(JSON.parse(r.request_text),r.request)&&same(r.request,{host:"desktop",path}));
   ck("metadata "+n+" "+when+" original MCP success",JSON.parse(r.original_response_text).isError===false);
  }
  ck("metadata "+n+" full original strings unchanged",f.before.original_response_text===f.after.original_response_text);
  ck("metadata "+n+" all numeric words unchanged",same(N(f.before.original_response_text,I),N(f.after.original_response_text,I)));
  const p=I.U(JSON.parse(f.before.original_response_text));
  ck("metadata "+n+" all physical pins and nlink",p.path===path&&p.size===expected.bytes&&p.sha256===expected.sha256&&p.mode===expected.mode&&p.version===expected.version&&p.metadata.link_count===1);
  metas[f.group+":"+f.name]={file:f,value:p};
 }
 const files=[],parts=[];let pages=0,ackCount=0,totalBytes=0;
 for(const [fi,file]of index.files.entries()){
  const rawName=file.file_name.replace(/\.gz$/,""),pinned=report.files.find(x=>x.original_identity.name===rawName),meta=metas["archive:"+rawName],whole=new Uint8Array(file.whole_original_identity.bytes);let offset=0,filePages=0;
  ck("file "+fi+" exact report archive name",file.file_name===rawName+".gz"&&!!pinned&&!!meta);
  ck("file "+fi+" exact whole physical identity",file.whole_original_identity.bytes===pinned.archive_identity.bytes&&file.whole_original_identity.sha256===pinned.archive_identity.sha256&&file.whole_original_identity.mode===384&&file.original_version===pinned.archive_identity.version&&file.original_nlink===1);
  for(const [pi,row]of file.ordered_parts.entries()){
   const ct=partTexts[row.capture.git_blob],at=partTexts[row.ack.git_blob];
   ck("part "+fi+":"+pi+" complete Git capture identity",typeof ct==="string"&&same(I.identity(ct),row.capture));
   ck("part "+fi+":"+pi+" complete Git ACK identity",typeof at==="string"&&same(I.identity(at),row.ack));
   const env=JSON.parse(ct),raw=P(env.projection,bindings,"restore",I).text,c=JSON.parse(raw),a=JSON.parse(at);
   ck("part "+fi+":"+pi+" whole original capsule inverse",same(I.identity(raw),env.original_identity));
   const r=O.restorePart(c,I),ac=O.verifyCreate(a.original_create,c,I);
   ck("part "+fi+":"+pi+" exact author restore checks",same(r.checks,c.restoration_checks)&&r.checks.length===row.opaque_restore_checks);
   ck("part "+fi+":"+pi+" exact author ACK checks",same(ac.checks,a.verification_checks)&&ac.checks.length===row.actual_ACK_checks);
   ck("part "+fi+":"+pi+" exact all physical and reported pins",same(c.original_archive_report_identity,I.identity(reportText,384))&&c.source_file_name===file.file_name&&c.part_number===pi&&row.part_number===pi&&same(c.part_identity,row.part_identity)&&same(c.part_range,row.part_range)&&c.part_range.start===offset&&same(a.part_identity,row.part_identity)&&same(a.part_public_envelope,row.capture)&&same(a.part_range,row.part_range)&&a.source_file_name===file.file_name);
   ck("part "+fi+":"+pi+" same complete before metadata",c.original_file_before.original_response_text===meta.file.before.original_response_text&&same(c.original_file_before.request,meta.file.before.request));
   ck("part "+fi+":"+pi+" binary remained opaque",c.binary_UTF8_decoding===false&&c.new_H_writes===0&&a.whole_opaque_binary_UTF8_GET_performed===false);
   const b=I.base64Decode(c.opaque_part_base64);whole.set(b,offset);offset+=b.length;filePages+=r.pages.length;ackCount++;
   ck("part "+fi+":"+pi+" original exact page census",r.pages.length===row.original_pages);
   parts.push({file:file.file_name,part_number:pi,capture:row.capture,ack:row.ack,part_identity:row.part_identity,part_range:row.part_range,original_pages:r.pages.length,opaque_original_checks:r.checks,actual_CREATE_checks:ac.checks,original_before_identity:c.original_file_before.original_response_identity});
  }
  const id=I.identity(whole,384);
  ck("file "+fi+" whole ordered byte join identity",offset===whole.length&&same(id,file.whole_original_identity)&&filePages===file.full_original_pages);
  ck("file "+fi+" whole actual CREATE qualification",file.whole_binary_actual_Git_created===(file.ordered_parts.length===1)&&file.whole_computed_Git_is_not_an_actual_CREATE_when_multipart===(file.ordered_parts.length>1));
  files.push({file:file.file_name,whole_identity:id,original_version:file.original_version,original_pages:filePages,actual_parts:file.ordered_parts.length,whole_binary_actual_Git_created:file.whole_binary_actual_Git_created,whole_binary_UTF8_GET_performed:false,full_byte_concatenation_verified:true});
  pages+=filePages;totalBytes+=whole.length;
 }
 ck("complete original page and actual CREATE census",pages===61&&pages===index.complete_original_pages&&ackCount===10&&ackCount===index.actual_binary_CREATE_ACK_count);
 ck("complete compressed byte census",totalBytes===3962541&&totalBytes===index.actual_compressed_bytes&&totalBytes===report.archive_total_bytes);
 return {schema:"heptakernel.root-replace-opaque-archive-replay.v1",checks,parts,files,complete_original_pages:pages,actual_binary_CREATE_ACKs:ackCount,complete_compressed_bytes:totalBytes,opaque_original_checks:parts.reduce((n,x)=>n+x.opaque_original_checks.length,0),actual_CREATE_checks:parts.reduce((n,x)=>n+x.actual_CREATE_checks.length,0),new_producer_starts:0,new_H_calls:0,root_decompression_executed:false,original_raw_losslessness_bound_to_actual_gzip_report:I.identity(reportText,384),collector_binary_UTF8_decode:false,binary_UTF8_Git_GET_performed:false,original_transport_error_retained:index.retained_transport_error,new_same_request_recovery_retained:index.one_new_same_request_recovery};
}