function replayReplaceOpaqueArchive(privateBindings,T,I){
 "use strict";
 const manifest=JSON.parse(T.replay_manifest),checks=[],same=(a,b)=>I.canonical(a)===I.canonical(b),ck=(name,pass)=>{if(!pass)throw Error(name);checks.push({check:name,pass:true});},add=(prefix,list)=>{for(const c of list)ck(prefix+"/"+c.check,c.pass===true);},U=I.U;
 ck("complete 27-role material manifest",manifest.schema==="heptakernel.replace-opaque-archive-replay-materials.v1"&&manifest.required_public_sources.length===27);
 for(const r of manifest.required_public_sources)ck("full actual public text "+r.role,typeof T[r.role]==="string"&&same(I.identity(T[r.role]),{bytes:r.bytes,sha256:r.sha256,git_blob:r.git_blob,mode:r.mode}));
 const lex=eval(T.lexical),O=eval(T.opaque_reader);
 function restore(role){
  const e=JSON.parse(T[role]);ck(role+" complete reversible envelope",typeof e.projection==="string"&&e.whole_original_inverse_verified===true&&Array.isArray(e.private_slots));
  for(const s of e.private_slots){const b=privateBindings[s.marker];ck(role+" exact private slot "+s.marker,typeof b==="string"&&I.identity(b).bytes===s.bytes&&I.identity(b).sha256===s.sha256);}
  const text=lex(e.projection,privateBindings,"restore",I).text;
  ck(role+" whole original lexical identity",same(I.identity(text,e.original_identity.mode),e.original_identity));
  ck(role+" exact inverse projection",lex(text,privateBindings,"project",I).text===e.projection);
  return JSON.parse(text);
 }
 const critical=restore("gzip_critical"),g=JSON.parse(critical.report.body_text),metadata=restore("metadata"),binary=JSON.parse(T.binary_manifest),metaBy={};
 ck("same independently captured complete gzip report",same(I.identity(critical.report.body_text,384),critical.report.identity)&&critical.report.identity.git_blob==="8d422b0e687bae01dfbcd4791f0ca97741306173");
 ck("actual gzip data-only PASS",g.status==="LOSSLESS_ARCHIVE_PASS"&&g.files.length===2&&g.original_total_bytes===40192376&&g.archive_total_bytes===3962541);
 ck("four fresh complete before-after metadata pairs",metadata.files.length===4);
 for(const f of metadata.files){
  const key=f.group+"/"+f.name;ck("unique metadata role "+key,!metaBy[key]);metaBy[key]=f;
  for(const [side,r]of [["before",f.before],["after",f.after]]){
   ck(key+" "+side+" whole original response",same(I.identity(r.original_response_text),r.original_response_identity));
   ck(key+" "+side+" exact original request text",same(JSON.parse(r.request_text),r.request));
   ck(key+" "+side+" original successful info response",r.kind==="info"&&JSON.parse(r.original_response_text).isError===false);
  }
  const b=U(JSON.parse(f.before.original_response_text)),row=g.files.find(x=>x.original_identity.name===f.name),pin=f.group==="raw"?row.original_identity:row.archive_identity,path=f.group==="raw"?row.source:row.archive;
  ck(key+" unchanged whole original metadata",f.before.original_response_text===f.after.original_response_text);
  ck(key+" exact original info requests",same(f.before.request,{host:"desktop",path})&&same(f.after.request,{host:"desktop",path}));
  ck(key+" exact actual report identity",b.path===path&&b.size===pin.bytes&&b.sha256===pin.sha256&&b.mode===384&&b.mode===pin.mode&&b.version===pin.version&&b.metadata.link_count===1);
 }
 const error=restore("error_prefix"),recovery=restore("recovery_page"),er=O.restorePart(error,I),rr=O.restorePart(recovery,I);
 add("retained original successful prefix",er.checks);add("new exact-read recovery original",rr.checks);
 ck("retained original SSH failure identity",same(I.identity(error.original_error.original_response_text),error.original_error.original_response_identity));
 ck("retained original SSH255 response",JSON.parse(error.original_error.original_response_text).isError===true&&error.original_error.original_response_text.includes("failed with 255"));
 ck("exact same failed and new recovery request",error.original_error.request_text===rr.pages[0].request_text&&same(error.original_error.request,rr.pages[0].request));
 ck("new response never substituted as historical original",error.original_error.original_response_text!==rr.pages[0].original_response_text&&recovery.source.startsWith("new single fixed-version read"));
 ck("diagnostic prefixes do not claim binary CREATE",error.binary_Git_CREATE_performed===false&&recovery.binary_Git_CREATE_performed===false);
 let pageTotal=0,ackTotal=0,byteTotal=0,opaqueChecks=0,ackChecks=0;const files=[];
 ck("exact two original gzip files",binary.files.length===2&&same(binary.files.map(x=>x.file_name),["journal.jsonl.gz","observations.jsonl.gz"]));
 for(const file of binary.files){
  const name=file.file_name.slice(0,-3),rawMeta=metaBy["archive/"+name],before=U(JSON.parse(rawMeta.before.original_response_text)),bytes=new Uint8Array(before.size),rows=file.ordered_parts;let offset=0,filePages=0;
  ck(name+" exact part count",rows.length===(name==="journal.jsonl"?1:9));
  for(let n=0;n<rows.length;n++){
   const row=rows[n],role=manifest.opaque_parts.find(x=>x.file_name===file.file_name&&x.part_number===n);
   ck(name+" part "+n+" complete material role",!!role);
   const part=restore(role.capture_role),ack=JSON.parse(T[role.ack_role]),pr=O.restorePart(part,I),ar=O.verifyCreate(ack.original_create,part,I),b=I.base64Decode(part.opaque_part_base64);
   add(name+" part "+n+" original pages",pr.checks);add(name+" part "+n+" actual CREATE",ar.checks);opaqueChecks+=pr.checks.length;ackChecks+=ar.checks.length;
   ck(name+" part "+n+" exact material identities",same(I.identity(T[role.capture_role]),row.capture)&&same(I.identity(T[role.ack_role]),row.ack)&&same(part.part_identity,row.part_identity)&&same(part.part_range,row.part_range));
   ck(name+" part "+n+" exact original-before donor",same(part.original_file_before,rawMeta.before));
   ck(name+" part "+n+" actual original report binding",same(part.original_archive_report_identity,critical.report.identity));
   ck(name+" part "+n+" actual CREATE content/capture binding",same(ack.part_public_envelope,row.capture)&&same(ack.part_identity,row.part_identity)&&same(ack.part_range,row.part_range)&&ack.whole_opaque_binary_UTF8_GET_performed===false);
   ck(name+" part "+n+" exact stored verification",same(part.restoration_checks,pr.checks)&&same(ack.verification_checks,ar.checks));
   ck(name+" part "+n+" entire ordered byte interval",part.part_number===n&&part.source_file_name===file.file_name&&part.part_range.start===offset&&part.part_range.end===offset+b.length&&b.length<=458752);
   if(name==="observations.jsonl"&&n===1){const recovered=pr.pages.find(x=>x.request.offset===720896);ck("full final part contains the separately retained new response",recovered?.original_response_text===rr.pages[0].original_response_text);}
   bytes.set(b,offset);offset+=b.length;filePages+=pr.pages.length;pageTotal+=pr.pages.length;ackTotal++;
  }
  const whole=I.identity(bytes,before.mode);
  ck(name+" complete original bytes and SHA",offset===before.size&&whole.sha256===before.sha256&&same(whole,file.whole_original_identity));
  ck(name+" complete original version and page coverage",file.original_version===before.version&&file.original_nlink===1&&file.full_original_pages===filePages&&filePages===Math.ceil(before.size/65536));
  ck(name+" correct whole CREATE distinction",file.whole_binary_actual_Git_created===(rows.length===1)&&file.whole_computed_Git_is_not_an_actual_CREATE_when_multipart===(rows.length>1));
  byteTotal+=whole.bytes;files.push({file_name:file.file_name,whole_original_identity:whole,original_version:before.version,pages:filePages,actual_binary_parts:rows.length,whole_binary_actual_CREATE:rows.length===1});
 }
 ck("all sixty-one successful original compressed pages",pageTotal===61&&binary.complete_original_pages===61);
 ck("all ten actual binary CREATE ACKs",ackTotal===10&&binary.actual_binary_CREATE_ACK_count===10);
 ck("whole complete compressed byte count",byteTotal===3962541&&binary.actual_compressed_bytes===byteTotal);
 ck("no opaque UTF8 decode or binary UTF8 Git GET",binary.collector_binary_UTF8_decode===false&&binary.binary_UTF8_Git_GET_performed===false&&binary.collector_decompression_executed===false);
 return {schema:"heptakernel.replace-opaque-archive-actual-replay-review.v1",checks,total_checks:checks.length,full_opaque_page_checks:opaqueChecks,actual_binary_CREATE_checks:ackChecks,files,complete_original_pages:pageTotal,actual_binary_CREATE_ACKs:ackTotal,complete_compressed_bytes:byteTotal,original_raw_bytes:40192376,retained_transport_errors:1,new_same_request_recovery_reads:1,new_H_calls_by_replay:0,new_producer_starts:0,scope:"Full opaque archive/readback and CREATE originals only. The two complete process/durable reviews and 86 actual-report checks are separately retained and independently replayable."};
}
