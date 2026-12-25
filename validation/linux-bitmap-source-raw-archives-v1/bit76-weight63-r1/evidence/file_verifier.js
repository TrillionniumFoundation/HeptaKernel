async function verifyCapturedSourceGzipFile(indexText,reportText,readCapsule,T,I,bindings) {
 "use strict";
 const checks=[],same=(a,b)=>I.canonical(a)===I.canonical(b),ck=(label,ok)=>{if(!ok)throw Error("captured gzip: "+label);checks.push({check:label,pass:true});};
 const F=eval("("+T.projector+")");
 const restore=text=>{
  const e=JSON.parse(text);for(const s of e.private_slots)ck("private slot exact "+s.marker,typeof bindings[s.marker]==="string"&&I.utf8(bindings[s.marker]).length===s.bytes&&I.sha256(bindings[s.marker])===s.sha256);
  const raw=F(e.projection,bindings,"restore",I).text;ck("complete original capsule byte identity",same(I.identity(raw),e.original_identity));return JSON.parse(raw);
 };
 const response=r=>{
  ck("original request retains exact semantic fields",same(JSON.parse(r.request_text),r.request));
  ck("complete original response identity",same(I.identity(r.original_response_text),r.original_response_identity));
  const m=JSON.parse(r.original_response_text);ck("successful original MCP response",!m.isError&&r.state==="RETURNED"&&!r.is_error);return I.U(m);
 };
 const ix=restore(indexText),report=JSON.parse(reportText),f=report.files.find(x=>x.original_identity.name===ix.name);
 ck("actual report original identity",same(I.identity(reportText,384),ix.report_identity));
 ck("expected archive entry exists",!!f);
 const gb=response(ix.gzip_before),ga=response(ix.gzip_after),rb=response(ix.raw_before),ra=response(ix.raw_after);
 ck("gzip complete metadata stable",same(gb,ga));ck("raw complete metadata stable",same(rb,ra));
 ck("both captured files are single-link",gb.metadata.link_count===1&&rb.metadata.link_count===1);
 for(const [r,p,path]of [[gb,f.archive_identity,f.archive],[rb,f.original_identity,f.source]])ck("actual report binds complete metadata "+(r===gb?"gzip":"raw"),r.path===path&&r.size===p.bytes&&r.sha256===p.sha256&&r.mode===p.mode&&r.version===p.version);
 const pins={pako:"e1bfb8f41b13481aee59177aa305b237ba7c296a",jssha:"65dc584be7ff14356dd2a9936c37605141b28283",consumer:"b4a03bca4c393fa869eaad394aab9f657985ef0c"};
 for(const [role,pin]of Object.entries(pins))ck("fixed verified implementation "+role,I.identity(T[role]).git_blob===pin);
 const loadUMD=text=>eval("(function(){const module={exports:{}};const exports=module.exports;const define=undefined;"+text+";return module.exports;})()");
 const pako=loadUMD(T.pako),JsSHA=loadUMD(T.jssha),make=eval("("+T.consumer+")");
 const v=make(pako,JsSHA,{compressed:{bytes:gb.size,sha256:gb.sha256},raw:{bytes:rb.size,sha256:rb.sha256,newline_count:f.original_identity.rows,ends_with_newline:true}});
 let offset=0,pages=0,acks=0;
 for(let k=0;k<ix.parts.length;k++){
  const pin=ix.parts[k],text=await readCapsule(pin.capsule_identity);
  ck("complete original part capsule "+k,same(I.identity(text),pin.capsule_identity));
  const part=restore(text);
  ck("exact contiguous part range "+k,part.part_index===k&&part.begin===offset&&part.end>offset&&part.end-part.begin<=393216&&part.file_size===gb.size&&part.name===ix.name&&part.phase===ix.phase&&same(part.frozen_file_metadata,gb));
  const bytes=new Uint8Array(part.end-part.begin);let local=0;
  for(const page of part.pages){
   ck("opaque factor occurs exactly once",page.original_response_template.split(page.opaque_token_base64).length===2);
   const original=page.original_response_template.replace(page.opaque_token_base64,page.opaque_base64);
   ck("whole original opaque MCP response",same(I.identity(original),page.original_response_identity));
   ck("original binary request string",same(JSON.parse(page.request_text),page.request));
   const r=page.request,u=I.U(JSON.parse(original)),b=new Uint8Array(I.base64Decode(page.opaque_base64)),n=Math.min(65536,gb.size-offset);
   ck("actual original binary tool and frozen range",page.kind==="binary"&&page.tool==="mcp__codex_apps__h_binary_read"&&page.state==="RETURNED"&&!page.is_error&&r.host==="desktop"&&r.path===gb.path&&r.expected_version===gb.version&&r.offset===offset&&r.limit===65536);
   ck("whole original page result and canonical bytes",u.path===gb.path&&u.version===gb.version&&u.size===gb.size&&u.offset===offset&&u.next_offset===offset+n&&u.eof===(offset+n===gb.size)&&b.length===n&&u.data_base64===page.opaque_base64&&I.base64Encode(b)===page.opaque_base64&&I.sha256(b)===u.chunk_sha256);
   bytes.set(b,local);local+=b.length;v.push(b,offset);offset+=b.length;pages++;
  }
  ck("all original bytes cover complete part",offset===part.end&&local===bytes.length);
  ck("complete actual binary part identity",same(I.identity(bytes,384),part.part_identity)&&same(part.part_identity,pin.part_identity));
  const a=part.original_binary_create,content=I.base64Encode(bytes);
  ck("complete original CREATE request factor",a.request_template.split(a.content_token_base64).length===2);
  const requestText=a.request_template.replace(a.content_token_base64,content),request=JSON.parse(requestText),ack=JSON.parse(a.original_response_text);
  ck("complete original CREATE request identity",same(I.identity(requestText),a.request_identity)&&request.repository_full_name==="TrillionniumFoundation/HeptaKernel"&&request.encoding==="base64"&&request.content===content);
  ck("actual immutable binary CREATE ACK",same(I.identity(a.original_response_text),a.original_response_identity)&&!ack.isError&&I.U(ack).sha===part.part_identity.git_blob&&a.actual_ack===true&&a.actual_sha===part.part_identity.git_blob);acks++;
 }
 ck("complete original file coverage",offset===gb.size&&pages===ix.page_count&&acks===ix.actual_binary_create_ack_count);
 const byteResult=v.finish();
 if(ix.parts.length===1)ck("actual whole gzip CREATE identity",byteResult.compressed.git_blob===ix.parts[0].part_identity.git_blob);
 return {schema:"heptakernel.complete-original-gzip-capture-and-independent-bytes-review.v1",status:"PASS_COMPLETE_CAPTURE_AND_INDEPENDENT_GZIP_BYTES",phase:ix.phase,name:ix.name,report_identity:ix.report_identity,index_identity:I.identity(indexText),checks,check_count:checks.length,byte_verification:byteResult,actual_binary_create_ack_count:acks,whole_file_create:ix.parts.length===1,raw_body_H_downloaded:false,whole_raw_buffer_accumulated:false,raw_working_storage:"bounded pako window/output and incremental hash state only",decompressed_content_evaluated:false,new_producer_starts:0};
}
