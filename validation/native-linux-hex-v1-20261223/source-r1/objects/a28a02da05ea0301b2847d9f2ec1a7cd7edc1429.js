function verifyCompleteOriginalUtf8Batch(capsule,I,TW,N,expectedDirectory,expectedNames,indexRows){
 const eq=(a,b)=>I.canonical(a)===I.canonical(b),checks=[],files={},reviews=[];
 function ck(check,pass){if(!pass)throw Error(check);checks.push({check,pass:true});}
 function record(r,kind,label){ck(label+" original response identity",eq(I.identity(r.original_response_text),r.original_response_identity));ck(label+" original request text",eq(JSON.parse(r.request_text),r.request));ck(label+" actual successful kind",r.kind===kind&&JSON.parse(r.original_response_text).isError===false);return JSON.parse(r.original_response_text);}
 const rr=capsule.batch_original_record,raw=record(rr,"batch","batch"),batch=I.U(raw);
 ck("exact complete batch request",eq(rr.request,{host:"desktop",paths:expectedNames.map(n=>expectedDirectory+"/"+n),max_file_bytes:65536,max_response_bytes:262144}));
 ck("actual independent UTF8 snapshot and no truncation",batch.encoding==="utf-8"&&batch.atomic_snapshot===false&&batch.snapshot_scope==="independent_file"&&batch.truncated===false);
 ck("all exact expected batch files",batch.files.length===expectedNames.length&&capsule.files.length===expectedNames.length);
 for(let i=0;i<expectedNames.length;i++){
  const name=expectedNames[i],f=capsule.files[i],observed=batch.files[i],row=indexRows.find(x=>x.role===name),path=expectedDirectory+"/"+name;
  ck(name+" exact declared role and path",f.role===name&&f.path===path&&observed.path===path);
  ck(name+" preserve real batch capture instead of binary pages",f.binary_pages===null&&row.capture==="actual complete UTF8 batch"&&row.pages===null&&row.batch_file_index===i);
  const before=record(f.before_record,"info",name+" before"),after=record(f.after_record,"info",name+" after");
  ck(name+" exact metadata requests",eq(f.before_record.request,{host:"desktop",path})&&eq(f.after_record.request,{host:"desktop",path}));
  ck(name+" original metadata strings and numeric lexemes",f.before_record.original_response_text===f.after_record.original_response_text&&eq(N(f.before_record.original_response_text,I),N(f.after_record.original_response_text,I)));
  const actual=TW(before,after,observed);
  ck(name+" complete original body and metadata identity",eq(f.complete_body_from_batch,{batch_response_identity:rr.original_response_identity,extraction:"I.U(JSON.parse(batch_original_record.original_response_text)).files[file_index].text",file_index:i,path})&&actual.text===observed.text&&eq(actual.identity,f.identity)&&eq(actual.identity,row.identity)&&actual.version===f.version&&actual.version===row.version&&actual.identity.mode===f.mode&&actual.identity.mode===row.actual_mode);
  ck(name+" complete body read retained",f.complete_original_read===true&&observed.eof===true);
  files[name]=actual.text;reviews.push({name,identity:actual.identity,version:actual.version,capture_kind:"actual_complete_UTF8_batch",binary_pages:null});
 }
 return {checks,files,reviews,original_response_records:1+2*expectedNames.length,complete_file_count:expectedNames.length,complete_body_bytes:reviews.reduce((a,x)=>a+x.identity.bytes,0)};
}