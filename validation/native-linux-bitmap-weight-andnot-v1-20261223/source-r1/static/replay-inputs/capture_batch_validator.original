function verifyOriginalKindBatchDurables(capsule,job,I,VT,N){
 const checks=[],same=(a,b)=>I.canonical(a)===I.canonical(b),U=I.U;
 const ck=(check,pass)=>{if(!pass)throw Error(check);checks.push({check,pass:true});};
 const names=["child.json","exit.json","exit.witness.json","launch.json","launch.lock","owner-intent.json","owner.lock","request.json","runner.py","started.json","stderr.log","stdin.bin","stdout.log"];
 function original(r,kind,request,label){
  ck(label+" capture kind",r.kind===kind);
  ck(label+" complete original response identity",same(I.identity(r.original_response_text),r.original_response_identity));
  ck(label+" complete original request text",same(JSON.parse(r.request_text),r.request));
  ck(label+" exact requested fields",same(r.request,request));
  const raw=JSON.parse(r.original_response_text);
  ck(label+" successful original MCP",raw.isError===false);
  return raw;
 }
 const paths=names.map(n=>job.remote_job_dir+"/"+n),batch=capsule.complete_original_batch;
 const rawBatch=original(batch,"batch",{host:"desktop",max_file_bytes:65536,max_response_bytes:262144,paths},"actual durable batch");
 const batchValue=U(rawBatch);
 ck("complete independent UTF8 batch",batchValue.encoding==="utf-8"&&batchValue.atomic_snapshot===false&&batchValue.snapshot_scope==="independent_file"&&batchValue.truncated===false&&batchValue.files.length===13);
 ck("all and only thirteen actual durable roles",same(Object.keys(capsule.files).sort(),names.map(n=>"durable/"+n).sort()));
 const files={},texts={},summaries=[];
 for(let i=0;i<names.length;i++){
  const name=names[i],path=paths[i],f=capsule.files["durable/"+name],item=batchValue.files[i],ref=f.complete_body_from_batch;
  const before=original(f.before,"info",{host:"desktop",path},name+" before"),after=original(f.after,"info",{host:"desktop",path},name+" after");
  ck(name+" complete unchanged original metadata",f.before.original_response_text===f.after.original_response_text);
  ck(name+" exact original metadata numeric words",same(N(f.before.original_response_text,I),N(f.after.original_response_text,I)));
  ck(name+" declared exact physical path",f.path===path);
  ck(name+" references original batch response",ref&&typeof ref==="object"&&ref.path===path&&same(ref.batch_response_identity,batch.original_response_identity));
  ck(name+" actual batch ordinal path",item.path===path);
  ck(name+" complete actual UTF8 body no invented pages",f.pages===null&&item.eof===true&&item.text===f.body_text);
  const v=VT(before,after,item),mode=name==="runner.py"?448:384;
  ck(name+" complete physical identity and mode",same(v.identity,f.identity)&&v.identity.mode===mode&&v.version===f.version);
  files[name]=v;texts[name]=v.text;summaries.push({role:name,identity:v.identity,version:v.version,method:"actual_complete_batch",actual_item_index:i});
 }
 const listing=capsule.actual_directory_listing;
 const directoryRaw=original(listing,"view",{path:"ssh://desktop"+job.remote_job_dir,full:true,include_hidden:true,max_depth:1},"actual complete directory listing");
 const directoryText=directoryRaw.content.filter(x=>x.type==="text").map(x=>x.text).join("\n");
 const directoryEntries=directoryText.trimEnd().split("\n").map(x=>x.split("\t")[0]).sort();
 ck("actual directory contains precisely thirteen durables",same(directoryEntries,names.slice().sort()));
 return {checks,files,texts,summaries,actual_directory_entries:directoryEntries,complete_files:13,complete_bytes:summaries.reduce((n,x)=>n+x.identity.bytes,0)};
}