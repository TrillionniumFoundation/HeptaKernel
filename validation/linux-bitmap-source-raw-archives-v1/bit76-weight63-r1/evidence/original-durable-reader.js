function verifyOriginalSourceRawGzipDurables(capsule,job,I,VT,N,endpoint){
 const checks=[],same=(a,b)=>I.canonical(a)===I.canonical(b),U=I.U;
 const ck=(check,ok)=>{if(!ok)throw Error(check);checks.push({check,pass:true});};
 const names=["child.json","exit.json","exit.witness.json","launch.json","launch.lock","owner-intent.json","owner.lock","request.json","runner.py","started.json","stderr.log","stdin.bin","stdout.log"];
 function original(r,kind,request,label){
  ck(label+" actual capture kind",r.kind===kind);
  ck(label+" entire original response identity",same(I.identity(r.original_response_text),r.original_response_identity));
  ck(label+" entire original request serialization",same(JSON.parse(r.request_text),r.request));
  ck(label+" exact actual request",same(r.request,request));
  const raw=JSON.parse(r.original_response_text);
  ck(label+" original successful MCP response",raw.isError===false);
  return raw;
 }
 ck("exact actual job",capsule.job_id===job.id);
 ck("actual thirteen names and ordinal order",Array.isArray(capsule.files)&&same(capsule.files.map(f=>f.name),names));
 ck("actual batch and metadata census no invented pages",capsule.page_reads===0&&capsule.metadata_reads===26);
 const paths=names.map(n=>job.remote_job_dir+"/"+n),raw=original(capsule.batch,"batch",{host:"desktop",paths,max_file_bytes:65536,max_response_bytes:262144},"batch"),batch=U(raw);
 ck("original batch serialization method declared",capsule.batch_original_response_serialization==="JSON.stringify captured before any canonical outer wrapper");
 ck("complete independent UTF8 batch scope",batch.encoding==="utf-8"&&batch.atomic_snapshot===false&&batch.snapshot_scope==="independent_file"&&batch.truncated===false&&batch.files.length===13);
 const files={},texts={},summaries=[];
 for(let i=0;i<names.length;i++){
  const name=names[i],f=capsule.files[i],path=paths[i],item=batch.files[i],before=original(f.before,"info",{host:"desktop",path},name+" before"),after=original(f.after,"info",{host:"desktop",path},name+" after");
  ck(name+" complete original metadata string equality",f.before.original_response_text===f.after.original_response_text);
  ck(name+" original metadata numeric lexemes",same(N(f.before.original_response_text,I),N(f.after.original_response_text,I)));
  ck(name+" actual batch ordinal and complete body",f.batch_file_index===i&&f.body_kind==="complete_utf8_batch"&&item.path===path&&item.eof===true);
  const v=VT(before,after,item);
  ck(name+" complete identity and physical mode",same(v.identity,f.original_identity)&&v.identity.mode===(name==="runner.py"?448:384));
  files[name]=v;texts[name]=v.text;summaries.push({name,identity:v.identity,version:v.version,body_capture:"actual_complete_independent_UTF8_batch",actual_batch_item:i});
 }
 const list=original(capsule.listing,"view",{path:"ssh://"+endpoint+job.remote_job_dir,full:true,include_hidden:true,max_depth:1},"directory");
 const listing=list.content.filter(c=>c.type==="text").map(c=>c.text).join("\n"),entries=listing.trimEnd().split("\n").map(x=>x.split("\t")[0]).sort();
 ck("actual directory exact thirteen-file set",same(entries,names));
 return{schema:"heptakernel.source-raw-gzip-original-durables-review.v1",checks,check_count:checks.length,texts,files,summaries,actual_directory_entries:entries,complete_files:13,complete_bytes:summaries.reduce((n,x)=>n+x.identity.bytes,0),original_response_counts:{metadata:26,batch:1,directory:1,binary_pages:0}};
}