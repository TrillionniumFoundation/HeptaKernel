async function finishCapturedFoldRawGzipFile(name){
 const P="fold_raw6_actual:",Q="source_raw_gzip_peer:",I=eval(load("standard_integrity_util_v2")),cap=eval("("+load("andnot_raw6_actual:capture_helper-text")+")"),seal=eval("("+load("fold_prep_actual:seal_helper-text")+")"),C=eval("("+load("root-create-verified-source")+")"),G=eval("("+load("root-git-blob-source")+")");
 const progress=load(Q+"fold:opaque_progress:"+name),report=load(P+"report"),file=report.files.find(f=>f.original_identity.name===name);
 if(!progress||!progress.complete||!file)throw Error("complete original part set required");
 const tasks=[["gzip_after:"+name+".gz",file.archive],["raw_after:"+name,file.source]];
 const rs=await Promise.allSettled(tasks.map(([role,path])=>cap(P,role,"info",{host:"desktop",path})));
 for(let n=0;n<rs.length;n++){
  if(rs[n].status!=="fulfilled")throw rs[n].reason;
  const r=rs[n].value,before=load(P+(n===0?"gzip_before:"+name+".gz":"raw_before:"+name));
  if(r.is_error||r.original_response_text!==before.original_response_text)throw Error("complete before/after metadata mismatch "+name);
 }
 const ix={schema:"heptakernel.source-raw-gzip-complete-original-file-index.v1",phase:"fold",name,report_identity:load(P+"report_identity"),gzip_before:load(P+"gzip_before:"+name+".gz"),gzip_after:load(P+"gzip_after:"+name+".gz"),raw_before:load(P+"raw_before:"+name),raw_after:load(P+"raw_after:"+name),parts:progress.parts,page_count:progress.page_count,actual_binary_create_ack_count:progress.parts.length,whole_file_digest:"COMPUTED_ONLY_UNTIL_INDEPENDENT_REPLAY",producer_starts:0};
 const role="file_index:"+name;
 await seal(P,role,ix);
 const receipts=[],R=eval("("+load("fold_raw6_candidate:receipt_factor-text")+")")(I);
 const fetch=async pin=>{
  const key=P+"byte_get:"+pin.git_blob;
  await G(key,pin.git_blob,pin);
  const body=load(key+"-text"),raw=load(key+"-read-raw");
  receipts.push({identity:pin,actual_GET:R.factor(raw,body)});
  store(key+"-text",null);store(key+"-read-raw",null);
  return body;
 };
 const verify=eval("("+load(P+"byte_verifier-text")+")");
 const result=await verify(load(P+role+"-text"),load(P+"report_text"),fetch,load(P+"byte_inputs"),I,load(P+"bindings"));
 const source=JSON.parse(load("fold_raw6_candidate:collection_contract-text")).paths.sources.find(x=>x.name===name);
 if(result.byte_verification.raw.git_blob!==source.source_reported_computed_git)throw Error("independent complete raw Git differs from actual SOURCE report");
 await C(P+"file_result:"+name,I.canonical(result));
 store(P+"byte_read_receipts:"+name,receipts);
 store(P+"file_source_git:"+name,{name,source_reported_computed_git:source.source_reported_computed_git,independently_computed_git:result.byte_verification.raw.git_blob,equal:true});
 return{name,index:load(P+role+"-identity"),result:load(P+"file_result:"+name+"-identity"),checks:result.check_count,pages:result.byte_verification.input_pages,actual_binary_CREATE_ACK:result.actual_binary_create_ack_count,whole_file_create:result.whole_file_create,compressed:result.byte_verification.compressed,raw:result.byte_verification.raw};
}