function prepareAggregateIndependentRawReplay(T,I,actualBinding){
 "use strict";
 const codePins={"math":"96ee9bb667c7ac7162e8863df6148e9b4e6ed711","reader":"de38c5fa1b5bdffaf202c31922059bdfadaefc06","spec":"99bab83caccbf98507ae6f9ac5c9fad80947a435","stream":"d5e859eed14b8d19bd41cf62cbe86729d8eddfc6","framer":"0f879ed57f82fa17e40e4167be38ae6d8a8f9582","gzip_callback":"46a689dd3d95b7c653dda544dbde899159814eb8","jssha":"65dc584be7ff14356dd2a9936c37605141b28283","pako":"e1bfb8f41b13481aee59177aa305b237ba7c296a"};
 for(const [role,git] of Object.entries(codePins))if(typeof T[role]!=="string"||I.gitBlob(T[role])!==git)throw Error("exact frozen data-reader dependency "+role);
 const M=eval("("+T.math+")")(I),spec=JSON.parse(T.spec);
 M.need(actualBinding&&actualBinding.schema==="heptakernel.aggregate-actual-original-data-binding.v1","future actual binding is required, not a static synthetic report");
 const material=Object.fromEntries(["driver","vm","subject","conformance","cases"].map(k=>[k,T[k]]));
 const compressed=actualBinding.gzip_files;M.need(Array.isArray(compressed)&&compressed.length===3,"three independently captured actual gzip files");
 M.shape(actualBinding.archive_root_byte_review_identity,["bytes","sha256","git_blob"],"separate actual gzip original-byte qualification");
 for(let j=0;j<3;j++){M.need(compressed[j].name===spec.declared_stream_order[j],"gzip follows exact raw stream order");M.shape(compressed[j].identity,["bytes","sha256","git_blob"],"actual compressed whole identity");M.shape(compressed[j].capture_index_identity,["bytes","sha256","git_blob"],"original complete opaque capture index identity");}
 const reader=eval("("+T.reader+")")(I,M,material,spec),framer=eval("("+T.framer+")"),makeStream=eval("("+T.stream+")"),makeGzip=eval("("+T.gzip_callback+")");
 const jm={exports:{}};new Function("module","exports",T.jssha)(jm,jm.exports);
 const pm={exports:{}};new Function("module","exports",T.pako)(pm,pm.exports);
 const stream=makeStream(I,M,reader,spec,actualBinding,jm.exports,framer),files=[];
 let decoder=null,phase=0,broken=false,done=false;
 const run=f=>{M.need(!broken&&!done,"live complete raw archive data replay");try{return f();}catch(e){broken=true;throw e;}};
 return{
  begin:function(name,originalCompressedIdentity){return run(()=>{
   M.need(decoder===null&&phase<3&&name===spec.declared_stream_order[phase],"original semantic stream order");
   M.shape(originalCompressedIdentity,["bytes","sha256","git_blob"],"actual opaque whole compressed identity; computed whole may bind actual parts");
   M.need(Number.isSafeInteger(originalCompressedIdentity.bytes)&&originalCompressedIdentity.bytes>=18&&/^[0-9a-f]{64}$/.test(originalCompressedIdentity.sha256)&&/^[0-9a-f]{40}$/.test(originalCompressedIdentity.git_blob),"complete original compressed byte identity");
   M.need(M.same(originalCompressedIdentity,compressed[phase].identity),"actual complete gzip identity fixed before replay");
   const pin=actualBinding.raw_files[phase],expected={compressed:{...originalCompressedIdentity},raw:{bytes:pin.bytes,sha256:pin.sha256,git_blob:pin.git_blob,newline_count:pin.rows,ends_with_newline:true}};
   stream.begin(name);decoder=makeGzip(pm.exports,jm.exports,expected,(chunk,offset)=>stream.push(chunk,offset));
   return{name,compressed:{...originalCompressedIdentity},raw:expected.raw};
  });},
  push:function(opaqueBytes,originalOffset){return run(()=>{M.need(decoder!==null,"one current gzip stream");return decoder.push(opaqueBytes,originalOffset);});},
  end:function(){return run(()=>{
   M.need(decoder!==null,"one current gzip stream");const byteResult=decoder.finish(),semanticFile=stream.end();
   files.push({name:spec.declared_stream_order[phase],capture_index_identity:compressed[phase].capture_index_identity,complete_gzip_byte_result:byteResult,complete_raw_identity:semanticFile});decoder=null;phase++;return files[files.length-1];
  });},
  finish:function(){return run(()=>{
   M.need(decoder===null&&phase===3,"all three complete opaque gzip streams");const semantic=stream.finish();done=true;
   return{schema:"heptakernel.aggregate-complete-archive-and-independent-data.v1",status:"PASS_COMPLETE_BYTES_AND_BOUNDED_DATA_SEMANTICS",archive_root_byte_review_identity:actualBinding.archive_root_byte_review_identity,files,independent_data_result:semantic,compressed_capture_provenance:"Must separately bind actual fixed-version original pages and actual CREATE ACKs; no whole CREATE implied by computed whole identity.",scope:reader.scope,H_calls:0,producer_starts:0,project_or_VM_execution:0};
  });}
 };
}
