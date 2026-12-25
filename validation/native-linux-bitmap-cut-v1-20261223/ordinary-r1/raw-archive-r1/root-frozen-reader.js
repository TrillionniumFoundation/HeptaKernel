function verifyCutRawArchive(I,r,manifestText,binaryOriginals){
 const m=JSON.parse(manifestText),checks=[],eq=(a,b)=>I.canonical(a)===I.canonical(b),ck=(check,pass)=>{if(!pass)throw Error(check);checks.push({check,pass:true});};
 ck("actual complete archive schema",r.schema==="heptakernel.ordinary-native-lossless-raw-archive.v1"&&r.status==="ARCHIVED");
 ck("fixed lossless codec parameters",r.codec==="gzip"&&r.compression_level===6&&r.gzip_mtime===0&&typeof r.zlib_runtime==="string");
 ck("complete exact original manifest",r.input_manifest_sha256===I.sha256(manifestText));
 ck("exact two original streams",r.files.length===2&&eq(r.files.map(x=>x.name),["journal.jsonl","observations.jsonl"])&&binaryOriginals.length===2);
 for(let i=0;i<2;i++){
  const pin=m.files[i],f=r.files[i],o=f.original,a=f.archive,b=binaryOriginals[i];
  ck("stream"+i+" complete original metadata",o.path===pin.path&&o.version===pin.version&&o.bytes===pin.bytes&&o.mode===384&&o.nlink===1&&o.sha256===pin.sha256);
  ck("stream"+i+" actual original line count",o.newlines===pin.expected_newlines);
  ck("stream"+i+" computed raw identities",/^[0-9a-f]{40}$/.test(o.git_blob_computed)&&Number.isInteger(o.crc32)&&o.crc32>=0&&o.crc32<=4294967295);
  ck("stream"+i+" complete direct inverse",f.complete_original_read===true&&f.complete_gzip_inverse_verified===true&&f.complete_bytewise_inverse_verified===true);
  ck("stream"+i+" complete compressed original bytes",a.path===m.archive_directory+"/"+pin.name+".gz"&&a.path===b.path&&a.bytes===b.identity.bytes&&a.sha256===b.identity.sha256&&a.git_blob_computed===b.identity.git_blob&&a.mode===384&&a.nlink===1&&a.version===b.version);
  ck("stream"+i+" no private literal or invented raw Git create",f.private_literals_found===0&&f.raw_git_object_created===false);
 }
 ck("all complete original raw bytes",r.total_original_bytes===45200408&&r.total_original_bytes===m.total_raw_bytes&&r.files.reduce((s,x)=>s+x.original.bytes,0)===45200408);
 ck("all complete compressed bytes",r.total_archive_bytes===binaryOriginals.reduce((s,x)=>s+x.identity.bytes,0)&&r.total_archive_bytes===r.files.reduce((s,x)=>s+x.archive.bytes,0));
 for(const n of ["new_project_imports","new_compilers","new_decoders","new_subject_loads","new_subject_calls","new_guests"])ck("zero "+n,r[n]===0);
 ck("independent mathematics remains separate",r.independent_raw_mathematical_reanalysis===false);
 ck("publication not preclaimed by producer",r.full_archive_Git_publication==="pending complete original archive-body readback and actual Git ACK");
 return checks;
}
