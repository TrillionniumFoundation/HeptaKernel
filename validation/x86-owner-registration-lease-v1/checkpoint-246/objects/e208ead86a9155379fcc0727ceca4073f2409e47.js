function reviewActualOwnerIrqArchiveReport(reportText,stdinText,sourceReportText,sourceCriticalRow,rawMetadata,I){
 const report=JSON.parse(reportText),pin=JSON.parse(stdinText),checks=[],eq=(a,b)=>I.canonical(a)===I.canonical(b),id3=x=>({bytes:x.bytes,sha256:x.sha256,git_blob:x.git_blob});
 function ck(check,pass){if(!pass)throw Error(check);checks.push({check,pass:true});}
 const stat=p=>({bytes:p.identity.bytes,mode:p.mode,nlink:p.nlink,version:p.version});
 ck("archive output schema and success",report.schema==="heptakernel.task-owner-irq-eligibility-source-raw-archive.actual.v1"&&report.status==="LOSSLESS_ARCHIVE_PASS");
 ck("producer execution and semantic scope preserved",report.source_or_native_reexecuted===false&&report.independent_raw_semantic_validation===false&&report.git_archive_complete===false);
 ck("complete original input pin",eq(report.input_pin_identity,id3(I.identity(stdinText))));
 ck("complete frozen owner input bytes and schema",I.gitBlob(stdinText)==="71de506dd5e152efce6534bfeb45801bfd3ac5f8"&&pin.schema==="heptakernel.task-owner-irq-eligibility-source-raw-archive.inputs.v1");
 ck("fixed lossless gzip construction",eq(report.method,{chunk_bytes:1048576,compression:"stdlib gzip",filename:"",level:6,mtime:0,verification:"complete SHA256/Git/size/LF/CRC32/ISIZE; no direct memcmp"}));
 ck("two ordered source streams",pin.files.length===2&&report.files.length===2&&pin.files.map(f=>f.relative_path).join("|")==="observations.jsonl|checks.jsonl");
 ck("exact actual source report bytes",eq(pin.source_report.identity,id3(I.identity(sourceReportText)))&&eq(report.source_report.identity,pin.source_report.identity)&&report.source_report.relative_path===pin.source_report.relative_path);
 ck("source report version is original captured version",sourceCriticalRow.version===pin.source_report.version&&sourceCriticalRow.mode===384&&eq(id3(sourceCriticalRow.identity),pin.source_report.identity));
 for(const [label,s]of [["before",report.source_report.before],["after",report.source_report.after],["descriptor_after",report.source_report.descriptor_after],["after_all",report.source_report_after_all_archives]])ck("stable source report "+label,eq(s,stat(pin.source_report)));
 for(let j=0;j<2;j++){
  const p=pin.files[j],f=report.files[j],name=p.relative_path.split("/").pop(),m=rawMetadata[name],expected=stat(p);
  ck(name+" original before and after exact response text",m.before.original_response_text===m.after.original_response_text);
  for(const side of ["before","after"]){const r=m[side],a=I.U(JSON.parse(r.original_response_text));ck(name+" "+side+" original response identity",eq(I.identity(r.original_response_text),r.original_response_identity));ck(name+" "+side+" original metadata pin",a.path.endsWith("/"+p.relative_path)&&a.sha256===p.identity.sha256&&a.size===p.identity.bytes&&a.version===p.version&&a.mode===384&&a.metadata.link_count===1);}
  ck(name+" original relative path",f.source_relative_path===p.relative_path&&f.gzip_relative_path===name+".gz");
  ck(name+" complete raw and inflated identity",eq(f.source_identity,p.identity)&&eq(f.inflated.identity,p.identity));
  ck(name+" original and inflated LF count",f.source_lines===782&&p.rows===782&&f.inflated.lines===782);
  ck(name+" CRC and ISIZE census",f.source_crc32===f.inflated.crc32&&f.gzip_footer.crc32===f.inflated.crc32&&f.gzip_footer.isize===p.identity.bytes%4294967296);
  for(const label of ["source_before","source_after","source_descriptor_after","source_final"])ck(name+" "+label,eq(f[label],expected));
  ck(name+" stable whole-batch before and after",eq(report.original_before[name],expected)&&eq(report.original_after[name],expected));
  const g={bytes:f.gzip_identity.bytes,mode:384,nlink:1,version:f.gzip_hash_before_inflate.before.version};
  ck(name+" explicit compressed content identity",Number.isSafeInteger(g.bytes)&&g.bytes>=18&&/^[0-9a-f]{40}$/.test(f.gzip_identity.git_blob)&&/^[0-9a-f]{64}$/.test(f.gzip_identity.sha256));
  for(const label of ["gzip_hash_before_inflate","gzip_hash_after_inflate"]){const z=f[label];ck(name+" "+label+" exact whole hash",eq(z.identity,f.gzip_identity));for(const s of ["before","after","descriptor_after"])ck(name+" "+label+" "+s,eq(z[s],g));}
  ck(name+" stable inflate descriptor",eq(f.gzip_inflate_descriptor_after,g));
  ck(name+" original producer Git scope",f.git_identity_scope==="computed byte identity; no Git CREATE performed");
 }
 ck("complete raw byte total",report.total_raw_bytes===pin.files.reduce((s,f)=>s+f.identity.bytes,0)&&report.total_raw_bytes===35693593);
 ck("complete compressed byte total",Number.isSafeInteger(report.total_gzip_bytes)&&report.total_gzip_bytes>0&&report.total_gzip_bytes===report.files.reduce((s,f)=>s+f.gzip_identity.bytes,0));
 ck("complete original line total",report.total_lines===1564);
 return {schema:"heptakernel.owner-irq-archive-report-original-review.v1",status:"ACTUAL_REPORT_AND_INPUT_BINDINGS_PASS",checks,actual_report:id3(I.identity(reportText)),raw_bytes:report.total_raw_bytes,compressed_bytes:report.total_gzip_bytes,rows:report.total_lines,full_compressed_capture_and_raw_semantics:"SEPARATE_GATES",H_calls:0,producer_starts:0};
}