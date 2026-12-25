function verifySourceRawGzipArchiveReport(I,reportText,spec,pinText,privateBase) {
 const checks=[],same=(a,b)=>I.canonical(a)===I.canonical(b);
 const ck=(check,pass)=>{if(!pass)throw Error(check);checks.push({check,pass:true});};
 const report=JSON.parse(reportText),pins=JSON.parse(pinText);
 ck("whole frozen metadata stdin",["bytes","sha256","git_blob"].every(k=>I.identity(pinText)[k]===spec.private_pin_text_identity[k]));
 ck("exact frozen private base",I.identity(privateBase).sha256===spec.private_base_sha256);
 ck("exact source archive schema",report.schema===spec.schema.replace(/-source-raw[0-9]+-gzip\.assembly-spec\.v1$/,"-SOURCE-original-jsonl-lossless-gzip-archive.v1"));
 ck("actual report lossless status and scope",report.status==="LOSSLESS_ARCHIVE_PASS"&&report.scope==="Archive existing raw bytes only");
 ck("frozen original SOURCE report provenance",report.original_source_report_sha256===spec.original_source_report_identity.sha256);
 ck("complete expected stream census",Array.isArray(report.files)&&report.files.length===pins.length&&pins.length===spec.frozen_inputs.length);
 ck("data-only execution counters",["project_imports","project_tests","compiler","decoder","library_loads","subject_calls","guest"].every(k=>report[k]===0));
 ck("actual elapsed finite nonnegative",typeof report.elapsed_seconds==="number"&&Number.isFinite(report.elapsed_seconds)&&report.elapsed_seconds>=0);
 let originalBytes=0,archiveBytes=0,rows=0;
 for(let n=0;n<pins.length;n++){
  const p=pins[n],r=report.files[n],f=spec.frozen_inputs[n],meta={bytes:p.bytes,mode:p.mode,version:p.version};
  ck(n+" exact original pin provenance",same(r.original_identity,p)&&["name","bytes","sha256","mode","rows"].every(k=>p[k]===f[k])&&I.identity(p.version).sha256===f.version_sha256);
  ck(n+" exact original and archive paths",r.source===privateBase+"/"+spec.source_relative+"/"+p.name&&r.archive===privateBase+"/"+spec.output_relative+"/"+p.name+".gz");
  ck(n+" original before and after metadata unchanged",same(r.source_before,meta)&&same(r.source_after,meta));
  const expected={bytes:p.bytes,sha256:p.sha256,newline_count:p.rows,ends_with_newline:true};
  ck(n+" independently observed complete original digest and line count",same(r.observed_complete_original,expected));
  ck(n+" complete decompression replay matches observed bytes and digest",same(r.decompressed_complete_original,r.observed_complete_original));
  ck(n+" deterministic gzip format and full trailer check declaration",same(r.gzip,{format:"gzip",check:"CRC32_AND_ISIZE",compresslevel:6,mtime:0,filename:""}));
  const a=r.archive_identity;
  ck(n+" actual complete archive identity shape",same(Object.keys(a).sort(),["bytes","mode","sha256","version"])&&Number.isSafeInteger(a.bytes)&&a.bytes>0&&a.mode===384&&typeof a.version==="string"&&/^[0-9]+:[0-9]+:[0-9]+:[0-9]+:[0-9]+$/.test(a.version)&&/^[0-9a-f]{64}$/.test(a.sha256));
  ck(n+" actual archive version includes exact byte size",a.version.split(":")[2]===String(a.bytes));
  originalBytes+=p.bytes;archiveBytes+=a.bytes;rows+=p.rows;
 }
 ck("actual reported original and archive total bytes",report.original_total_bytes===originalBytes&&report.archive_total_bytes===archiveBytes&&originalBytes===spec.actual_input_total_bytes);
 ck("full original observed line total bound",rows===spec.expected_original_rows);
 return{schema:"heptakernel.source-raw-gzip-functional-report-review.v1",status:"PASS_REPORTED_LOSSLESS_ONLY",checks,check_count:checks.length,report_identity:I.identity(reportText,384),original_bytes:originalBytes,archive_bytes:archiveBytes,observed_rows:rows,stream_count:pins.length,complete_original_gzip_capture_and_independent_decompression:"REQUIRED_SEPARATELY",process_authority_and_durables:"REQUIRED_SEPARATELY",native_qualified:false,new_kernel_execution_authorized:false};
}