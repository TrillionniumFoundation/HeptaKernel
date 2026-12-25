function verifyReplaceHostFollowupActualReports(mathText,gzipText,mathRequestText,gzipRequestText,mathStdoutText,gzipStdoutText,I){
 const checks=[],same=(a,b)=>I.canonical(a)===I.canonical(b),ck=(name,ok)=>{if(!ok)throw Error(name);checks.push({check:name,pass:true});},m=JSON.parse(mathText),g=JSON.parse(gzipText),mq=JSON.parse(mathRequestText),gq=JSON.parse(gzipRequestText),mp=JSON.parse(mq.stdin),gp=JSON.parse(gq.stdin),ms=JSON.parse(mathStdoutText),gs=JSON.parse(gzipStdoutText);
 ck("exact frozen math request",I.identity(mathRequestText).git_blob==="1799115e41fd37734f2c645ce6650a4df5913d34");
 ck("exact frozen gzip request",I.identity(gzipRequestText).git_blob==="75e04ed6311ed7c52c56be3073364f6757a84918");
 ck("unchanged math program",I.identity(mq.args[4]).git_blob==="2926f0870ffab32fee228626cae9f7533759d0b3");
 ck("unchanged gzip program",I.identity(gq.args[4]).git_blob==="d0ac379ea623f42bddd439ad9c3cde025869c510");
 const base=mq.args[5];ck("same fixed ordinary base",base===gq.args[5]&&mq.cwd===base&&gq.cwd===base&&base.endsWith("/linux-bitmap-replace-ordinary-native-desktop-r2"));
 for(const[q,name]of[[mq,"math"],[gq,"gzip"]]){
  ck(name+" unchanged executable and isolation flags",q.executable==="/usr/bin/python3"&&same(q.args.slice(0,4),["-I","-S","-B","-c"]));
  ck(name+" unchanged resource limits",q.timeout_seconds===900&&q.memory_max_bytes===1073741824&&q.cpu_quota_percent===100&&q.nice===10);
  ck(name+" unchanged deterministic environment",same(q.env,{LC_ALL:"C.UTF-8",TZ:"UTC"}));
  ck(name+" explicit original metadata stdin",Object.prototype.hasOwnProperty.call(q,"stdin")&&typeof q.stdin==="string"&&q.stdin.length>0);
 }
 ck("same actual raw inputs across both requests",same(mp.streams,gp));
 ck("exact original raw source census",mp.streams.length===2&&same(mp.streams.map(x=>x.name),["journal.jsonl","observations.jsonl"])&&same(mp.streams.map(x=>x.bytes),[7506288,32686088])&&same(mp.streams.map(x=>x.rows),[53248,26624]));
 ck("actual math schema and PASS",m.schema==="heptakernel.bitmap-replace-host-independent-math.v1"&&m.status==="PASS");
 ck("actual gzip schema and PASS",g.schema==="heptakernel.bitmap-replace-HOST-original-jsonl-lossless-gzip-archive.v1"&&g.status==="LOSSLESS_ARCHIVE_PASS");
 ck("math report exact stdout binding",ms.status===m.status&&ms.report_bytes===I.identity(mathText).bytes&&ms.report_sha256===I.identity(mathText).sha256);
 ck("gzip report exact stdout binding",gs.status===g.status&&gs.report===base+"/host-raw-gzip-archive-r1/report.json"&&gs.report_sha256===I.identity(gzipText).sha256);
 ck("original math metadata stdin bound",m.input_configuration_sha256===I.identity(mq.stdin).sha256);
 for(const key of["new_compilers","new_decoders","new_project_imports","new_source_tests","new_VM_calls","new_subject_calls","new_library_loads","new_guest_executions"])ck("math zero "+key,m[key]===0);
 for(const key of["compiler","decoder","project_imports","project_tests","library_loads","subject_calls","guest"])ck("gzip zero "+key,g[key]===0);
 ck("stdout zero new subject and library calls",ms.new_subject_calls===0&&ms.new_library_loads===0);
 ck("no broad runtime or Linux promotion",m.default_runtime_integrated===false&&m.syscall_complete===false&&m.full_linux_acceptance==="HOLD");
 ck("whole recorded math observation and journal census",m.checked_observations===26624&&m.checked_journal_events===53248&&ms.checked_observations===26624&&ms.checked_journal_events===53248);
 ck("complete one-state and two-state root guards census",m.complete_root_and_guard_bytes_compared===4582880&&m.complete_before_plus_after_root_bytes_compared===9165760);
 const names=["native_linux_bitmap_replace32_v1","native_linux_bitmap_replace64_v1"],all=Object.fromEntries(names.map(n=>[n,13312])),one=Object.fromEntries(names.map(n=>[n,1664]));
 ck("all and only two exports with complete counts",same(m.calls_by_export,all));
 ck("all eight alignment passes retained",Array.isArray(m.calls_by_export_and_alignment)&&m.calls_by_export_and_alignment.length===8&&m.calls_by_export_and_alignment.every(x=>same(x,one)));
 ck("all eight exact argument digests equal",Array.isArray(m.pass_argument_sha256)&&m.pass_argument_sha256.length===8&&m.pass_argument_sha256.every(x=>typeof x==="string"&&/^[0-9a-f]{64}$/.test(x)&&x===m.pass_argument_sha256[0]));
 ck("full original passes and metadata remain identical",m.all_recorded_case_passes_equal===true&&m.all_original_metadata_unchanged===true);
 const hf={alignments:[0,1,2,3,4,5,6,7],calls_by_export:all,case_count:3328,complete_root_and_guard_bytes_compared:4582880,completed_calls:26624,loaded_identity_checked_against_prior_ELF_values:true,native_library_loads:1,new_ELF_body_read:false};
 ck("exact original HOST fields without new ELF read",same(m.original_HOST_fields,hf));
 ck("original HOST report computed Git",m.original_HOST_report.git_blob==="ab09ac1f45989fbf74aa0581002d96828ab4070d");
 for(const key of["bytes","sha256","mode","version"])ck("original HOST identity "+key,m.original_HOST_report[key]===mp.host_report[key]);
 ck("gzip original HOST SHA",g.original_host_report_sha256===mp.host_report.sha256);
 ck("historical original-response gaps retained",m.original_process_provenance==="Separate actual Replace HOST/SAVED process evidence remains authoritative; this data-only verifier does not replace original process records or repair historical collector-response gaps.");
 ck("two original math streams",Array.isArray(m.original_streams)&&m.original_streams.length===2);
 ck("two original gzip streams",Array.isArray(g.files)&&g.files.length===2);
 let rawBytes=0,gzipBytes=0;
 for(let i=0;i<2;i++){
  const pin=mp.streams[i],s=m.original_streams[i],f=g.files[i],meta={bytes:pin.bytes,mode:pin.mode,version:pin.version},complete={bytes:pin.bytes,sha256:pin.sha256,newline_count:pin.rows,ends_with_newline:true};
  for(const key of["name","bytes","rows","sha256","mode","version"])ck("raw "+i+" math exact "+key,s[key]===pin[key]);
  ck("raw "+i+" actually complete mathematical body read",s.complete_original_body_read===true&&/^[0-9a-f]{40}$/.test(s.git_blob));
  ck("raw "+i+" gzip original pin",same(f.original_identity,pin));
  ck("raw "+i+" exact source and archive leaves",f.source===base+"/host-r1/"+pin.name&&f.archive===base+"/host-raw-gzip-archive-r1/"+pin.name+".gz");
  ck("raw "+i+" unchanged before after",same(f.source_before,meta)&&same(f.source_after,meta));
  ck("raw "+i+" complete original digest LF and final LF",same(f.observed_complete_original,complete));
  ck("raw "+i+" full lossless decompression digest LF and final LF",same(f.decompressed_complete_original,complete));
  ck("raw "+i+" exact gzip format and checksum",same(f.gzip,{format:"gzip",check:"CRC32_AND_ISIZE",compresslevel:6,mtime:0,filename:""}));
  const a=f.archive_identity;
  ck("raw "+i+" original archive full identity",Number.isSafeInteger(a.bytes)&&a.bytes>0&&a.mode===384&&/^[0-9a-f]{64}$/.test(a.sha256)&&typeof a.version==="string");
  rawBytes+=pin.bytes;gzipBytes+=a.bytes;
 }
 ck("whole archive and source total bytes",rawBytes===40192376&&g.original_total_bytes===rawBytes&&g.archive_total_bytes===gzipBytes&&gs.original_total_bytes===rawBytes&&gs.archive_total_bytes===gzipBytes);
 const classes=["bounded-count","captured-cap","destination-offset","destination-whole-word","mask-offset","mask-whole-word","new-offset","new-whole-word","old-offset","old-whole-word","replace-sequential-whole-word","zero-count"];
 ck("all exact semantic category keys",same(Object.keys(m.mathematical_categories).sort(),names.flatMap(n=>classes.map(c=>n+":"+c)).sort()));
 for(const n of names){
  const values=classes.map(c=>m.mathematical_categories[n+":"+c]);
  ck(n+" complete category counts with eight repeated passes",values.every(x=>Number.isSafeInteger(x)&&x>=0&&x%8===0)&&values.reduce((a,b)=>a+b,0)===13312);
 }
 ck("actual elapsed times retained as data",typeof m.elapsed_seconds==="number"&&Number.isFinite(m.elapsed_seconds)&&m.elapsed_seconds>=0&&typeof g.elapsed_seconds==="number"&&Number.isFinite(g.elapsed_seconds)&&g.elapsed_seconds>=0);
 return {schema:"heptakernel.replace-host-followup-actual-report-review.v1",checks,total:checks.length,math_report_identity:I.identity(mathText,384),gzip_report_identity:I.identity(gzipText,384),raw_bytes:rawBytes,reported_gzip_bytes:gzipBytes,actual_math_observations:26624,actual_math_journal_events:53248,raw_Git_status:"computed by completed data-only math process; collector did not download original raw bodies",gzip_body_collector_qualification:"requires separate complete fixed-version opaque page and CREATE ACK review",new_producer_starts:0};
}
