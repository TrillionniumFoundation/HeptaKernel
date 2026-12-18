
function decodeNativePages(pages) {
  requireData(pages.length>0,"nonempty native pages");
  const first=pages[0],data=new Uint8Array(first.total_bytes);let at=0;
  for(let i=0;i<pages.length;i++){
    const p=pages[i],b=decode64Data(p.data_base64);
    requireData(p.offset===at&&p.next_offset===at+b.length&&p.total_bytes===data.length&&p.result_sha256===first.result_sha256,"native page continuity");
    requireData(p.eof===(i===pages.length-1),"native page EOF");
    data.set(b,at);at+=b.length;
  }
  requireData(at===data.length&&identityData(data).sha256===first.result_sha256,"complete native payload hash");
  let s="";for(let i=0;i<data.length;i+=8192)s+=String.fromCharCode(...data.subarray(i,i+8192));
  const raw=decodeURIComponent(escape(s)),value=JSON.parse(raw);
  requireData(value.isError===false,"native tool success");
  requireData(value.content.length===1&&value.content[0].type==="text","native text envelope");
  return {raw,id:identityData(data),value,body:JSON.parse(value.content[0].text)};
}
function decodeBinaryBody(body,expected,version=null) {
  const data=decode64Data(body.data_base64),id=identityData(data);
  requireData(body.offset>=0&&body.next_offset===body.offset+data.length&&body.size===expected.bytes,"binary extent");
  requireData(id.sha256===body.chunk_sha256&&(!version||version===body.version),"binary chunk identity/version");
  requireData(body.eof===(body.next_offset===body.size),"binary EOF");
  if(body.offset===0&&body.eof)requireData(id.bytes===expected.bytes&&id.sha256===expected.sha256&&id.git_blob===expected.git_blob,"complete binary three identities");
  return {data,id};
}

// Data-only custody checks. Requires the unchanged generic byte helpers 8cdd750096410928facad2c5b9c70dba5d21f880.
// Does not invoke an original compiler, native executable, Analyzer, or the original observation source.
function readableUtf8(data) {
  let s="";for(let i=0;i<data.length;i+=8192)s+=String.fromCharCode(...data.subarray(i,i+8192));
  const text=decodeURIComponent(escape(s));
  requireData(encode64Data(utf8Data(text))===encode64Data(data),"lossless UTF8");
  return text;
}
function equalIdentity(actual, expected, label) {
  requireData(actual.bytes===expected.bytes&&actual.sha256===expected.sha256&&actual.git_blob===expected.git_blob,label);
}
function verifyTerminal(status, read, expectedJob, expectedExit) {
  requireData(status.job_id===expectedJob&&read.job_id===expectedJob,"original job identity");
  requireData(status.exit_code===expectedExit&&status.output_complete===true&&status.output_durable===true
    &&status.timed_out===false&&status.cancelled===false&&status.terminal_publication_confirmed===true,"complete original terminal");
  requireData(status.state===(expectedExit===0?"succeeded":"failed"),"terminal state");
  const result={};
  for(const name of ["stdout","stderr"]){
    const r=read[name],data=utf8Data(r.text),hex=Array.from(data,x=>x.toString(16).padStart(2,"0")).join("");
    requireData(r.offset===0&&r.eof===true&&r.next_offset===data.length&&r.size===data.length&&r.bytes_hex===hex,"whole original process stream");
    requireData(status.log_bytes[name].seen===data.length&&status.log_bytes[name].stored===data.length
      &&status.log_synced[name]===true&&status.log_truncated[name]===false&&status.log_errors[name]===null,"durable original log counts");
    result[name]=identityData(data);
  }
  return result;
}
function verifyMaterialization(materialization, report, root, prior) {
  requireData(materialization.root===root&&materialization.status==="PASS_MATERIALIZATION_ONLY"
    &&materialization.original_toolchain_files===43&&materialization.candidate_compilations===0
    &&materialization.native_subject_entries===0,"data-only original materialization");
  const files=new Map(materialization.files.map(x=>[x.path,x]));
  requireData(files.size===materialization.files.length,"distinct materialized files");
  const originals=[...files.keys()].filter(n=>n.startsWith("restored/ordinary/"));
  requireData(originals.length===43&&Object.keys(prior.compiler_inputs).length===43,"whole original43 membership");
  for(const [name, original] of Object.entries(prior.compiler_inputs)){
    const row=files.get("restored/ordinary/"+name);requireData(row&&row.mode===384,"materialized original mode600");
    equalIdentity(row,original,"original43 three identities");
  }
  for(const [name,row] of files){
    const consumed=report.inputs[root+"/"+name];
    requireData(consumed&&consumed.mode===row.mode,"materialized input consumed exactly");
    equalIdentity(consumed,row,"materialized input whole identity");
  }
  return {files:files.size,original_toolchain_files:43,original_file_bytes:originals.reduce((s,n)=>s+files.get(n).bytes,0),
    note:"Original historical compiler mode may be0700; materialized data is0600; private output compiler snapshot is0500."};
}
function verifyOriginalPacket(kind, gz, manifest, reportRaw, materialization, status, read) {
  const report=JSON.parse(reportRaw),decoded=gunzipData(gz),files=tarData(decoded.data);
  equalIdentity(identityData(gz),manifest.archive,"complete compressed original archive");
  equalIdentity(identityData(decoded.data),manifest.uncompressed_tar,"complete uncompressed original tar");
  requireData(files.size===manifest.member_count&&files.size<=96,"original archive count");
  const seen=new Set();let byteTotal=0;
  for(const row of manifest.members){
    requireData(!seen.has(row.path)&&files.has(row.path),"exact unique member");
    seen.add(row.path);const file=files.get(row.path);
    equalIdentity(identityData(file.bytes),row,"whole original member");
    requireData(file.mode===row.mode&&row.original_path===manifest.original_root+"/"+row.path,"original mode and path");
    byteTotal+=row.bytes;
  }
  requireData(byteTotal===manifest.member_bytes&&seen.size===files.size,"full archive membership");
  equalIdentity(identityData(utf8Data(reportRaw)),manifest.original_report,"original report independent read");
  requireData(encode64Data(files.get("report.json").bytes)===encode64Data(utf8Data(reportRaw)),"whole report copy");
  const f=(name)=>{requireData(files.has(name),"required original file "+name);return files.get(name).bytes;};
  const terminal=verifyTerminal(status,read,kind==="views4"?"1a2879f00a3-774e-4555":"1a287a19a00-774e-4570",kind==="views4"?1:0);
  const prior=JSON.parse(readableUtf8(f("inputs/ordinary-qualification.json")));
  requireData(prior.status==="PASS"&&report.original_toolchain_files===43,"original qualification");
  equalIdentity(identityData(f("inputs/original-compiler")),report.original_compiler,"original compiler snapshot");
  requireData(report.original_compiler.git_blob==="56a78bd57f33313b8ecbec3a87cf10794940956f"
    &&files.get("inputs/original-compiler").mode===320,"original58c executable snapshot");
  equalIdentity(identityData(f("inputs/original-frame-helper.py")),report.original_helper,"original whole helper");
  equalIdentity(identityData(f("inputs/observer.py")),report.observer,"original whole observer");
  requireData(report.host_kernel_activation===false&&report.guest_executions===0
    &&report.whole_linux_acceptance==="HOLD"&&report.whole_system_libraries_custody_claim===false,"honest execution scope");
  let commands=[];
  if(kind==="views4"){
    requireData(files.size===14&&report.status==="FAIL"&&manifest.original_status==="FAIL","failed views4 preserved");
    requireData(report.actual_HIA_compiler_calls===3&&report.actual_native_entries===0&&report.actual_Analyzer_calls===0
      &&Object.keys(report.objects).join(",")==="original04","actual three compile scope");
    const labels=["original04-compile-1","original04-compile-2","original15-compile-1"],exits=[0,0,2];
    requireData(report.commands.length===3,"only three commands");
    for(let i=0;i<3;i++){
      const c=report.commands[i],dir=i<2?"original04":"original15";
      requireData(c.label===labels[i]&&c.started===true&&c.exit_code===exits[i]&&c.timeout_seconds===120
        &&c.seconds>=0&&c.seconds<120,"exact original compiler result");
      requireData(c.cwd===manifest.original_root+"/"+dir&&c.argv.length===1
        &&c.argv[0]===manifest.original_root+"/inputs/original-compiler"
        &&JSON.stringify(c.environment)===JSON.stringify({LC_ALL:"C",PATH:""}),"original compiler invocation");
      equalIdentity(identityData(f("inputs/"+dir+".hepta")),c.stdin,"original compiler stdin");
      for(const stream of ["stdout","stderr"])equalIdentity(identityData(f(dir+"/"+c.label+"."+stream)),c[stream],"original child stream");
      requireData(c.stderr.bytes===0,"original empty compiler stderr");
      commands.push({label:c.label,started:c.started,exit_code:c.exit_code,seconds:c.seconds,stdout:c.stdout,stderr:c.stderr});
    }
    requireData(f("original15/original15-compile-1.stdout").length===0&&f("original15/original15-compile-1.stderr").length===0,"full refusal streams empty");
    const object=f("original04/candidate.o");
    requireData(encode64Data(object)===encode64Data(f("original04/original04-compile-1.stdout"))
      &&encode64Data(object)===encode64Data(f("original04/original04-compile-2.stdout")),"two original04 outputs byte-identical");
    equalIdentity(identityData(object),report.objects.original04.object,"recorded successful original04");
  }else{
    requireData(files.size===32&&report.status==="ORIGINAL_HIA_DOUBLE_COMPILE_AND_FINITE_NATIVE_ABI_PASS"
      &&manifest.original_status===report.status&&report.actual_HIA_compiler_calls===2
      &&report.actual_native_runs===2&&report.actual_native_entries===33240,"actual finite findbit scope");
    const labels=["compile-1","compile-2","gcc-O0","native-O0","gcc-O2","native-O2"];
    requireData(report.commands.length===6,"six original child commands");
    for(let i=0;i<6;i++){
      const c=report.commands[i],base=i<2?"compile/":"streams/";
      requireData(c.label===labels[i]&&c.started===true&&c.exit_code===0
        &&c.timeout_seconds===(c.label.startsWith("native-")?60:120),"exact successful original command");
      for(const stream of ["stdout","stderr"])equalIdentity(identityData(f(base+c.label+"."+stream)),c[stream],"whole saved child stream");
      requireData(c.stderr.bytes===0,"all original stderr empty");
      if(i>=2)requireData(JSON.stringify(JSON.parse(readableUtf8(f("commands/"+c.label+".json"))))===JSON.stringify(c),"whole saved command receipt");
      commands.push({label:c.label,started:c.started,exit_code:c.exit_code,seconds:c.seconds===undefined?c.elapsed_seconds:c.seconds,stdout:c.stdout,stderr:c.stderr});
    }
    const object=f("compile/candidate.o");
    requireData(encode64Data(object)===encode64Data(f("compile/compile-1.stdout"))
      &&encode64Data(object)===encode64Data(f("compile/compile-2.stdout")),"complete original double compile");
    equalIdentity(identityData(object),report.object,"whole saved object");
    const s0=f("streams/native-O0.stdout"),s2=f("streams/native-O2.stdout");
    requireData(encode64Data(s0)===encode64Data(s2),"full O0/O2 transcript equality");
    const text=readableUtf8(s0);requireData(text.endsWith("\n"),"complete native terminal LF");
    const lines=text.slice(0,-1).split("\n");
    requireData(lines.length===4166&&lines[0]==="FIND_BIT_NATIVE_V1"&&lines[lines.length-1]==="DONE,4152,12,16620","whole native membership");
    const rows=lines.filter(x=>x.startsWith("ROW,")),guards=lines.filter(x=>x.startsWith("GUARD,"));
    requireData(rows.length===4152&&guards.length===12,"full ordinary and guard rows");
    for(let i=0;i<rows.length;i++){
      const cells=rows[i].split(",");requireData(cells.length===8&&cells[1]===String(i),"ordered saved numeric row");
      const values=cells.slice(2).map(x=>{requireData(/^[0-9]+$/.test(x),"unsigned saved value");return BigInt(x);});
      requireData(values.every(x=>x>=0n&&x<=((1n<<64n)-1n))&&values.slice(2).every(x=>x<=values[0]),"u64 fields and clamped saved returns");
    }
    requireData(guards.every((line,i)=>line.split(",")[1]===String(i)),"ordered saved guard rows");
    for(const level of ["0","2"]){const n=report["native_O"+level];requireData(n.rows===4152&&n.guard_rows===12&&n.native_HIA_entries===16620,"original finite count");equalIdentity(identityData(s0),n.whole_stdout,"full native report identity");}
    requireData(report.all_fixed_inputs_and_43_toolchain_files_reread===true,"original end input reread");
    requireData(Object.keys(report.artifacts_before_report).length===31,"all original outputs represented");
    for(const [name,row] of Object.entries(report.artifacts_before_report)){equalIdentity(identityData(f(name)),row,"original output inventory");requireData(files.get(name).mode===row.mode,"original output mode");}
  }
  const root=manifest.original_root.slice(0,manifest.original_root.lastIndexOf("/"));
  const materializationChecks=verifyMaterialization(materialization,report,root,prior);
  return {kind,status:"COMPLETE_SAVED_ORIGINAL_BYTE_CUSTODY_PASS",original_status:report.status,
    original_report:identityData(utf8Data(reportRaw)),original_archive:identityData(gz),original_tar:identityData(decoded.data),
    original_members:files.size,original_member_bytes:byteTotal,original_process_streams:terminal,
    original_commands:commands,materialization:materializationChecks,
    all_original_members_crc_hash_mode_and_source_copies_verified:true,
    saved_native_transcript_shape_and_count_checked:kind==="findbit02",
    new_independent_mathematical_reexecution:false,new_compiler_calls:0,new_native_entries:0,new_Analyzer_calls:0,
    old_findbit_attempt01:"UNKNOWN_UNCHANGED",whole_linux_acceptance:"HOLD"};
}
