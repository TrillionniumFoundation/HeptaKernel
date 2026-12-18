function reviewSavedLastBitReceipts(m,api) {
  const {identity,utf8,archive}=api;
  function need(x,s){if(!x)throw Error(s);}
  function eqid(a,b,s){for(const k of ["bytes","sha256","git_blob"])need(a[k]===b[k],s+" "+k);}
  function order(x){if(Array.isArray(x))return x.map(order);if(x&&typeof x==="object")return Object.fromEntries(Object.keys(x).sort().map(k=>[k,order(x[k])]));return x;}
  function eq(a,b,s){need(JSON.stringify(order(a))===JSON.stringify(order(b)),s);}
  const M=JSON.parse(m.manifest),R=JSON.parse(m.report),C=JSON.parse(m.configuration);
  need(m.base64.endsWith("\n")&&!m.base64.endsWith("\n\n"),"one LF");
  const b64=m.base64.slice(0,-1),chunks=[];let n=0;
  for(let i=0;i<b64.length;i+=32768){const b=archive.decode(b64.slice(i,i+32768));chunks.push(b);n+=b.length;}
  const gz=new Uint8Array(n);let p=0;for(const c of chunks){gz.set(c,p);p+=c.length;}
  eqid(identity(gz),M.gzip,"gzip");need(archive.encode(gz)+"\n"===m.base64,"full base64 roundtrip");
  const tar=archive.gunzip(gz).data;eqid(identity(tar),M.tar,"TAR");
  const rows=archive.tar(tar);need(rows.size===54&&M.members.length===54&&M.member_count===54,"54 members");
  let payload=0;
  for(const r of M.members){const x=rows.get(r.path);need(!!x,"member "+r.path);eqid(identity(x.bytes),r,r.path);need(x.mode===r.mode,"mode "+r.path);payload+=x.bytes.length;}
  need(payload===1493993&&payload===M.payload_bytes,"payload bytes");
  function raw(p){need(rows.has(p),"path "+p);return rows.get(p).bytes;}
  function text(p){return Array.from(raw(p),x=>String.fromCharCode(x)).join("");}
  function json(p){return JSON.parse(text(p));}
  need(text("report.json")===m.report&&text("control/configuration.json")===m.configuration&&text("control/coordinator.py")===m.coordinator,"whole original controls");
  for(const [role,p] of Object.entries({source:"source/last-bit.hepta",abi:"source/abi.json",harness:"source/guarded.c",metadata:"source/expected-metadata.hex",cases:"source/literal-cases.json",runner:"helpers/frozen-helper.py",frame:"helpers/original-frame.py",elf:"helpers/original-elf.py"}))need(text(p)===m.inputs[role],"whole fixed input "+role);
  eqid(identity(raw("compile/original-compiler")),C.compiler,"original compiler bytes");
  for(const p of ["source/expected-native-stdout.txt","streams/native-O0.stdout","streams/native-O2.stdout"])need(text(p)===m.expected,"whole independently calculated transcript "+p);
  eqid(identity(utf8(m.expected)),R.expected_native_stdout,"expected transcript report");
  const labels=["gcc-version","last-bit-compile-1","last-bit-compile-2","gcc-build-O0","native-O0","gcc-build-O2","native-O2"];
  eq(R.commands.map(x=>x.label),labels,"seven commands");
  const checks=[];
  for(const c of R.commands){
    const st=json("commands/"+c.label+"-start.json"),rr=json("commands/"+c.label+"-result.json"),compiler=c.label.startsWith("last-bit-compile");
    eq(rr,c,"whole result "+c.label);
    if(compiler){
      need(st.original_helper==="9db079c9cea596c818119c425f3d9ce5ee15a585","original compiler helper");
      eqid(st.compiler,C.compiler,"start compiler");eqid(st.stdin,identity(raw("source/last-bit.hepta")),"start stdin");eqid(c.stdin,st.stdin,"result stdin");
      need(st.label===c.label&&st.timeout_seconds===120&&c.timeout_seconds===120&&st.output_file_hard_limit===67108864&&st.output_file_soft_limit===1048576,"compiler bound");
      eq(c.argv,[M.root+"/compile/original-compiler"],"compiler argv");eq(c.environment,{PATH:"",LC_ALL:"C"},"empty PATH");need(c.cwd===M.root+"/compile","compiler cwd");
    }else{
      for(const k of ["argv","cwd","environment","label","timeout_seconds","aggregate_reservation","output_file_hard_limit","output_file_soft_limit"])eq(st[k],c[k],"start/result "+c.label+" "+k);
      need(st.started===false&&c.owned_group_absent===true,"start and group result");
      eq(c.environment,{LC_ALL:"C",PATH:"/usr/bin:/bin",TMPDIR:M.root+"/native/tmp"},"build/native environment");need(c.cwd===M.root+"/native","build/native cwd");
    }
    for(const stream of ["stdout","stderr"])eqid(identity(raw((compiler?"compile/":"streams/")+c.label+"."+stream)),c[stream],"full stream "+c.label+" "+stream);
    need(c.started===true&&c.exit_code===0&&c.stderr.bytes===0&&c.seconds<c.timeout_seconds,"bounded successful original command");
    checks.push({label:c.label,exit_code:c.exit_code,seconds:c.seconds,timeout_seconds:c.timeout_seconds,stdout:c.stdout,stderr:c.stderr});
  }
  need(text("streams/gcc-version.stdout")==="14.2.0\n"&&R.GCC_version==="14.2.0","GCC version");
  eq(R.commands[0].argv,[C.measured_tools.gcc.path,"-dumpfullversion"],"version query");
  for(const opt of ["O0","O2"]){
    const b=R.commands.find(c=>c.label==="gcc-build-"+opt),v=R.commands.find(c=>c.label==="native-"+opt);
    eq(b.argv,[C.measured_tools.gcc.path,"-std=gnu11","-"+opt,"-Wall","-Wextra","-Werror","-fno-builtin","-fno-strict-aliasing","-fwrapv","-fno-trapv","-fno-pie","-no-pie","-Wl,-z,noexecstack","-save-temps=obj",M.root+"/source/guarded.c",M.root+"/compile/last-bit.o","-o",M.root+"/native/guarded-"+opt],"full GCC argv");
    eq(v.argv,[M.root+"/native/guarded-"+opt],"native argv");need(b.timeout_seconds===120&&v.timeout_seconds===60,"build/native timeout");
  }
  for(const p of ["compile/last-bit-compile-1.stdout","compile/last-bit-compile-2.stdout"]){const a=raw(p),b=raw("compile/last-bit.o");need(a.length===b.length&&a.every((v,i)=>v===b[i]),"complete identical compiler outputs");}
  eq(json("environment.json"),R.environment,"full environment");
  for(const [role,pin] of Object.entries(C.measured_tools)){const r=R.environment.tools[role];eqid(r,pin,"recorded fixed tool "+role);need(r.path===pin.path&&r.mode===493,"recorded tool path/mode");eqid(R.inputs[pin.path],pin,"recorded tool input");}
  need(R.status==="LINUX_FIND_LAST_BIT_GUARDED_1844_PASS"&&R.actual_HIA_compiler_calls===2&&R.actual_GCC_builds===2&&R.actual_native_runs===2&&R.actual_native_entries===1844&&R.completed_native_entries===1844,"original summary");
  need(R.automatic_retry===false&&R.original_bootstrap_replayed===false&&R.kernel_or_guest_activation===false&&R.system_library_complete_custody===false,"scope boundaries");
  const external=Object.entries(R.inputs).filter(([p])=>!p.startsWith(M.root+"/")),before=payload-M.report.bytes+external.reduce((n,[p,r])=>n+r.bytes,0);
  need(before===47670003&&before===R.budget_before_report.physical_bytes&&53+external.length===70&&R.budget_before_report.physical_files===70,"physical arithmetic");
  return {status:"SAVED_TRANSPORT_AND_RECEIPT_BYTES_PASS",gzip:identity(gz),tar:identity(tar),members:M.members,file_count:54,payload_bytes:payload,commands:checks,whole_source_compiler_and_repeat_object_bytes_checked:true,expected_stdout:identity(utf8(m.expected)),finite_native_entries:1844,physical_before_report:{files:70,bytes:before},physical_after_report_bytes:before+M.report.bytes,live_tool_bytes_independently_reread:false,full_dynamic_library_custody:false,subject_calls:0};
}
return reviewSavedLastBitReceipts;
