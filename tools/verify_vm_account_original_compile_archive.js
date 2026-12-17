"use strict";
// Pure saved-data inspection of a successful original compiler packet.
function verifyVMCompileArchive(files, expected, H) {
  const need=(x,m)=>{if(!x)throw Error(m);};
  const ident=o=>({bytes:o.bytes,sha256:o.sha256,git_blob:o.git_blob});
  const same=(a,b,m)=>need(["bytes","sha256","git_blob"].every(k=>a[k]===b[k]),m);
  const decode=f=>{
    need(typeof f.base64==="string"&&f.identity.bytes<=8*1024*1024,"bounded original transport");
    const raw=new Uint8Array(f.identity.bytes);let at=0;
    for(let p=0;p<f.base64.length;p+=480000){const part=H.decode64Data(f.base64.slice(p,p+480000));raw.set(part,at);at+=part.length;}
    need(at===raw.length,"whole decoded stream");same(H.identityData(raw),f.identity,"original transport identity");return raw;
  };
  const text=raw=>{let s="";for(let p=0;p<raw.length;p+=16384)s+=String.fromCharCode(...raw.subarray(p,p+16384));return decodeURIComponent(escape(s));};
  need(files.length===2&&new Set(files.map(x=>x.name)).size===2,"complete two transported files");
  const packedFile=files.find(x=>x.name==="evidence.tar.gz"),reportFile=files.find(x=>x.name==="report.json");
  need(packedFile&&reportFile,"original packet names");
  const packed=decode(packedFile),reportBytes=decode(reportFile),reportText=text(reportBytes),r=JSON.parse(reportText);
  need(reportFile.text===reportText,"report raw UTF8 transport");
  need(r.schema==="heptakernel.vm-account-original-e8f-compile.v1"
       &&r.status==="ORIGINAL_E8F_DOUBLE_COMPILE_AND_METADATA_PASS"&&r.problem===null,"successful original compile report");
  need(r.module===expected.module&&r.head===expected.head&&r.run_id===expected.run_id
       &&r.run_attempt===expected.run_attempt,"original job attribution");
  need(r.original_compiler_calls===2&&r.linker_calls===0&&r.native_subject_calls===0&&r.provider_calls===0
       &&r.solver_calls===0&&!r.runtime_qualified&&!r.stack_qualified,"original report scope");
  const cfg=JSON.parse(expected.configuration_source),source=cfg.sources[expected.module];
  same(H.identityData(H.utf8Data(expected.configuration_source)),expected.configuration,"frozen configuration bytes");
  same(r.configuration,expected.configuration,"reported configuration");
  const inflated=H.gunzipData(packed),tar=H.tarData(inflated.data),rows=r.original_files_before_report;
  need(rows&&typeof rows==="object"&&!Array.isArray(rows)&&Object.keys(rows).length===17&&tar.size===18,"complete18 original files");
  need(tar.has("report.json"),"original report in archive");
  same(H.identityData(tar.get("report.json").bytes),reportFile.identity,"entire archived report");
  need(tar.get("report.json").mode===384,"original report mode");
  const checked=[];
  for(const [path,want] of Object.entries(rows)){
    const member=tar.get(path);need(member,"every reported file exists");
    need(member.mode===want.mode&&member.mode===(path==="compiler"?320:384),"original exact file mode "+path);
    const got=H.identityData(member.bytes);same(got,want,"complete original file "+path);
    checked.push({path,...got,mode:member.mode});
  }
  need([...tar.keys()].every(k=>k==="report.json"||Object.prototype.hasOwnProperty.call(rows,k)),"no extra archive member");
  const originals=[source,...cfg.helpers,cfg.compiler];
  need(Object.keys(r.original_inputs).length===originals.length,"complete original input set");
  for(const row of originals){
    need(Object.prototype.hasOwnProperty.call(r.original_inputs,row.path),"original input path");
    same(r.original_inputs[row.path],row,"original input identity "+row.path);
    same(rows["inputs/repository/"+row.path],row,"complete archived original input "+row.path);
  }
  same(rows.compiler,cfg.compiler,"working original compiler");
  same(rows["inputs/configuration.json"],expected.configuration,"copied exact configuration");
  same(rows["inputs/.github/workflows/vm-account-original-compile.yml"],expected.workflow,"copied exact workflow");
  same(rows["inputs/tools/compile_vm_account_original.py"],expected.collector,"complete original collector");
  for(const path of ["tools/vm_views_contract.py","tests/hia_link_scalar_support.py"]){
    const row=cfg.helpers.find(x=>x.path===path);need(row,"original pure observer source");
    same(rows["observer/inputs/"+path],row,"original observer copy");
  }
  need(Array.isArray(r.commands)&&r.commands.length===2,"two original invocations");
  for(let index=0;index<2;index++){
    const c=r.commands[index],label="compile-"+(index+1);
    need(c.label===label&&c.started===true&&c.exit_code===0&&c.timeout_seconds===120
         &&Number.isFinite(c.seconds)&&c.seconds>=0&&c.seconds<=120,"successful original call "+label);
    need(c.argv.length===1&&c.argv[0]===c.cwd+"/compiler"
         &&c.environment.LC_ALL==="C"&&c.environment.PATH===""
         &&Object.keys(c.environment).length===2,"original call/environment");
    same(c.stdin,source,"whole original HIA input");
    same(c.stdout,r.object,"whole emitted ELF");
    same(rows[label+".stdout"],c.stdout,"original stdout preserved");
    same(rows[label+".stderr"],c.stderr,"original stderr preserved");
    need(c.stderr.bytes===0,"empty original stderr");
  }
  same(rows["candidate.o"],r.object,"whole original selected object");
  const observationBytes=tar.get("object-observation.json").bytes,observationText=text(observationBytes),observation=JSON.parse(observationText);
  need(JSON.stringify(observation)===JSON.stringify(r.metadata),"whole original metadata observation");
  return {review:{schema:"heptakernel.vm-account-original-compiler-complete-archive-data.v1",case:expected.case,
      archive:ident(packedFile.identity),report:ident(reportFile.identity),source:ident(source),original_compiler:cfg.compiler,
      gzip_crc32:inflated.crc32,tar_bytes:inflated.size,member_count:tar.size,
      all_original_members_full_identity_and_mode:true,all_original_inputs_and_collector_exact:true,
      commands:r.commands,original_report_status:r.status,object:r.object,original_file_rows:checked},
    object_base64:H.encode64Data(tar.get("candidate.o").bytes),observation_source:observationText};
}
