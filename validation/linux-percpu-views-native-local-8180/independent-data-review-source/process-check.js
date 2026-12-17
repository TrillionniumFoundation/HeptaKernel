"use strict";
/* Data-only closure over retained invocation receipts, original inputs and
 * entire archives. No launch, load of subject code, or current-host inspection. */
function reviewRetainedExecution(B, getText, getBinary, getOutside, archiveReadback, numericReadback) {
  const need=(x,m)=>{if(!x)throw Error(m);};
  const id=bytes=>B.identityData(bytes), tid=s=>id(B.utf8Data(s));
  const eqid=(a,b,m)=>{for(const k of ["bytes","sha256","git_blob"])need(a[k]===b[k],m+":"+k);};
  const deep=(a,b)=> {
    if(a===b)return true;if(typeof a!==typeof b||a===null||b===null)return false;
    if(Array.isArray(a))return Array.isArray(b)&&a.length===b.length&&a.every((v,i)=>deep(v,b[i]));
    return typeof a==="object"&&!Array.isArray(b)&&Object.keys(a).sort().join("\0")===Object.keys(b).sort().join("\0")&&Object.keys(a).every(k=>deep(a[k],b[k]));
  };
  const versions=raw=>(raw.match(/"version"\s*:\s*\[[0-9,\s]+\]/g)||[]).map(x=>x.replace(/\s/g,""));
  const originalAttempts=[];
  const expectedLabels=[[],["gcc-version","gcc-target","native-build"],["gcc-version","gcc-target","native-build","native-ABI"]];
  const successManifest=archiveReadback.archives[2].members;
  const report=JSON.parse(getText(3,"report.json"));
  for(let attempt=1;attempt<=3;attempt++) {
    const member=archiveReadback.archives[attempt-1].members;
    const eventsRaw=getText(attempt,"invocations.jsonl");
    const lines=eventsRaw===""?[]:eventsRaw.trimEnd().split("\n");
    need(eventsRaw===""||eventsRaw.endsWith("\n"),"complete raw ledger newline");
    const labels=expectedLabels[attempt-1];need(lines.length===labels.length*2,"exact start/result ledger rows");
    const observed=[];
    for(let i=0;i<labels.length;i++) {
      const start=JSON.parse(lines[2*i]),end=JSON.parse(lines[2*i+1]),a=start.command,z=end.command;
      need(start.event==="start"&&start.process_not_started_yet===true&&end.event==="result","ordered original start/result events");
      need(a.label===labels[i]&&z.label===labels[i]&&a.ordinal===i&&z.ordinal===i,"original ordered label/ordinal");
      need(a.spawn_attempts===0&&a.process_starts===0&&z.spawn_attempts===1&&z.process_starts===1,"exactly one direct spawn");
      for(const k of Object.keys(a).filter(k=>!["spawn_attempts","process_starts"].includes(k)))need(deep(a[k],z[k]),"unchanged start field "+k);
      need(z.cleanup_errors.length===0&&z.exit_code===(attempt===2&&i===2?1:0),"original exit and cleanup");
      need(z.start_new_session===true&&z.per_file_bytes===67108864,"original process group/size cap");
      need(z.timeout_seconds===(i<2?10:120)&&z.effective_timeout_seconds>0&&z.effective_timeout_seconds<=z.timeout_seconds,"original time cap");
      need(z.elapsed_seconds>=0&&z.elapsed_seconds<z.timeout_seconds,"original finite observed duration");
      const verStart=versions(lines[2*i]),verEnd=versions(lines[2*i+1]);
      need(verStart.length===1&&verEnd.length===2&&verEnd.every(x=>x===verStart[0]),"entire original large integer version text, no float rounding");
      need(deep(z.executable_before,z.executable_after),"complete measured executable record before/after");
      eqid(z.stdout,member["streams/"+labels[i]+".stdout"],"stdout full archived bytes");
      eqid(z.stderr,member["streams/"+labels[i]+".stderr"],"stderr full archived bytes");
      if(i<3)need(z.argv[0]==="/usr/bin/gcc","only GCC metadata/build direct commands");
      if(i===0)need(deep(z.argv,["/usr/bin/gcc","--version"]),"exact GCC version argv");
      if(i===1)need(deep(z.argv,["/usr/bin/gcc","-dumpmachine"]),"exact target argv");
      if(attempt===3)need(deep(z,report.direct_processes[i]),"report exact complete result fields");
      observed.push({label:labels[i],argv:z.argv,exit_code:z.exit_code,elapsed_seconds:z.elapsed_seconds,
        timeout_seconds:z.timeout_seconds,spawn_attempts:1,process_starts:1,
        executable_before:Object.fromEntries(Object.entries(z.executable_before).filter(([key])=>key!=="version")),original_large_integer_version_text:verStart[0],stdout:z.stdout,stderr:z.stderr});
    }
    const startRaw=getOutside(attempt,"parent-start.json"),resultRaw=getOutside(attempt,"parent-result.json");
    const parentStart=JSON.parse(startRaw),parentResult=JSON.parse(resultRaw);
    need(parentResult.exit_code===(attempt===3?0:1)&&parentResult.spawn_attempts===1&&parentResult.retry===false,"original parent no-retry result");
    need(parentResult.elapsed_seconds>=0&&parentResult.elapsed_seconds<600,"original parent bounded duration");
    eqid(parentResult.original_observer,member["inputs/local-observer.py"],"original observer archived exact identity");
    eqid(parentResult.stdout,tid(getOutside(attempt,"parent.stdout")),"original parent stdout");
    eqid(parentResult.stderr,tid(getOutside(attempt,"parent.stderr")),"original parent stderr");
    need(getOutside(attempt,"parent.stderr")==="","original parent stderr empty");
    for(const field of ["argv","cwd","original_observer"])if(field in parentStart)need(deep(parentStart[field],parentResult[field]),"parent start/result exact "+field);
    if(attempt<3) {
      const failure=JSON.parse(getText(attempt,"failure.json"));
      need(failure.status==="FAILED"&&failure.original_HIA_compiler_calls===0&&failure.no_retry_performed===true,"failure retained");
      need(failure.original_commands.length===labels.length,"failure precise original command count");
      for(let i=0;i<labels.length;i++)need(deep(failure.original_commands[i],JSON.parse(lines[2*i+1]).command),"failed commands full ledger equal");
      if(attempt===1)need(failure.message==="bounded regular file: /etc/os-release"&&lines.length===0,"first exact precompiler failure");
      if(attempt===2) {
        need(failure.message==="original process returned nonzero: native-build","second exact failed build");
        const raw=getText(2,"streams/native-build.stderr"),preprocessed=getText(2,"native/products/percpu-views-ABI-harness.i");
        need(raw.includes("error: expected identifier before numeric constant")&&raw.includes("MAX_INPUT"),"original diagnostic macro collision");
        const preprocessedWithoutLineDirectives=preprocessed.replace(/^# [^\n]*\n/gm,"");
        need(/enum\s*\{\s*MAX_RECORDS\s*=\s*20000,\s*255\s*=\s*1032,/.test(preprocessedWithoutLineDirectives),"actual preprocessed macro expansion 255, ignoring only original line directives");
        need(!Object.keys(member).some(k=>k==="native/products/percpu-views-ABI"||k.startsWith("streams/native-ABI.")),"failed build has no target binary or native stream");
      }
    }
    const full=archiveReadback.archives[attempt-1];
    const parentOut=JSON.parse(getOutside(attempt,"parent.stdout"));
    if(attempt===3){
      eqid(parentOut.archive,full.archive,"original parent archive");
      eqid(parentOut.manifest,full.original_manifest,"original parent manifest");
      eqid(parentOut.report,member["report.json"],"original parent report");
      need(parentOut.original_files===Object.keys(member).length,"original parent member count");
      need(parentOut.total_local_saved_bytes===full.payload_bytes+full.archive.bytes+full.original_manifest.bytes,"actual complete local charged payload");
    }
    originalAttempts.push({attempt,status:attempt===1?"FAILED_BEFORE_COMPILER":attempt===2?"FAILED_GCC_BUILD_NATIVE_NOT_STARTED":"LOCAL_NATIVE_SUCCESS",
      parent_start:tid(startRaw),parent_result:tid(resultRaw),parent_stdout:tid(getOutside(attempt,"parent.stdout")),
      parent_exit:parentResult.exit_code,parent_elapsed_seconds:parentResult.elapsed_seconds,
      raw_ledger:tid(eventsRaw),ledger_rows:lines.length,direct_processes:observed,
      original_native_processes:attempt===3?1:0,original_C_build_processes:attempt>=2?1:0,original_HIA_compiler_calls:0});
  }
  const originalRaw=Object.fromEntries(Object.entries(successManifest).filter(([k])=>k!=="report.json"));
  need(deep(originalRaw,report.raw_pre_report_inventory),"entire actual pre-report inventory against all original35 members");
  const envBefore=getText(3,"environment/before.json"),envAfter=getText(3,"environment/after.json");
  need(envBefore===envAfter,"entire raw environment before/after identical");
  const env=JSON.parse(envBefore);
  need(env.Python_isolated===1&&env.Python_no_site===1&&env.Python_no_bytecode===1,"original isolated host Python");
  need(env.Python.startsWith("3.12.16 ")&&env.uname[0]==="Linux"&&env.uname[4]==="x86_64","actual local environment, no CI substitution");
  need(env.same_as_GitHub_environment_claimed===false&&env.actual_dynamic_loader_selection_proven===false&&env.whole_OS_inventory_claimed===false,"environment claim boundaries");
  need(Object.keys(env.tools).length===17,"all17 originally measured tool/dependency records");
  for(const [path,observed]of Object.entries(env.configs)) {
    const name=path.slice(path.lastIndexOf("/")+1);eqid(observed,successManifest["environment/"+name+".raw"],"original OS config "+path);
  }
  eqid(report.measured_local_environment_before,tid(envBefore),"original before hash");
  eqid(report.measured_local_environment_after,tid(envAfter),"original after hash");
  const contract=JSON.parse(getText(3,"inputs/contract.json")),abi=JSON.parse(getText(3,"inputs/abi-byte-confirmation.json"));
  for(const [field,name]of Object.entries({fixed_contract:"contract.json",harness:"harness.c",numeric_reader:"review_native.py",private_identifier_correction:"private-identifier-correction.json",source_peer:"independent-source-review.json"}))
    eqid(report[field],successManifest["inputs/"+name],"original fixed source input "+field);
  for(const attempt of [1,2,3])for(const obj of contract.original_objects) {
    const data=getBinary(attempt,"objects/"+obj.role+".o");eqid(id(data),obj.object,"three attempts original object "+obj.role);
  }
  need(getText(2,"native/fixture-inventory.json")===getText(3,"native/fixture-inventory.json"),"entire original fixture inventory unchanged after source identifier revision");
  const f2=getBinary(2,"native/fixtures.bin"),f3=getBinary(3,"native/fixtures.bin");
  need(f2.length===f3.length&&f2.every((x,i)=>x===f3[i]),"entire original binary fixture unchanged after failed build");
  const correction=JSON.parse(getText(3,"inputs/private-identifier-correction.json"));
  let changed=getText(2,"inputs/harness.c");
  need(changed===getText(1,"inputs/harness.c")&&changed===correction.complete_before,"full original failed harness bytes");
  const counts=[];
  for(const r of correction.word_boundary_replacements) {
    const pat=new RegExp("\\b"+r.old+"\\b","g"),matches=changed.match(pat)||[];
    need(matches.length===r.count,"actual namespace replacement count");changed=changed.replace(pat,r.replacement);
    counts.push({old:r.old,replacement:r.replacement,count:r.count});
  }
  need(changed===getText(3,"inputs/harness.c")&&changed===getText(3,"native/src/harness.c")&&changed===correction.complete_after,"whole actual source only identifiers revised");
  const expectedFlags=["-std=c11","-m64","-O2","-fno-builtin","-fno-lto","-mno-popcnt","-Wall","-Wextra","-Werror","-fno-pie","-no-pie","-save-temps=obj","-v","-Wl,-z,noexecstack"];
  need(deep(report.explicit_C_flags,expectedFlags),"actual source-fixed flags");
  const cwd="/workspace/scratch/8180d1087e74/percpu-native-work/local-native-03/run";
  const buildArgv=["/usr/bin/gcc",...expectedFlags,cwd+"/native/src/harness.c",
    ...["read","add","sum","compare"].map(x=>cwd+"/objects/"+x+".o"),"-o",cwd+"/native/products/percpu-views-ABI"];
  need(deep(report.native_build.argv,buildArgv),"actual build uses exact four original objects");
  need(deep(report.native_command.argv,[cwd+"/native/products/percpu-views-ABI",cwd+"/native/fixtures.bin"]),"actual native argv");
  eqid(report.native_command.executable_before,successManifest["native/products/percpu-views-ABI"],"exact saved executed native binary");
  const flags2=JSON.parse(getText(2,"failure.json")).original_commands[2].argv.map(s=>s.replaceAll("local-native-02","local-native-03"));
  need(deep(flags2,buildArgv),"failed/successful build argv differ only explicit output attempt path");
  need(report.original_HIA_compiler_calls===0&&report.original_HIA_objects_recompiled===false&&report.local_execution_separate_from_GitHub_CI===true&&report.GitHub_CI_result===null,"original success scope");
  need(deep(report.caps,{build_seconds:120,file:67108864,members:96,native_seconds:120,whole_data:134217728}),"original caps");
  const products=Object.keys(successManifest).filter(x=>x.startsWith("native/products/")).sort();
  need(deep(products,["native/products/percpu-views-ABI","native/products/percpu-views-ABI-harness.i","native/products/percpu-views-ABI-harness.o","native/products/percpu-views-ABI-harness.s"]),"all actual C intermediate products preserved");
  /* Complete fixed .text substrings are checked as inert bytes, not decoded or
   * executed; these four original objects have no .text relocations. */
  const executable=getBinary(3,"native/products/percpu-views-ABI"),wholeCode=[];
  for(const obj of contract.original_objects) {
    const description=abi.objects[obj.role],s=description.sections.find(s=>s.name===".text");
    need(description.relocation_count===0&&description.imports.length===0,"existing original no-relocation metadata");
    const raw=getBinary(3,"objects/"+obj.role+".o"),text=raw.subarray(s.offset,s.offset+s.bytes);
    eqid(id(text),description.text,"complete original text identity");
    const matches=[];
    for(let p=0;p+text.length<=executable.length;p++)if(executable[p]===text[0]&&text.every((v,i)=>executable[p+i]===v))matches.push(p);
    need(matches.length===1,"exact entire original object text occurs once in executed saved ELF "+obj.role);
    wholeCode.push({role:obj.role,original_object:obj.object,entire_original_text:id(text),unique_saved_native_file_offset:matches[0],
      complete_raw_text_byte_equal:true,original_exports:description.symbols.map(x=>({name:x.name,bytes:x.size,saved_native_file_offset:matches[0]+x.value}))});
  }
  return {schema:"heptakernel.percpu-views-native-independent-process-and-input-custody.v1",status:"ALL_ORIGINAL_ATTEMPTS_AND_LINKED_BYTES_PASS",
    attempts:originalAttempts,raw_environment_before_equals_after:true,original_environment_identity:tid(envBefore),
    local_Python:env.Python,local_Python_executable:env.Python_executable,local_uname:env.uname,local_libc:env.libc_confstr,
    measured_tool_names:Object.keys(env.tools),original_GCC_version:getText(3,"streams/gcc-version.stdout"),
    complete_fixture_bytes_and_inventory_unchanged_between_attempts02_and03:true,
    original_failed_harness:archiveReadback.archives[1].members["inputs/harness.c"],
    original_private_identifier_relation:successManifest["inputs/private-identifier-correction.json"],
    namespace_only_replacements:counts,all_four_objects_identical_across_attempts:true,linked_original_entire_text_matches:wholeCode,
    original_executed_native_binary:successManifest["native/products/percpu-views-ABI"],all_C_products:products.map(p=>({path:p,...successManifest[p]})),
    original_caps:report.caps,original_pre_report_inventory_members:Object.keys(originalRaw).length,
    direct_native_executions_observed:1,direct_GCC_build_executions_observed:2,original_HIA_compiler_executions_observed:0,
    new_compiler_native_or_original_reader_executions:0,unqualified_boundaries:report.boundaries,
    data_only_reader_note:"Versions with integers beyond JS safe range were checked as exact raw integer text. No original JSON/ledger was rewritten."};
}
return reviewRetainedExecution;