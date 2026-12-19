function verifyOriginalWait4PreflightFailure(input,H){
  const need=(v,m)=>{if(!v)throw Error(m);},exact=x=>({bytes:x.bytes,sha256:x.sha256,git_blob:x.git_blob});
  const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b),id=t=>H.identityData(H.utf8Data(t));
  const fixed={
    report:{bytes:3205,sha256:"bd62346752058418750cf350f1173a4acfece038412af95e4dbdcc91866b2282",git_blob:"f6630dda4737c56b408bdcfbc7a206f72a0b4a4b"},
    log:{bytes:33226,sha256:"bd90e8248cfad8dc1ec7d6b1b8d449be441fed07245946025e8de8517498c866",git_blob:"5d7c6e5c693c6281c5bb7cab0d0e7901f4020d3b"},
    run:{bytes:14065,sha256:"563f0df98843f83489950a61404d5f9c2742296aabb7f11141a6a1d6ef78dc9f",git_blob:"38cf8480d3aebf61fdf7c2de769f06e8c2bfc37e"},
    jobs:{bytes:2699,sha256:"8c35acb067e61366333313bcd74a49d124fd9c81fdf70498ee9ea97e5a2468ea",git_blob:"abd315e6d942d397a6e1863c3030dc9d2d146a87"}
  };
  for(const [name,wanted]of Object.entries(fixed))need(same(exact(id(input[name])),wanted),"whole fixed "+name);
  const run=JSON.parse(input.run),page=JSON.parse(input.jobs),report=JSON.parse(input.report);
  const head="d6040c3b120ec63726b37013d61cde9e4aae1964",runID=50417046306,jobID=155557621401;
  need(run.id===runID&&run.head_sha===head&&run.head_branch==="codex/hia-shared-vm-8180"&&run.run_attempt===1&&run.event==="push"&&run.path===".github/workflows/hia-wait4-nochild-once.yml"&&run.status==="completed"&&run.conclusion==="failure"&&run.repository.full_name==="TrillionniumFoundation/HeptaKernel"&&run.head_repository.full_name===run.repository.full_name,"original failed run provenance");
  need(page.total_count===1&&page.jobs.length===1,"whole single-job page");
  const job=page.jobs[0];
  need(job.id===jobID&&job.run_id===runID&&job.run_attempt===1&&job.head_sha===head&&job.name==="finite-candidate"&&job.status==="completed"&&job.conclusion==="failure"&&Number.isSafeInteger(job.runner_id)&&job.runner_id>0,"original failed job provenance");
  const steps=[
    ["Check out the exact candidate and original disjoint compiler transport","success"],
    ["Verify the exact clean source commit","success"],
    ["Run the bounded fresh candidate validation","failure"],
    ["Recheck the exact tracked sources","success"],
    ["Read complete saved outputs into bounded immutable log chunks","success"],
    ["Preserve the complete original scene and all failures","success"]
  ];let last=0;
  for(const [name,outcome]of steps){const matches=job.steps.filter(s=>s.name===name);need(matches.length===1&&matches[0].status==="completed"&&matches[0].conclusion===outcome&&matches[0].number>last,"original ordered step "+name);last=matches[0].number;}
  const frames=[];
  for(const original of input.log.split("\n")){
    const line=original.endsWith("\r")?original.slice(0,-1):original;
    const hit=line.match(/^(?:\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z )?HEPTAKERNEL_READBACK_(BEGIN|PART|END|MISSING) (\{.*\})$/);
    if(hit)frames.push({kind:hit[1],row:JSON.parse(hit[2])});
  }
  need(same(frames.map(f=>f.kind),["BEGIN","PART","END","MISSING","MISSING"]),"all five actual transport frames in original order");
  need(frames.every(f=>f.row.component==="wait4"),"only original wait4 frames");
  const [begin,part,end,missingObject,missingNative]=frames.map(f=>f.row);
  need(begin.name===part.name&&part.name===end.name&&begin.name==="report.json"&&begin.chunks===1&&end.chunks===1&&same(exact(begin.identity),fixed.report)&&same(exact(end.identity),fixed.report),"one complete report descriptor pair");
  need(part.index===0&&part.offset===0,"single whole report part range");
  const raw=H.decode64Data(part.base64),actual=H.identityData(raw);
  need(H.encode64Data(raw)===part.base64&&same(exact(actual),fixed.report)&&part.sha256===actual.sha256,"canonical whole report part and independent hashes");
  const wanted=H.utf8Data(input.report);
  need(raw.length===wanted.length&&raw.every((x,i)=>x===wanted[i]),"decoded report equals every retained report byte");
  need(missingObject.name==="subject.o"&&missingNative.name==="native","explicit missing original object and native image");
  need(report.schema==="heptakernel.hia-wait4-nochild-ci-result.v1"&&report.component==="wait4"&&report.status==="FAIL","original failure schema");
  need(report.github.GITHUB_RUN_ID===String(runID)&&report.github.GITHUB_RUN_ATTEMPT==="1"&&report.github.GITHUB_SHA===head&&report.github.GITHUB_JOB===job.name,"report joins original server identity");
  for(const field of ["subject_attempts","subject_launches"])need(same(Object.keys(report[field]).sort(),["GCC","compiler","native"])&&Object.values(report[field]).every(x=>x===0),"zero original "+field);
  need(Array.isArray(report.commands)&&report.commands.length===0,"no original subject command");
  const closure=report.final_ownership_closure;
  need(closure.closed===true&&closure.status==="NO_SUBJECT_ATTEMPTED"&&closure.reaped.length===0&&closure.signals.length===0,"closed zero-subject ownership");
  need(report.object===null&&report.native===null&&report.restoration===null&&report.restoration_progress===null&&report.request===null&&report.new_host_tools===null,"failure occurred before completed admission/restoration");
  need(report.error.type==="FileNotFoundError"&&report.error.message==="[Errno 2] No such file or directory: '/usr/lib/gcc/x86_64-linux-gnu/13/cc1'","exact missing fixed GCC13 cc1 preflight failure");
  return{schema:"heptakernel.wait4-original-failure-independent-readback.v1",status:"ORIGINAL_PREFLIGHT_FAILURE_VERIFIED_ZERO_SUBJECTS",evidence:fixed,original:{head_sha:head,run_id:runID,job_id:jobID,run_attempt:1,run_conclusion:"failure",job_conclusion:"failure"},transport:{frames:5,complete_report_bytes:raw.length,canonical_base64:true,all_report_bytes_equal:true,subject_object_missing:true,native_image_missing:true},subject_attempts:report.subject_attempts,subject_launches:report.subject_launches,commands:[],ownership:closure,error:report.error,scope:{actual_saved_log_decoded:true,original_subject_replayed:false,new_subject_invocations:0,python_calls:0,archive_decompressions:0,native_calls:0,artifact_ZIP_read:false,runtime_qualified:false,full_linux_acceptance:"HOLD"}};
}
