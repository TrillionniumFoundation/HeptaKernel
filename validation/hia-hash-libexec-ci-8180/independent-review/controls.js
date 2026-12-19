function hashLibexecSourcePeer(get,H){
 const checks=[];function need(v,m){if(!v)throw Error(m);}function ck(m,v){need(v,m);checks.push({name:m,status:"PASS"});}
 function canon(v){return Array.isArray(v)?"["+v.map(canon).join(",")+"]":v&&typeof v==="object"?"{"+Object.keys(v).sort().map(k=>JSON.stringify(k)+":"+canon(v[k])).join(",")+"}":JSON.stringify(v);}
 const eq=(a,b)=>canon(a)===canon(b),id=s=>H.identityData(H.utf8Data(s));
 function blob(k){const s=get("blob_"+k);need(typeof s==="string","complete blob "+k);return s;}
 function replace(s,a,b,n=1){need(s.split(a).length-1===n,"exact edit multiplicity");return s.split(a).join(b);}
 const src=blob("af838fa49be041bbd77a354100affba73acfe5a8"),old=blob("54e158e79ba016f1a2979f4183a6bc07fff534a2"),reqraw=blob("0e0a1d3fc2a347e34bbf9b909053376bbb6b9955"),req=JSON.parse(reqraw),w=blob("e85bc45698e8c38ef808d0fdd61a79a4fcaa24e3"),ow=blob("a5e20b79b854f01009bec4f9d3ebae6e91a60553"),d=JSON.parse(blob("a42b661ab378ff7367332ab7d67470e3b78b9a14"));
 const tri=r=>({bytes:r.bytes,sha256:r.sha256,git_blob:r.git_blob});
 ck("complete runner/request/workflow identities",eq(id(src),d.new_runner)&&eq(id(old),d.old_runner)&&eq(id(reqraw),tri(d.request))&&eq(id(w),tri(d.new_workflow)));
 let f=old,r=src;for(const x of d.changes)f=replace(f,x.before,x.after);for(const x of d.changes.toReversed())r=replace(r,x.after,x.before);
 ck("13 exact edits reproduce whole source forward and reverse",d.changes.length===13&&f===src&&r===old);
 function funcs(s){const m=[...s.matchAll(/^def (\w+)\(/gm)],o={};for(let i=0;i<m.length;i++){let e=m[i+1]?.index??s.indexOf("\nif __name__",m[i].index);if(e<0)e=s.length;o[m[i][1]]=s.slice(m[i].index,e).trimEnd()+"\n";}return o;}
 const a=funcs(old),b=funcs(src),unchanged=Object.keys(a).filter(k=>a[k]===b[k]);
 ck("24 full original functions unchanged; only admit/main change and verifier added",unchanged.length===24&&eq(Object.keys(a).filter(k=>a[k]!==b[k]),["admit","main"])&&eq(Object.keys(b).filter(k=>!a[k]),["verify_prior_tool_resolution"]));
 f=ow;r=w;for(const x of d.workflow_replacements)f=replace(f,x.before,x.after,x.count);for(const x of d.workflow_replacements.toReversed())r=replace(r,x.after,x.before,x.count);
 ck("whole workflow forward/reverse preserves complete output exporter",f===w&&r===ow);
 const oq=JSON.parse(blob("cde4f1e2969934cb24c773ad562fe140bfc284d8"));
 ck("all original candidate/expectation/metadata/resource inputs preserved",eq(req.components,oq.components)&&eq(req.limits,oq.limits)&&eq(req.host_tools,oq.host_tools)&&Object.entries(oq.files).filter(([k])=>k!=="runner").every(([k,v])=>eq(req.files[k],v)));
 const sparse=w.split("          sparse-checkout: |\n")[1].split("      - name:")[0].trimEnd().split("\n").map(s=>s.trim().replace(/^\//,"")),expected=[".github/workflows/hia-hash-libexec-once.yml","validation/hia-hash-libexec-ci-8180/request.json",...Object.values(req.files).map(x=>x.path)];
 ck("44 roles equal 46 distinct selected checkout paths including request/workflow",Object.keys(req.files).length===44&&sparse.length===46&&new Set(sparse).size===46&&eq([...sparse].sort(),expected.sort()));
 ck("workflow external request pin and request runner pin agree",["BYTES","SHA256","GIT_BLOB"].every(k=>w.includes("HEPTAKERNEL_REQUEST_"+k+': "'+id(reqraw)[{BYTES:"bytes",SHA256:"sha256",GIT_BLOB:"git_blob"}[k]]+'"'))&&eq(id(src),tri(req.files.runner)));
 const pins=Object.entries(req.files).filter(([k])=>k.startsWith("prior_tool_"));
 ck("all nine complete original provenance/source pins match",pins.length===9&&pins.every(([k,x])=>eq(id(blob(x.git_blob)),tri(x))&&src.includes('"'+x.git_blob+'"')));
 const run=JSON.parse(blob(req.files.prior_tool_run.git_blob)),jobs=JSON.parse(blob(req.files.prior_tool_jobs.git_blob)),head="8a8ceafbbdf645d0cf12f0919d6211d641aa5423";
 ck("original terminal failed run and complete two-job response",run.id===50420577186&&run.head_sha===head&&run.run_attempt===1&&run.event==="push"&&run.head_branch==="codex/hia-shared-vm-8180"&&run.status==="completed"&&run.conclusion==="failure"&&run.repository.full_name==="TrillionniumFoundation/HeptaKernel"&&run.path===".github/workflows/hia-hash-tool-resolution-once.yml"&&jobs.total_count===2&&eq(jobs.jobs.map(j=>j.id).sort(),[155569594854,155569595226]));
 const originals=[];
 for(const [component,jobID] of [["byte",155569594854],["integer",155569595226]]){
  const j=jobs.jobs.find(j=>j.id===jobID),raw=blob(req.files["prior_tool_"+component+"_report"].git_blob),p=JSON.parse(raw),log=blob(req.files["prior_tool_"+component+"_log"].git_blob);
  const names=["Check out the exact source and selected immutable compiler transports","Verify the exact clean source commit","Run the bounded fresh component validation","Recheck the exact tracked sources","Read complete saved outputs into bounded immutable log chunks","Preserve the complete original scene and all failures"],steps=j.steps.filter(x=>names.includes(x.name));
  ck(component+" exact job identity and six terminal step outcomes",j.run_id===run.id&&j.head_sha===head&&j.run_attempt===1&&j.status==="completed"&&j.conclusion==="failure"&&j.name==="finite-component ("+component+")"&&Number.isSafeInteger(j.runner_id)&&j.runner_id>0&&eq(steps.map(x=>x.name),names)&&eq(steps.map(x=>x.conclusion),["success","success","failure","success","success","success"])&&j.steps.every(x=>x.status==="completed"));
  const zero={compiler:0,GCC:0,native:0};
  ck(component+" original no-attempt report and complete closure",p.schema==="heptakernel.hia-hash-components-ci-result.v1"&&p.status==="FAIL"&&p.component===component&&eq(p.subject_attempts,zero)&&eq(p.subject_launches,zero)&&eq(p.commands,[])&&eq(p.final_ownership_closure,{closed:true,reaped:[],signals:[],status:"NO_SUBJECT_ATTEMPTED"})&&["object","native","linked","restoration"].every(k=>p[k]===null)&&eq(p.github,{GITHUB_JOB:"finite-component",GITHUB_RUN_ATTEMPT:"1",GITHUB_RUN_ID:"50420577186",GITHUB_SHA:head})&&eq(p.error,{type:"FileNotFoundError",message:"[Errno 2] No such file or directory: '/usr/lib/gcc/x86_64-linux-gnu/13/cc1'"}));
  const frames=[];for(const line of log.split(/\r?\n/)){const m=line.match(/^\d{4}-\d{2}-\d{2}T[^ ]+Z (HEPTAKERNEL_READBACK_[A-Z_]+) (.*)$/);if(m)frames.push({type:m[1],row:JSON.parse(m[2])});}
  ck(component+" all five original transfer frames consumed in order",eq(frames.map(x=>x.type),["HEPTAKERNEL_READBACK_BEGIN","HEPTAKERNEL_READBACK_PART","HEPTAKERNEL_READBACK_END","HEPTAKERNEL_READBACK_MISSING","HEPTAKERNEL_READBACK_MISSING"]));
  const [begin,part,end,mo,mn]=frames.map(x=>x.row),ri=id(raw),decoded=H.decode64Data(part.base64);
  ck(component+" complete report bytes/base64/digests and missing executable outputs agree",eq(begin,{chunks:1,component,identity:ri,name:"report.json"})&&eq(begin,end)&&eq(Object.keys(part).sort(),["base64","component","index","name","offset","sha256"])&&part.component===component&&part.name==="report.json"&&part.index===0&&part.offset===0&&part.sha256===ri.sha256&&eq(H.identityData(decoded),ri)&&H.encode64Data(decoded)===part.base64&&eq(mo,{component,name:"subject.o"})&&eq(mn,{component,name:"native"}));
  originals.push({component,job_id:jobID,report:ri,whole_log:id(log),frames:frames.length,subject_attempts:zero,subject_launches:zero,closure:"NO_SUBJECT_ATTEMPTED"});
 }
 const major=/^(?:x86_64-linux-gnu-)?gcc-([1-9][0-9]{0,2})$/;
 ck("bounded canonical major names and documented libexec prefix",["gcc-1","gcc-13","x86_64-linux-gnu-gcc-13","gcc-999"].every(x=>major.test(x))&&["gcc","gcc-0","gcc-013","gcc-1000","aarch64-linux-gnu-gcc-13","gcc-13-old"].every(x=>!major.test(x))&&req.gcc_libexec_prefix==="/usr/libexec/gcc/x86_64-linux-gnu"&&b.admit.includes('libexec = Path(request["gcc_libexec_prefix"]) / major'));
 ck("complete old proof precedes tool discovery and subject ownership",b.admit.indexOf('ctx["prior_tool_resolution_failure"] = verify_prior_tool_resolution(raw)')<b.admit.indexOf("gcc_path =")&&b.main.indexOf("admit(ctx, repo, args.component)")<b.main.indexOf('ctx["ownership"] = begin_child_ownership()')&&b.main.indexOf('ctx["ownership"] = begin_child_ownership()')<b.main.indexOf("run_component(ctx, repo)"));
 return {schema:"heptakernel.hash-libexec-independent-source-controls.v1",status:"PASS_SOURCE_AND_ORIGINAL_DATA_ONLY",check_count:checks.length,checks,unchanged_functions:unchanged,original_failure_data:originals,scope:{new_Python_runs:0,new_HIA_calls:0,new_GCC_calls:0,new_native_calls:0,new_host_tool_reads:0,original_zip_bytes_read:false,new_campaign_result_observed:false,whole_kernel_qualification:false}};
}
