function controllerBindingRelations(input){
  const checks=[],check=(v,label)=>{checks.push({label,passed:Boolean(v)});if(!v)throw Error(label);};
  const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b),keys=x=>Object.keys(x).sort();
  const request=JSON.parse(input.request),ready=input.ready,sourceResult=input.source_result,workflow=input.workflow;
  const rid=input.identity(input.request),wid=input.identity(workflow);
  check(rid.bytes===12578&&rid.git_blob==="f3306d8e51d060c57d3f8ad7131f68921b6af0a3"&&rid.sha256==="b189863c7b5ada2f4c5d4804aaae5bd3fb8fb4e17db5d2dea3d656f29a6d0364","complete final request identity");
  check(wid.bytes===4026&&wid.git_blob==="c2554512ef8c217dcfb8c937fce13257ecb94971"&&wid.sha256==="2dee5dbd201c5585f4bb95c3b765a3b699b2765b212dec9df2b119bc04a3b491","complete inactive workflow identity");
  check(same(keys(request.inputs),keys(sourceResult.roles)),"request role set equals controller role set");
  let total=0;
  for(const [role,row]of Object.entries(request.inputs)){
    const id=input.identity(input.sources[row.git_blob]);total+=id.bytes;
    check(row.path===sourceResult.roles[role]&&row.mode===420&&["bytes","sha256","git_blob"].every(k=>id[k]===row[k]),"complete fixed role identity: "+role);
  }
  check(total===497361,"all27 source inputs complete byte total");
  check(same(request.limits,sourceResult.limits)&&same(request.limits,ready.limits),"source/request/READY exact limits");
  check(request.inputs.binder_source.git_blob==="ef361223b87ec858c84c84f0f182a45cde917b79"&&request.inputs.summary_source.git_blob==="833e6349ab52232f862c0d989c3e48b552353f77"&&request.inputs.emitter_source.git_blob==="584cacc73d402eac27b28ea53a2f88b74acad48a","final reviewed binder/summary and unchanged emitter");
  check(input.plan.modules.every(m=>["bytes","sha256","git_blob"].every(k=>m.source[k]===request.inputs["model_"+m.role][k])),"all22 plan input identities match request");
  check(request.model_emitter_invocations===1&&request.case_root_archives_written===0&&request.run_attempt===1,"one first-attempt model operation");
  for(const [key,value]of [["BYTES",String(rid.bytes)],["SHA256",rid.sha256],["GIT_BLOB",rid.git_blob]])
    check(workflow.split("ORDINARY32_MODEL_REQUEST_"+key+": '"+value+"'").length===3,"both execution/export request pins: "+key);
  const lines=workflow.split("\n"),begin=lines.indexOf("          sparse-checkout: |")+1,paths=[];
  for(let i=begin;i<lines.length&&lines[i].startsWith("            ");i++)paths.push(lines[i].trim());
  const wanted=[".github/workflows/ordinary32-model-data-once.yml","validation/ordinary32-model-data-ci-8180/request.json",...Object.values(sourceResult.roles)];
  check(paths.length===29&&new Set(paths).size===29&&same([...paths].sort(),wanted.sort()),"29 exact sparse checkout paths");
  check(workflow.includes("ref: \${{ github.sha }}")&&workflow.includes("persist-credentials: false")&&workflow.includes("fetch-depth: 1"),"explicit committed head with no credential persistence");
  check(workflow.includes("actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803")&&workflow.includes("actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02"),"same fixed action source SHAs");
  check(workflow.startsWith("name: Ordinary32 model data stream once\n\non:\n  push:\n    branches:\n      - codex/hia-shared-vm-8180\n    paths:\n      - .github/workflows/ordinary32-model-data-once.yml\n"),"only fixed branch and own workflow path push trigger");
  check(workflow.includes("if: \${{ github.run_attempt == 1 }}")&&workflow.includes("group: ordinary32-model-data-8180-01")&&workflow.includes("cancel-in-progress: false"),"first-attempt job and dedicated noncanceling group");
  check(workflow.includes("timeout-minutes: 5")&&workflow.includes("retention-days: 14")&&workflow.includes("include-hidden-files: true")&&workflow.includes("overwrite: false")&&workflow.includes("if-no-files-found: error"),"bounded job and full retained scene");
  check((workflow.match(/\/usr\/bin\/python3 -I -S -B tools\/validate_ordinary32_model_stream_once\.py/g)||[]).length===2&&(workflow.match(/ --export-only/g)||[]).length===1,"one execution command and separate export-only command");
  check(request.qualification.wait4_frame_cases_added===0&&request.qualification.wait4_in_ordinary32_closed===false&&ready.qualification.wait4_in_ordinary32_closed===false,"old model stream does not close added wait4 attachment coverage");
  function bodies(raw){const ms=[...raw.matchAll(/^def (\w+)\(/gm)];return Object.fromEntries(ms.map((m,i)=>[m[1],raw.slice(m.index,ms[i+1]?.index??raw.length).split("\nif __name__")[0].trim()]));}
  const b=bodies(input.base),c=bodies(input.source);
  for(const name of ["need","identity","exact","json_data","relative","root","under","stable","read_file","reread","limits","work_time","preservation_time","main"])check(b[name]===c[name],"unchanged reviewed helper function body: "+name);
  return{schema:"heptakernel.ordinary32-model-controller-independent-binding-relations.v1",status:"SOURCE_REQUEST_WORKFLOW_RELATIONS_PASS",checks,check_count:checks.length,request:rid,workflow:wid,total_input_bytes:total,sparse_paths:paths,scope:"Actual JavaScript source/JSON identities and literal workflow relationships only; no YAML/Python/model/process execution."};
}
