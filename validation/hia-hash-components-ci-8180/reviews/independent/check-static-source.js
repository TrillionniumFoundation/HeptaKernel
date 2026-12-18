function inspectHashCIStatic(inputs, util) {
  const checks=[], identity=s=>util.identityData(util.utf8Data(s));
  const need=(test,label)=>{if(!test)throw Error(label);checks.push(label);};
  const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
  function defText(text,name) {
    const lines=text.split("\n"), positions=[];
    lines.forEach((line,i)=>{if(line.startsWith("def "+name+"("))positions.push(i);});
    need(positions.length===1,"one complete definition "+name);
    let end=positions[0]+1;
    while(end<lines.length&&(!lines[end].trim()||/^[ \t]/.test(lines[end])))end++;
    return lines.slice(positions[0],end).join("\n").trimEnd();
  }
  function transform(text, contexts, reverse) {
    const ordered=reverse?[...contexts].reverse():contexts;
    for(const [i,row] of ordered.entries()){
      const from=reverse?row.after:row.before, to=reverse?row.before:row.after;
      need(text.split(from).length-1===1,"unique whole context "+(reverse?"inverse":"forward")+" "+i);
      text=text.replace(from,to);
    }
    return text;
  }
  const oldRequest=JSON.parse(inputs.old_request),request=JSON.parse(inputs.request);
  const relation=JSON.parse(inputs.diagnostic_relation),linkedRelation=JSON.parse(inputs.linked_relation);
  need(identity(inputs.old_runner).git_blob===relation.parent.git_blob,"diagnostic original source identity");
  need(identity(inputs.runner).git_blob===relation.candidate.git_blob,"diagnostic final source identity");
  need(relation.contexts.length===1,"one finalization-only context");
  need(transform(inputs.old_runner,relation.contexts,false)===inputs.runner,"whole runner forward equality");
  need(transform(inputs.runner,relation.contexts,true)===inputs.old_runner,"whole runner reverse equality");
  const pairs=[];
  for(const [family,names] of [
    ["owner",["owned_child_pids","begin_child_ownership","close_owned_descendants","wrapper_stop_signal"]],
    ["frame",["need","identity","canonical_object"]]
  ])for(const name of names){
    const parent=defText(inputs[family],name),candidate=defText(inputs.runner,name);
    need(parent===candidate,"whole original helper "+name);
    pairs.push({family,name,identity:identity(parent),whole_equal:true});
  }
  const withoutRunner=q=>({...q,files:Object.fromEntries(Object.entries(q.files).filter(([name])=>name!=="runner"))});
  need(same(withoutRunner(oldRequest),withoutRunner(request)),"entire request unchanged except runner row");
  const row=request.files.runner,runnerID=identity(inputs.runner);
  need(["bytes","sha256","git_blob"].every(k=>row[k]===runnerID[k]),"final request whole runner pin");
  need(row.path==="tools/validate_hia_hash_components_once.py"&&row.mode===420,"fixed runner path and mode");
  need(Object.keys(request.files).length===33,"33 fixed request rows");
  need(same(Object.keys(request.components),["integer","byte"]),"only two new components");
  const wantedLimits={outer_seconds:480,compiler_seconds:120,GCC_seconds:60,native_seconds:60,cpu_seconds:120,address_space_bytes:2147483648,file_size_bytes:8388608,core_bytes:0,maximum_total_bytes:134217728,maximum_member_bytes:67108864,output_reserve_bytes:33554432};
  need(same(request.limits,wantedLimits),"all fixed resource and time limits");
  const requestID=identity(inputs.request);
  let expectedWorkflow=inputs.workflow_template;
  for(const [placeholder,value] of [["__REQUEST_BYTES__",String(requestID.bytes)],["__REQUEST_SHA256__",requestID.sha256],["__REQUEST_GIT_BLOB__",requestID.git_blob]]){
    need(expectedWorkflow.split(placeholder).length-1===1,"one workflow identity placeholder "+placeholder);
    expectedWorkflow=expectedWorkflow.replace(placeholder,value);
  }
  need(expectedWorkflow===inputs.workflow,"whole workflow differs from original only by three request pins");
  const workflowLines=inputs.workflow.split("\n");
  const start=workflowLines.findIndex(x=>x.includes("<<'PY'")),end=workflowLines.findIndex((x,i)=>i>start&&x.trim()==="PY");
  need(start>=0&&end>start,"bounded embedded log exporter source");
  const exporter=workflowLines.slice(start+1,end).map(x=>x.slice(10)).join("\n")+"\n";
  need(exporter===inputs.exporter,"every embedded exporter byte equals fixed source");
  const sparse=workflowLines.filter(x=>/^            \//.test(x)).map(x=>x.trim().slice(1));
  for(const row of Object.values(request.files))need(sparse.includes(row.path),"sparse checkout includes "+row.path);
  need(sparse.length===35&&new Set(sparse).size===35,"35 exact unique sparse paths");
  for(const [role,text] of Object.entries(inputs.fixed_texts)){
    const row=request.files[role],got=identity(text);
    need(row&&["bytes","sha256","git_blob"].every(k=>row[k]===got[k]),"whole reviewed text binding "+role);
  }
  const rebuilt=[];
  for(const component of ["integer","byte"]){
    const c=request.components[component],m=c.metadata,order=[...m.source_export_order,...m.source_import_order];
    need(m.source_import_order.length===0&&c.profile.external_calls===0,"no imports "+component);
    const raw=new Uint8Array(32+320*order.length);
    raw.set(util.utf8Data(c.profile.magic));
    function word(offset,value){let n=BigInt(value);for(let i=0;i<8;i++){raw[offset+i]=Number(n&255n);n>>=8n;}need(n===0n,"u64 metadata word");}
    word(8,1);word(16,order.length);word(24,320);
    for(const [index,name] of order.entries()){
      const row=m.exports[name],b=32+320*index;
      word(b,2);word(b+8,name.length);word(b+16,row.parameters.length);word(b+24,row.result);word(b+32,row.effects);
      row.parameters.forEach((p,i)=>word(b+40+8*i,p));
      raw.set(util.utf8Data(name),b+168);
      word(b+296,index+2);word(b+304,row.call_sites);word(b+312,c.profile.contract);
    }
    const hex=Array.from(raw,x=>x.toString(16).padStart(2,"0")).join("")+"\n";
    need(hex===inputs.fixed_texts[c.expected_metadata],"entire independently reconstructed metadata "+component);
    const stdout=inputs.fixed_texts[c.expected_stdout];
    need(stdout.endsWith("\n"),"complete stdout newline "+component);
    const last=stdout.trimEnd().split("\n").at(-1);
    need(same(JSON.parse(last),c.expected_summary),"complete expected summary fields "+component);
    rebuilt.push({component,metadata:util.identityData(raw),whole_hex_equal:true,exports:order});
  }
  need(transform(inputs.linked_parent,linkedRelation.contexts,false)===inputs.linked,"whole parameterized linked reader forward equality");
  need(transform(inputs.linked,linkedRelation.contexts,true)===inputs.linked_parent,"whole parameterized linked reader inverse equality");
  need((inputs.runner.match(/subprocess\.Popen\(/g)||[]).length===1,"one explicit Popen source point");
  need(!/subprocess\.(run|call|check_call|check_output)\s*\(/.test(inputs.runner),"no additional subprocess API");
  const functionNames=[...inputs.runner.matchAll(/^def ([^(]+)\(/gm)].map(x=>x[1]);
  need(functionNames.length===26&&new Set(functionNames).size===26,"26 unique top-level functions");
  return {schema:"heptakernel.hash-ci-independent-static-data.v1",status:"STATIC_TEXT_AND_METADATA_CHECKS_PASS",checked:[...checks],check_count:checks.length,
    original_functions:pairs,reconstructed_metadata:rebuilt,
    identities:Object.fromEntries(Object.entries(inputs).filter(([,v])=>typeof v==="string").map(([k,v])=>[k,identity(v)])),
    selected_file_rows:Object.keys(request.files).length,sparse_paths:sparse.length,subject_invocations:0,
    scope:"Pure JavaScript text and byte comparisons; no Python parsing, runner execution, restoration, compiler, GCC, native, workflow activation or actual CI log readback."};
}
