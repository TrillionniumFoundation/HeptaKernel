function reviewBoot101SourcePropagation(inputs, identity) {
  const need=(x,m)=>{if(!x)throw Error(m);};
  const count=(s,x)=>s.split(x).length-1;
  const sameId=(a,b)=>["bytes","sha256","git_blob"].every(k=>a[k]===b[k]);
  const check=(k,id)=>need(sameId(identity(inputs[k]),id),"whole input identity "+k);
  const sr=JSON.parse(inputs.helper_relation), ar=JSON.parse(inputs.active_relation);
  const defparts=s=>{
    const hits=[...s.matchAll(/^def ([A-Za-z_][A-Za-z0-9_]*)\(/gm)];
    return hits.map((m,i)=>({name:m[1],raw:s.slice(m.index,i+1<hits.length?hits[i+1].index:s.length)}));
  };
  const patch=(raw,p,forward)=>{
    const a=forward?p.before:p.after,b=forward?p.after:p.before;
    need(count(raw,a)===1,"unique whole context");
    return raw.replace(a,b);
  };
  const helperRows=[];
  for(const [role,oldKey,newKey] of [
    ["object_helper","original_object_helper","object_helper"],
    ["runtime_helper","original_runtime_helper","runtime_helper"]
  ]){
    const r=sr[role],before=inputs[oldKey],after=inputs[newKey];
    check(oldKey,r.baseline);check(newKey,r.candidate);
    let f=before,v=after;
    for(const p of r.patches)f=patch(f,p,true);
    for(const p of [...r.patches].reverse())v=patch(v,p,false);
    need(f===after&&v===before,"helper whole forward/inverse "+role);
    const oldDefs=defparts(before),newDefs=defparts(after);
    const oldMap=new Map(oldDefs.map(x=>[x.name,x.raw])),newMap=new Map(newDefs.map(x=>[x.name,x.raw]));
    need(oldMap.size===oldDefs.length&&newMap.size===newDefs.length,"unique top-level definitions");
    need(oldDefs.length===r.baseline_definitions&&newDefs.length===r.candidate_definitions,"definition counts");
    const unchanged=r.unchanged_complete_definition_names.map(n=>{
      need(oldMap.has(n)&&newMap.has(n)&&oldMap.get(n)===newMap.get(n),"unchanged complete definition "+n);
      return {name:n,...identity(oldMap.get(n))};
    });
    helperRows.push({role,baseline:r.baseline,candidate:r.candidate,whole_forward:true,whole_inverse:true,unchanged_definitions:unchanged});
  }
  const propagation=[];
  for(const [role,oldKey,newKey] of [
    ["template","old_active_template","active_template"],
    ["bound","old_active_bound","active_bound"]
  ]){
    const before=inputs[oldKey],after=inputs[newKey];
    let f=before,v=after;
    for(const p of ar.source_patches)f=patch(f,p,true);
    for(const p of [...ar.source_patches].reverse())v=patch(v,p,false);
    need(f===after&&v===before,"active whole forward/inverse "+role);
    const first=before.search(/^def /m),second=after.search(/^def /m);
    need(first>0&&second>0&&before.slice(first)===after.slice(second),"complete function suffix preserved "+role);
    const defs=defparts(before);need(defs.length===33,"original 33 definitions "+role);
    propagation.push({role,baseline:identity(before),candidate:identity(after),patches:ar.source_patches.length,
      whole_forward:true,whole_inverse:true,entire_function_suffix:identity(before.slice(first)),
      unchanged_definitions:defs.map(d=>({name:d.name,...identity(d.raw)}))});
  }
  let wf=inputs.old_active_workflow,rev=inputs.active_workflow;
  const pathOccurrences=[];
  for(const r of ar.helper_replacements){
    need(count(wf,r.oldPath)===2&&count(rev,r.newPath)===2,"workflow exact two path occurrences per helper");
    wf=wf.split(r.oldPath).join(r.newPath);rev=rev.split(r.newPath).join(r.oldPath);
    need(sameId(identity(inputs[r.constant==="BINDINGS"?"runtime_helper":"object_helper"]),r.newIdentity),"new helper fixed identity");
    pathOccurrences.push({old_path:r.oldPath,new_path:r.newPath,occurrences:2});
  }
  need(wf===inputs.active_workflow&&rev===inputs.old_active_workflow,"workflow whole path-only inverse");
  const oldA=inputs.old_active_bound.match(/ACTUAL_BINDING = [\s\S]*?(?=\n[A-Z][A-Z_]* = |\n\ndef )/);
  const newA=inputs.active_bound.match(/ACTUAL_BINDING = [\s\S]*?(?=\n[A-Z][A-Z_]* = |\n\ndef )/);
  need(oldA&&newA&&oldA[0]===newA[0],"original actual binding literal unchanged");
  const rawMatch=inputs.runtime_helper.match(/contract_raw=r'''([\s\S]*?)'''\.encode\('utf-8'\)/);
  need(rawMatch&&rawMatch[1]===inputs.paging_abi,"embedded complete original paging ABI");
  check("paging_abi",sr.runtime_helper.embedded_complete_ABI);
  need(!/\bROOT\b/.test(inputs.runtime_helper),"no ambient ROOT token in runtime helper");
  return {schema:"heptakernel.boot101-elf32-paging-independent-source-propagation.v1",status:"PASS",
    helper_rows:helperRows,active_rows:propagation,
    workflow:{baseline:identity(inputs.old_active_workflow),candidate:identity(inputs.active_workflow),
      path_occurrences:pathOccurrences,whole_forward:true,whole_inverse:true},
    original_actual_binding_unchanged:true,embedded_complete_ABI:identity(inputs.paging_abi),
    unchanged_processes_and_limits_by_whole_source_inverse:true,
    source_only:true,candidate_body_calls:0,compiler_calls:0,linker_calls:0,Analyzer_calls:0,guest_calls:0};
}
