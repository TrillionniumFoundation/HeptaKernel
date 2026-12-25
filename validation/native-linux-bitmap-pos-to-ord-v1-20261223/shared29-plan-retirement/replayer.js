function replayPos72Shared29Peer(manifest,textByGit,I,originalQualifiedBase) {
 const get=pin=>{const t=textByGit[pin.git_blob];if(typeof t!=="string"||I.canonical(I.identity(t,pin.mode))!==I.canonical(pin))throw Error("complete actual dependency "+pin.git_blob);return t;};
 const exactOrder=(order,object)=>{if(!Array.isArray(order)||new Set(order).size!==order.length||I.canonical(order.slice().sort())!==I.canonical(Object.keys(object).sort()))throw Error("explicit complete iteration order");return order;};
 exactOrder(manifest.tree_prefix_order,manifest.tree_bodies);exactOrder(manifest.shared_role_order,manifest.shared_roles);
 const capText=manifest.original_git_reads.parts.map(get).join("");
 if(I.canonical(I.identity(capText))!==I.canonical(manifest.original_git_reads.computed_whole_identity))throw Error("complete read-capsule concatenation");
 const cap=JSON.parse(capText),byGit={...textByGit};
 for(const [git,row] of Object.entries(cap.metadata_bodies)) {
  if(git!==row.identity.git_blob||I.canonical(I.identity(row.text))!==I.canonical(row.identity))throw Error("complete API metadata body");
  byGit[git]=row.text;
 }
 const restoreRecord=(function restorePos72PublicGitRecord(row,textByGit,I){
 const source=textByGit[row.body_identity.git_blob];
 if(typeof source!=="string"||I.canonical(I.identity(source,row.body_identity.mode))!==I.canonical(row.body_identity))throw Error("complete public Git dependency");
 const out={};
 for(const part of ["request","response"]){
  const r=row[part];let text=r.factored_text;
  if(I.canonical(I.identity(text))!==I.canonical(r.factored_identity))throw Error("factored serialization identity");
  for(const f of r.factors){if(f.body_git!==row.body_identity.git_blob)throw Error("unexpected dependency");let value=source;for(let n=0;n<f.depth;n++)value=JSON.stringify(value).slice(1,-1);if(text.split(f.marker).length-1!==f.count)throw Error("exact factor count");text=text.split(f.marker).join(value);}
  if(I.canonical(I.identity(text))!==I.canonical(r.original_identity))throw Error("entire original MCP serialization");
  out[part+"_text"]=text;out[part]=JSON.parse(text);
 }
 return out;
});
 let original_serializations=0;
 for(const row of cap.records) {
  const restored=restoreRecord(row,byGit,I);
  if(I.identity(restored.request_text).git_blob!==row.request.original_identity.git_blob||I.identity(restored.response_text).git_blob!==row.response.original_identity.git_blob)throw Error("original request/response");
  original_serializations+=2;
 }
 for(const row of cap.complete_error_records) {
  if(I.canonical(I.identity(row.request_text))!==I.canonical(row.request_identity)||I.canonical(I.identity(row.response_text))!==I.canonical(row.response_identity))throw Error("complete failed Git request/response");
 }
 const metadata=pin=>{const row=cap.metadata_bodies[pin.git_blob];if(!row||I.canonical(row.identity)!==I.canonical(pin))throw Error("metadata reference");return row.text;};
 const shared={},shared_pins={},shared_paths={};
 for(const role of manifest.shared_role_order){const row=manifest.shared_roles[role];shared[role]=get(row.identity);shared_pins[role]=row.identity;shared_paths[role]=row.path;}
 const input={commit_text:metadata(manifest.commit_body),tree_bodies:Object.fromEntries(manifest.tree_prefix_order.map(prefix=>[prefix,metadata(manifest.tree_bodies[prefix])])),source_bundle_text:manifest.original_source_bundle.parts.map(get).join(""),private_candidate_reference:manifest.private_candidate_reference,shared,shared_pins,shared_paths};
 if(I.canonical(I.identity(input.source_bundle_text))!==I.canonical(manifest.original_source_bundle.computed_whole_identity))throw Error("original72 complete bundle");
 if(originalQualifiedBase) {
  const derive=eval("("+get(manifest.reference_deriver)+")");
  if(I.canonical(derive(originalQualifiedBase,I))!==I.canonical(input.private_candidate_reference))throw Error("exact subset of already-qualified original private candidate");
 }
 const checker=eval("("+get(manifest.checker)+")");
 const result=checker(input,I),text=I.canonical(result);
 if(I.canonical(I.identity(text))!==I.canonical(manifest.expected_report))throw Error("whole deterministic report");
 return {schema:"heptakernel.pos72-shared29-peer-full-replay.v1",status:"PASS",functional_and_equivalence_checks:result.check_count,original_success_serializations_reversed:original_serializations,original_success_requests:cap.records.length,retained_error_requests:cap.complete_error_records.length,retention_gap_count:cap.known_missing_error_originals,original_candidate_subset_rederived:!!originalQualifiedBase,report_identity:I.identity(text),result,new_H_calls:0,new_producers:0,new_main_writes:0};
}