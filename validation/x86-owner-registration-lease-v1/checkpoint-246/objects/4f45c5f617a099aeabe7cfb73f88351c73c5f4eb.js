(function createLeasePrimaryReceiptRestorer(capsuleText,donorsByGit,I){
"use strict";
const PINS = {"capsule":{"bytes":79539,"sha256":"7f37649eb8fb06b986878d114225d2fe625787d723b34df785787624c0beb44a","git_blob":"b18a1b3d8411b1575b789a4e37961249e0329af3","mode":420},"index":{"bytes":99495,"sha256":"d70d38ba3c50960f6a8399ffbf781c5ab83cb6ec6cdef51c08c1b955e7159975","git_blob":"2aea6a0ecd4306dc12ce50da57c9b02f465f6cdc","mode":420},"donors":{"d57f608bc9aae142d2c9f17c92726a324c001018":{"bytes":2481117,"sha256":"b114cb290231b88edf353130fb5a59f9fe88ea0773fd057012d1119b95ef8494","git_blob":"d57f608bc9aae142d2c9f17c92726a324c001018","mode":420},"81b6ecb523b8bcf8641c39e0375fecb74be2a86a":{"bytes":39363,"sha256":"1d461454481581b14361333a61aa24db1049332108dcd3dcd619c73b760f0eda","git_blob":"81b6ecb523b8bcf8641c39e0375fecb74be2a86a","mode":420},"095cbd3b9970cad2510ced1626164e67ec2d20eb":{"bytes":1403878,"sha256":"d4ab57930452eb67e3fd196d60432de4c090ce0ed3f085ef08892a4ca835d8f3","git_blob":"095cbd3b9970cad2510ced1626164e67ec2d20eb","mode":420},"1dac41d0c47e83fa30280e7f5f5413b20768f000":{"bytes":6331,"sha256":"2a806343af5312d1742c83c9ca11922f7e85ce51f67748f4a095e625bda6b2ac","git_blob":"1dac41d0c47e83fa30280e7f5f5413b20768f000","mode":420}},"order":["d57f608bc9aae142d2c9f17c92726a324c001018","81b6ecb523b8bcf8641c39e0375fecb74be2a86a","095cbd3b9970cad2510ced1626164e67ec2d20eb","1dac41d0c47e83fa30280e7f5f5413b20768f000"]};
const checks=[],hashes=new Map(),restored=new Map();
let complete=null,indexText=null;
function check(ok,name){if(!ok)throw new Error("Lease primary receipt restoration: "+name);checks.push(name);}
function same(a,b){return I.canonical(a)===I.canonical(b);}
function shape(o,keys,name){check(o!==null&&typeof o==="object"&&!Array.isArray(o)&&same(Object.keys(o).sort(),keys.slice().sort()),name);}
function id(s){if(!hashes.has(s))hashes.set(s,I.identity(s));return hashes.get(s);}
function pin(s,p,name){shape(p,["bytes","sha256","git_blob","mode"],name+".pin_shape");check(typeof s==="string"&&same(id(s),p),name+".whole_utf8_identity");}
function occurrences(s,needle){const positions=[];for(let p=0;(p=s.indexOf(needle,p))!==-1;p+=needle.length)positions.push(p);return positions;}
function fragment(step,label){
 check(typeof step.escape_depth==="number"&&Number.isInteger(step.escape_depth)&&step.escape_depth>=0&&step.escape_depth<=1,label+".escape_depth");
 check(Object.prototype.hasOwnProperty.call(PINS.donors,step.donor.git_blob)&&same(step.donor,PINS.donors[step.donor.git_blob]),label+".fixed_donor");
 let f=JSON.stringify(donorsByGit[step.donor.git_blob]);for(let n=0;n<step.escape_depth;n++)f=JSON.stringify(f).slice(1,-1);
 pin(f,step.fragment_identity,label+".fragment");
 check(step.fragment==="JSON.stringify(body) followed by declared JSON-string-content escapes",label+".fragment_rule");
 check(typeof step.token==="string"&&step.token.length>0&&JSON.parse(step.token).startsWith("<LEASE_PRIMARY_COMPACT_"),label+".token");
 check(Number.isSafeInteger(step.occurrences)&&step.occurrences>0,label+".positive_occurrences");
 check(!f.includes(step.token),label+".token_not_in_fragment");
 return f;
}
function restoreField(field,label){
 shape(field,["original_identity","projection_identity","projection","steps"],label+".shape");
 check(Array.isArray(field.steps),label+".steps");
 pin(field.projection,field.projection_identity,label+".projection");
 let current=field.projection;
 for(let n=field.steps.length-1;n>=0;n--){
  const step=field.steps[n],tag=label+".inverse."+n;
  shape(step,["donor","fragment","escape_depth","token","occurrences","original_string_code_unit_offsets","original_utf8_byte_offsets","before_identity","after_identity","fragment_identity"],tag+".shape");
  pin(current,step.after_identity,tag+".after");
  const f=fragment(step,tag);
  check(occurrences(current,step.token).length===step.occurrences,tag+".token_count");
  current=current.split(step.token).join(f);
  pin(current,step.before_identity,tag+".before");
 }
 pin(current,field.original_identity,label+".original");
 const original=current;
 for(let n=0;n<field.steps.length;n++){
  const step=field.steps[n],tag=label+".forward."+n;
  pin(current,step.before_identity,tag+".before");
  const f=fragment(step,tag),positions=occurrences(current,f);
  check(!current.includes(step.token),tag+".token_absent_from_original");
  check(positions.length===step.occurrences,tag+".fragment_count");
  check(same(positions,step.original_string_code_unit_offsets),tag+".exact_character_offsets");
  check(same(positions.map(p=>I.utf8(current.slice(0,p)).length),step.original_utf8_byte_offsets),tag+".exact_utf8_offsets");
  current=current.split(f).join(step.token);
  pin(current,step.after_identity,tag+".after");
 }
 check(current===field.projection,label+".complete_forward_inverse");
 return original;
}
function ensure(){
 if(complete!==null)return;
 pin(capsuleText,PINS.capsule,"capsule");
 const c=JSON.parse(capsuleText);
 check(c.schema==="heptakernel.owner-registration-lease-primary-receipts.compact-reversible.v1","capsule.schema");
 check(c.status==="ALL_EIGHT_PRIMARY_OPERATIONS_SIXTEEN_SERIALIZED_ORIGINALS_RESTORED_AND_COMPACTED","capsule.status");
 check(same(c.source_index_identity,PINS.index),"fixed.source_index");
 check(same(c.donor_identities,PINS.donors),"fixed.donor_identities");
 check(same(c.donor_order,PINS.order),"fixed.donor_order");
 shape(donorsByGit,PINS.order,"exact_four_donors");
 for(const git of PINS.order)pin(donorsByGit[git],PINS.donors[git],"donor."+git);
 check(PINS.order.reduce((n,g)=>n+PINS.donors[g].bytes,0)===3930689&&c.donor_bytes===3930689,"donor_total_bytes");
 indexText=restoreField(c.source_index,"original_index");
 pin(indexText,PINS.index,"original_index.fixed");
 const index=JSON.parse(indexText);
 check(index.schema==="heptakernel.independent-owner-lease-original-Git-receipts.v1","original_index.schema");
 check(Array.isArray(index.records)&&index.records.length===8,"original_index.eight_operations");
 check(Array.isArray(c.primary_records)&&c.primary_records.length===8,"capsule.eight_operations");
 const materialRows=[],materialBodies=new Map(),primaryRows=[];
 let originalBytes=0,projectionBytes=0;
 function material(s,p,label){
  pin(s,p,label);
  check(!materialBodies.has(p.git_blob),label+".unique_storage_material");
  materialBodies.set(p.git_blob,s);materialRows.push({identity:p,source:label});
 }
 function verifyStorage(s,descriptor,label){
  check(typeof descriptor.storage==="string",label+".storage_kind");
  if(descriptor.storage==="inline-original-string"){
   check(s===descriptor.text,label+".exact_inline_original");
  }else if(descriptor.storage==="verbatim-blob"){
   material(s,descriptor.identity,label+".whole_blob");
  }else if(descriptor.storage==="verbatim-chunks"){
   pin(s,descriptor.whole_identity,label+".concatenated_identity");
   check(id(s).bytes===s.length,label+".actual_ascii_bytes_allow_exact_slices");
   check(Array.isArray(descriptor.chunks)&&descriptor.chunks.length>0,label+".chunks");
   let at=0;const pieces=[];
   for(let j=0;j<descriptor.chunks.length;j++){
    const p=descriptor.chunks[j];
    check(Number.isSafeInteger(p.bytes)&&p.bytes>0&&at+p.bytes<=s.length,label+".chunk."+j+".bounded");
    const piece=s.slice(at,at+p.bytes);material(piece,p,label+".chunk."+j);pieces.push(piece);at+=p.bytes;
   }
   check(at===s.length&&pieces.join("")===s,label+".contiguous_no_separator_whole");
  }else throw new Error("Unsupported original storage: "+label);
 }
 const roles=["read_receipts","checker","result","input_index"];
 for(let n=0;n<8;n++){
  const r=c.primary_records[n],old=index.records[n],role=roles[n>>1],kind=n%2===0?"CREATE":"GET",git=PINS.order[n>>1],tag="primary."+n;
  shape(r,["ordinal","role","kind","body_identity","request","response"],tag+".shape");
  check(r.ordinal===n&&r.role===role&&r.kind===kind,tag+".order_role_kind");
  check(old.role===role&&old.kind===kind&&same(old.identity,PINS.donors[git])&&same(r.body_identity,old.identity),tag+".old_index_binding");
  const request=restoreField(r.request,tag+".request"),response=restoreField(r.response,tag+".response");
  restored.set(n+".request",request);restored.set(n+".response",response);
  verifyStorage(request,old.request,tag+".request.storage");verifyStorage(response,old.response,tag+".response.storage");
  const q=JSON.parse(request),v=JSON.parse(response);
  check(JSON.stringify(q)===request&&JSON.stringify(v)===response,tag+".original_stringify_roundtrip");
  shape(v,["content","structuredContent","isError"],tag+".original_response_shape");
  check(v.isError===false,tag+".original_success");
  check(same(v.content,[{type:"text",text:"Action completed."}]),tag+".original_action_ack");
  if(kind==="CREATE"){
   shape(q,["repository_full_name","content","encoding"],tag+".create_request_shape");
   check(q.repository_full_name==="TrillionniumFoundation/HeptaKernel"&&q.encoding==="utf-8",tag+".create_repo_encoding");
   check(q.content===donorsByGit[git],tag+".entire_create_content");
   shape(v.structuredContent,["sha"],tag+".create_ack_shape");
   check(v.structuredContent.sha===git,tag+".actual_create_ack_git");
  }else{
   const url="https://api.github.com/repos/TrillionniumFoundation/HeptaKernel/git/blobs/"+git,a=v.structuredContent,b=a.structuredContent;
   shape(q,["url"],tag+".get_request_shape");check(q.url===url,tag+".get_request_binding");
   shape(a,["content","title","modified_date","url","display_url","display_title","structuredContent"],tag+".get_outer_shape");
   shape(b,["title","content","display_url"],tag+".get_inner_shape");
   check(a.content===donorsByGit[git]&&b.content===donorsByGit[git],tag+".both_complete_body_copies");
   check(a.title===git&&a.display_title===git&&b.title===git&&a.modified_date===null,tag+".original_titles");
   check(a.url===url&&a.display_url===url&&b.display_url===url,tag+".all_original_urls");
   const prior=JSON.parse(restored.get((n-1)+".request"));
   check(prior.content===a.content&&prior.content===b.content,tag+".create_get_full_body_equality");
  }
  originalBytes+=r.request.original_identity.bytes+r.response.original_identity.bytes;
  projectionBytes+=r.request.projection_identity.bytes+r.response.projection_identity.bytes;
  primaryRows.push({ordinal:n,role,kind,body_identity:PINS.donors[git],request_identity:id(request),response_identity:id(response)});
 }
 check(originalBytes===14270800&&c.serialized_original_bytes===originalBytes,"sixteen_original_total_bytes");
 check(c.primary_operation_count===8&&c.serialized_original_count===16,"sixteen_original_count");
 check(projectionBytes===4704&&c.primary_projection_bytes===projectionBytes,"primary_projection_bytes");
 check(materialRows.length===17&&c.storage_materials.length===17&&c.successful_storage_material_count===17,"seventeen_storage_materials");
 let materialBytes=0;
 for(let n=0;n<17;n++){
  const declared=c.storage_materials[n],got=materialRows[n];
  check(declared.ordinal===n&&same(declared.identity,got.identity), "storage_material."+n+".ordered_identity");
  check(declared.read_tool==="mcp__codex_apps__github_fetch_blob"&&declared.new_full_body_verified===true,"storage_material."+n+".declared_new_read_scope");
  materialBytes+=got.identity.bytes;
 }
 check(materialBytes===14206924&&c.successful_storage_material_bytes===materialBytes,"storage_material_total_bytes");
 const closure=index.closure_operations;
 check(Array.isArray(closure)&&closure.length===18,"eighteen_original_closure_operations");
 const failedGit="d12743658044f47e8abdcc035a31d91a993f47fa";
 let verifiedClosure=0,failedClosure=null;
 for(let n=0;n<closure.length;n++){
  const op=closure[n],git=op.identity.git_blob,tag="closure."+n,ack=JSON.parse(op.create_response_original);
  check(ack.isError===false&&ack.structuredContent.sha===git,tag+".preserved_actual_create_ack");
  check(op.create_encoding==="utf-8",tag+".preserved_encoding");
  if(git===failedGit){
   check(failedClosure===null&&op.full_get_verified!==true,tag+".not_a_successful_whole_get");
   failedClosure=op;
   continue;
  }
  check(op.full_get_verified===true&&materialBodies.has(git),tag+".full_get_material_membership");
  pin(materialBodies.get(git),op.identity,tag+".complete_material");
  const qr=op.successful_get_request_original||op.get_request_original;
  check(typeof qr==="string",tag+".preserved_get_request");
  const q=JSON.parse(qr);
  check(q.repository_full_name==="TrillionniumFoundation/HeptaKernel"&&q.blob_sha===git,tag+".preserved_request_binding");
  check(op.successful_get_method==="github_fetch_blob",tag+".preserved_get_method");
  if(op.successful_get_identity)check(same(op.successful_get_identity,op.identity),tag+".successful_identity");
  verifiedClosure++;
 }
 check(verifiedClosure===17&&failedClosure!==null,"seventeen_successes_one_failed_whole_get");
 const fb=c.failure_boundaries,uf=fb.unfragmented_failed_GET;
 check(same(uf.identity,failedClosure.identity)&&uf.original_get_request===failedClosure.get_request_original&&uf.original_get_error===failedClosure.get_error_original&&uf.original_CREATE_ACK===failedClosure.create_response_original,"failed_whole_get.exact_old_fields");
 check(uf.successful_GET===false&&uf.fetched_in_this_task===false,"failed_whole_get.not_promoted_or_refetched");
 check(uf.full_response_bytes_restored_from_nine_verified_chunks===true&&uf.matching_reconstructed_identity_does_not_imply_successful_GET===true,"failed_whole_get.reconstructed_bytes_do_not_change_history");
 check(JSON.parse(uf.original_get_error).isError===true&&JSON.parse(uf.original_get_error).content[0].text.includes("Transport closed"),"failed_whole_get.preserved_actual_transport_error");
 const fq=JSON.parse(uf.original_get_request);
 check(fq.repository_full_name==="TrillionniumFoundation/HeptaKernel"&&fq.blob_sha===failedGit,"failed_whole_get.original_request");
 check(!materialBodies.has(failedGit)&&index.records[1].response.chunks.length===9,"failed_whole_get.only_nine_verified_chunks");
 pin(restored.get("1.response"),failedClosure.identity,"failed_whole_get.reconstructed_identity_only");
 const first=closure[0];
 check(first.identity.git_blob==="1be7e06647249ef8dc048b7e3f4c0d9f6495f8a8","earlier_failure.first_material");
 check(same(fb.first_closure_get_unknown,first.first_get_failure)&&first.first_get_failure.original_get_reply_preserved===false,"earlier_failure.unknown_reply_remains_missing");
 check(same(fb.first_closure_actual_failed_original_gets,first.failed_original_gets)&&first.failed_original_gets.length===2,"earlier_failure.exact_two_failed_request_response_pairs");
 for(let n=0;n<2;n++){
  const e=first.failed_original_gets[n],q=JSON.parse(e.request),r=JSON.parse(e.response);
  check(r.isError===true,"earlier_failure."+n+".original_error");
  check(n===0?q.url.endsWith(first.identity.git_blob):q.sha===first.identity.git_blob&&!Object.prototype.hasOwnProperty.call(q,"blob_sha"),"earlier_failure."+n+".original_request_without_repair");
 }
 check(JSON.parse(first.failed_original_gets[1].response).structuredContent.error_code==="INVALID_ARGUMENT","earlier_failure.actual_invalid_argument");
 check(fb.all_original_index_failure_fields_preserved_by_whole_inverse===true,"entire_old_index_including_failures_restored");
 check(c.new_read_scope.primary_index_GETs===1&&c.new_read_scope.storage_material_GETs===17&&c.new_read_scope.donor_GETs===0&&c.new_read_scope.failed_d127_GETs===0&&c.new_read_scope.total_new_material_GETs===18,"new_reads_separately_declared_not_old_evidence");
 check(c.new_read_scope.these_reads_are_not_the_old_primary_operations===true,"new_reads_not_counted_as_old_originals");
 check(c.subject_execution===false&&c.H_calls===0&&c.producer_starts===0&&c.VM_HIA_native_compiler_calls===0&&c.main_writes===0&&c.IRQ_entry_inflate_raw_consumer_calls===0,"pure_restoration_execution_boundary");
 complete={
  schema:"heptakernel.owner-registration-lease-primary-receipts.compact-restoration-result.v1",
  status:"COMPLETE_ORIGINAL_STRINGS_AND_INDEX_RESTORED_EXACTLY",
  capsule_identity:PINS.capsule,source_index_identity:PINS.index,donor_identities:PINS.donors,
  summary:{checks:checks.length,primary_operations:8,original_serialized_strings:16,original_serialized_bytes:originalBytes,primary_projection_bytes:projectionBytes,original_index_bytes:PINS.index.bytes,index_projection_bytes:c.source_index.projection_identity.bytes,donors:4,donor_bytes:3930689,original_storage_materials_verified:17,original_storage_material_bytes:materialBytes,original_closure_operations:18,successful_storage_GETs:17,failed_standalone_whole_GETs:1,preserved_complete_failure_responses:3,missing_original_response_boundaries:1,primary_full_body_CREATE_GET_pairs:4,full_forward_inverse_fields:17,donor_code_evaluations:0,subject_executions:0,H_calls:0,IRQ_entry_inflate_raw_consumer_calls:0},
  original_primary_identities:primaryRows,
  original_storage_material_identities:materialRows,
  failure_boundary:{standalone_failed_whole_get:failedClosure.identity,successfully_fetched:false,restored_via_nine_chunks:true,unknown_first_reply_preserved:false,unknown_first_reply_reconstructed:false,old_failure_request_response_strings_restored_from_exact_index:true,closure_create_request_identities_preserved_as_metadata_not_reconstructed:true},
  checks:checks.map(name=>({name,pass:true})),
  scope:"Every primary original request and response is fully unfolded and hashed, not only its descriptor. The complete original index is likewise unfolded and hashed. Original storage chunk boundaries and full identities are checked from the restored strings. No HIA, Python, VM, compiler, native code, original lease checker, IRQ entry, gzip decoder, or raw-line consumer is evaluated. New acquisition replies are not substituted for the old primary originals."
 };
}
return {
 verify(){ensure();return JSON.parse(I.canonical(complete));},
 restoreOriginalIndex(){ensure();return indexText;},
 restoreOriginal(ordinal,side){ensure();if(!Number.isInteger(ordinal)||ordinal<0||ordinal>=8||(side!=="request"&&side!=="response"))throw new TypeError("Expected ordinal 0..7 and request or response");return restored.get(ordinal+"."+side);}
};
})
