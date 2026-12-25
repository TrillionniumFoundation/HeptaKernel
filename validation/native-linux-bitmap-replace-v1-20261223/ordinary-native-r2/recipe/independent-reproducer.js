function reviewReplace64QualifiedOrdinary(publicTexts, privateBindings, I) {
 "use strict";
 const checks=[],same=(a,b)=>I.canonical(a)===I.canonical(b);
 function ck(check,pass){if(!pass)throw Error(check);checks.push({check,pass:true});}
 ck("exact static review specification",I.identity(publicTexts.review_spec).git_blob==="978905cf70ee5d7eaf822443c722dd8de7aa17ba");
 const R=JSON.parse(publicTexts.review_spec);
 ck("complete review input roles",same(Object.keys(publicTexts).sort(),["review_spec",...Object.keys(R.required_public_sources)].sort()));
 for(const [role,pin]of Object.entries(R.required_public_sources))ck("whole public role "+role,same(I.identity(publicTexts[role]),pin));
 for(const row of R.private_slots){const v=privateBindings[row.slot];ck("fixed private binding "+row.slot,typeof v==="string"&&I.identity(v).bytes===row.bytes&&I.identity(v).sha256===row.sha256);}
 for(const row of R.whole_inverses){
  const proof=JSON.parse(publicTexts[row.proof]);let state=publicTexts[row.parent];
  ck("inverse parent identity "+row.proof,same(I.identity(state),proof.parent_identity));
  ck("inverse current identity "+row.proof,same(I.identity(publicTexts[row.current]),proof.current_identity));
  ck("complete edit count "+row.proof,proof.edits.length===row.edits);
  for(const [n,e]of proof.edits.entries()){
   ck("exact forward position "+row.proof+"/"+n,Number.isSafeInteger(e.position)&&e.position>=0&&e.count===1&&state.slice(e.position,e.position+e.old.length)===e.old&&(!e.old||state.split(e.old).length===2));
   state=state.slice(0,e.position)+e.new+state.slice(e.position+e.old.length);
  }
  ck("whole forward "+row.proof,state===publicTexts[row.current]);
  for(const[n,e]of proof.edits.slice().reverse().entries()){
   ck("exact inverse position "+row.proof+"/"+n,state.slice(e.position,e.position+e.new.length)===e.new);
   state=state.slice(0,e.position)+e.old+state.slice(e.position+e.new.length);
  }
  ck("whole inverse "+row.proof,state===publicTexts[row.parent]);
 }
 const observed=[];
 function runAssembler(text,args,label){
  const from='function require(ok, message) { if (!ok) throw new Error(message); }';
  ck("one transparent checker observation insertion "+label,text.split(from).length===2);
  const replacement='function require(ok, message) { if (!ok) throw new Error(message); observed.push({check:'+JSON.stringify(label+": ")+'+message,pass:true}); }';
  return eval("("+text.replace(from,replacement)+")")(...args);
 }
 const newInputs=Object.fromEntries(R.qualified_input_roles.map(role=>[role,publicTexts[role]])),workspace=privateBindings["<PRIVATE_WORKSPACE>"];
 const candidate=runAssembler(publicTexts.assembler,[workspace,newInputs,I,privateBindings],"qualified");
 const oldInputs={spec:publicTexts.hold_spec};for(const[role,source]of Object.entries(R.hold_input_roles))oldInputs[role]=publicTexts[source];
 const parent=runAssembler(publicTexts.hold_assembler,[workspace,oldInputs,I,privateBindings],"HOLD");
 ck("all expected exact computed identities",same(candidate.computed_identities,R.expected_computed_identities));
 ck("no ordinary phase dispatch or result",candidate.all_ordinary_phases_unexecuted===true&&candidate.actual_native_closure_count===null&&candidate.source_pool_count===179&&candidate.executable_without_separate_root_phase_release===false);
 const direct={};
 for(const phase of ["PREP","BUILD","HOST","SAVED"]){
  const a=parent.private_raw.requests[phase],b=candidate.private_raw.requests[phase];
  ck("all original request keys and omissions "+phase,same(Object.keys(a).sort(),Object.keys(b).sort()));
  const edits=Object.keys(a).sort().filter(k=>!same(a[k],b[k])).map(field=>({field,old:a[field],new:b[field]}));
  const allowed=phase==="PREP"?["args","idempotency_key","stdin"]:["args","cwd","env","idempotency_key"];
  ck("only exact paths key input changes "+phase,same(edits.map(e=>e.field),allowed));
  let f=JSON.parse(I.canonical(a));for(const e of edits){ck("direct request forward field "+phase+"/"+e.field,same(f[e.field],e.old));f[e.field]=e.new;}
  ck("whole direct request forward "+phase,same(f,b));
  for(const e of edits.slice().reverse()){ck("direct request reverse field "+phase+"/"+e.field,same(f[e.field],e.new));f[e.field]=e.old;}
  ck("whole direct request reverse "+phase,same(f,a));
  direct[phase]={schema:"heptakernel.replace64-ordinary-HOLD-to-qualified-request-whole-field-inverse.v1",parent_original_identity:I.identity(I.canonical(a)),current_original_identity:I.identity(I.canonical(b)),all_fields:Object.keys(a).sort(),edits,complete_forward_equal:true,complete_reverse_equal:true};
  ck("original phase resource values "+phase,b.memory_max_bytes===(phase==="SAVED"?8589934592:1073741824)&&b.timeout_seconds===(phase==="PREP"?300:1200)&&b.nice===5);
  ck("exact CPU/stdin/env omission semantics "+phase,phase==="PREP"?!Object.hasOwn(b,"cpu_quota_percent")&&!Object.hasOwn(b,"env")&&b.stdin===candidate.private_raw.texts.selection:b.cpu_quota_percent===100&&Object.hasOwn(b,"stdin")&&b.stdin===""&&same(Object.keys(b.env).sort(),["PATH","TMPDIR"]));
 }
 const spec=JSON.parse(publicTexts.spec),selection=candidate.private_raw.selection;
 ck("fresh R2 target",selection.target_base===workspace+"/linux-bitmap-replace-ordinary-native-desktop-r2");
 const keys={build:"build",run:"run",saved:"verify-saved8g"};
 for(const[phase,key]of Object.entries(keys)){
  const q=selection.expected_future_requests[phase];
  ck("future exact new R2 key "+phase,q.idempotency_key==="hepta-bitmap-replace-ordinary-native-"+key+"-r2-20261223");
  ck("original leaf output preserved "+phase,q.args.includes(selection.target_base+"/"+({build:"build-r1",run:"host-r1",saved:"replay-r1"})[phase]));
 }
 ck("actual new publication and distinct SOURCE53 ancestor",selection.source_commit===R.publication.commit&&selection.source_tree===R.publication.tree&&selection.review_context_commit===R.publication.commit&&spec.source_basis.source20_publication_commit==="7d0392e05921d1c53fea37fcb180caf390d5b144"&&spec.source_basis.source20_root_final===R.source53_root);
 const oldSpec=JSON.parse(publicTexts.hold_spec);
 for(const field of ["limits","resources","component_facts","static_native_census","private_native_proof","unchanged_helpers","inline_roles","frozen_adapter64_files","actual_source53_files","published_toolchain_locks"]){
  if(Object.hasOwn(spec,field)||Object.hasOwn(oldSpec,field))ck("unchanged qualified contract field "+field,same(spec[field],oldSpec[field]));
 }
 for(const field of ["component","component_stem","parent_manifest_git","parent_manifest_path","parent_base","qualification_tools","export_names","expected_source20_test_methods","expected_source_test_methods","source20_job","source20_report_git","source20_root","source20_report_path","published_toolchain_locks"])ck("unchanged selection source/compiler/resource field "+field,same(selection[field],parent.private_raw.selection[field]));
 ck("all179 source identities unchanged while physical locations bind actualR2",Object.keys(selection.available_sources).length===179&&Object.keys(selection.available_sources).every(path=>["bytes","sha256","git_blob","mode"].every(k=>selection.available_sources[path][k]===parent.private_raw.selection.available_sources[path][k])));
 const bundle=JSON.parse(publicTexts.source_bundle);
 ck("whole exact64 input bundle",I.identity(publicTexts.source_bundle).git_blob===R.source64_unchanged&&bundle.files.length===64);
 for(const row of bundle.files)ck("complete frozen source "+row.path,same(I.identity(row.text,row.mode),{bytes:row.bytes,sha256:row.sha256,git_blob:row.git_blob,mode:row.mode})&&same(spec.frozen_adapter64_files[row.path],{bytes:row.bytes,sha256:row.sha256,git_blob:row.git_blob,mode:row.mode}));
 function unit(text,name,kind){
  const lines=text.split("\n"),start=lines.findIndex(l=>l.startsWith((kind||"def")+" "+name+(kind==="class"?":":"(")));
  ck("whole Python unit found "+name,start>=0);
  let end=start+1;
  while(end<lines.length&&(!lines[end]||/^\s/.test(lines[end])||lines[end].startsWith("#")))end++;
  while(end>start+1&&lines[end-1]==="")end--;
  return lines.slice(start,end).join("\n")+"\n";
 }
 const nativeProof=JSON.parse(publicTexts.native_inverse),nativeFunctions=[];
 ck("exact36 unchanged native function names",nativeProof.unchanged_functions.length===36&&new Set(nativeProof.unchanged_functions).size===36);
 for(const name of nativeProof.unchanged_functions){
  const a=unit(publicTexts.native_parent,name),b=unit(publicTexts.native_candidate,name);
  ck("whole native function preserved "+name,a===b);nativeFunctions.push({name,...I.identity(a)});
 }
 const guardA=unit(publicTexts.native_parent,"GuardedRoot","class"),guardB=unit(publicTexts.native_candidate,"GuardedRoot","class");
 ck("whole GuardedRoot preserved",guardA===guardB);
 ck("strict observer present among unchanged",nativeProof.unchanged_functions.includes("validate_observation")&&nativeProof.unchanged_functions.includes("validate_cases")&&nativeProof.unchanged_functions.includes("run_host"));
 const helpers=JSON.parse(publicTexts.helper_proof);
 ck("exact17 whole helper identities",helpers.units.length===17&&helpers.units.every(row=>same(I.identity(row.full_text),row.identity)&&publicTexts.prepare.includes(row.full_text)&&publicTexts.hold_preparer.includes(row.full_text)&&publicTexts.prepare_parent.includes(row.full_text)));
 const reader=publicTexts.reader_PREP;
 for(const[role,id]of [["selection",candidate.computed_identities.selection],["PREP_request",candidate.computed_identities.PREP_request],["spec",I.identity(publicTexts.spec)]])ck("PREP reader exact candidate identity "+role,reader.includes(id.git_blob));
 ck("BUILD HOST SAVED readers unchanged actual lineage",I.identity(publicTexts.reader_BUILD).git_blob==="2b7c1f91ba8b6f4b0e9ff9af540181f498f77b13"&&I.identity(publicTexts.reader_HOST).git_blob==="2ea2639800f97c248b49bf63b78b69abeba63ff6"&&I.identity(publicTexts.reader_SAVED).git_blob==="8712874bb51a6b0a856d640ca0c1efb21646e829");
 ck("PREP contains actual gate before mkdir and R2 future generator",publicTexts.prepare.indexOf('assert SOURCE16_QUALIFICATION["state"]=="ACTUAL_SOURCE16_PASS_FROZEN"')<publicTexts.prepare.indexOf("B.mkdir(")&&publicTexts.prepare.includes('"-ordinary-native-"+key_phase+"-r2-20261223"'));
 const project=text=>text.split(workspace).join("<PRIVATE_WORKSPACE>");
 const publicDirect=project(I.canonical(direct));
 for(const literal of Object.values(privateBindings))ck("no original private literal in new public program/spec/proof",![publicTexts.prepare,publicTexts.assembler,publicTexts.spec,publicDirect].some(t=>t.includes(literal)));
 const review={schema:"heptakernel.replace64-qualified-ordinary-R2-independent-static-review.v1",status:"ALL_STATIC_CHECKS_PASS_ORDINARY_UNEXECUTED",checks,assembler_checks:observed,total_checks:checks.length+observed.length,source64_inputs:64,available_pool_paths:179,actual_native_closure:null,complete_native_functions:nativeFunctions,GuardedRoot:I.identity(guardA),unchanged_preparer_helpers:17,computed_identities:candidate.computed_identities,actual_publication:R.publication,source16_root:R.source64_root,source53_root:R.source53_root,ordinary_phases_executed:0,H_calls:0,main_writes:0};
 return {review,assembly:candidate,direct_request_inverse_public_projection:{schema:"heptakernel.replace64-ordinary-direct-request-inverse-reversible.v1",original_computed_identity:I.identity(I.canonical(direct)),private_slots:[spec.privacy.private_binding_slots[0]],projection:publicDirect,raw_original_Git_create:false,ordinary_phases_executed:0}};
}
