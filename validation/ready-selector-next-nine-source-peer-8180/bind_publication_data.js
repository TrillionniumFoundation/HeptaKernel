function bindRemainingSourcePublication(x,H){
 const need=(ok,s)=>{if(!ok)throw Error(s);},id=s=>H.identityData(H.utf8Data(s));let joins=0;
 function eq(a,b,label){for(const key of ["bytes","sha256","git_blob"]){need(a[key]===b[key],label+"/"+key);joins++;}}
 eq(id(x.readyText),{bytes:7649,sha256:"deb3143bc4b278d23af15285cbb316935d723508200a891e9b6984fcffd53f0b",git_blob:"4d30a2740b4806e4fd60d4e32645fdf3713df8e6"},"READY");
 const ready=JSON.parse(x.readyText);need(ready.leaves.length===17&&ready.leaf_bytes===866318,"final extent");
 let total=0;for(const leaf of ready.leaves){eq(id(x.blobs[leaf.git_blob]),leaf,leaf.path);total+=leaf.bytes;}
 need(total===866318,"whole leaf bytes");
 const manifest=JSON.parse(x.blobs["6f465bd24303b1810e411f3917b417cd0e8539a8"]);
 const observation=JSON.parse(x.blobs["1065b1cc523147e5f8cf45f1ff8974f8f5709a44"]),report=observation.report;
 const recipe=JSON.parse(x.blobs["c147736e1e2697b22368607b6c8cb7ef59dab45c"]);
 const provenance=JSON.parse(x.blobs["f4a1ee6b7bee8073d06265bacbe5e064483e8374"]);
 const staged={};for(const leaf of ready.leaves.filter(z=>z.path.startsWith("src/")))staged[leaf.path]=x.blobs[leaf.git_blob];
 const methods=ready.leaves.filter(z=>z.path.endsWith("edit-frozen-sources.js")||z.path.endsWith("remap_x86_ready_remaining_callers.py"));
 eq(manifest.method,methods.find(z=>z.path.endsWith(".js")),"manifest editor");
 eq(manifest.Python_generator_source,methods.find(z=>z.path.endsWith(".py")),"manifest generator");
 eq(observation.method,manifest.method,"original observation method");
 eq(recipe.generator,manifest.Python_generator_source,"recipe generator");
 function body(text,name){const re=new RegExp("^fn "+name+"\\([^\\n]*\\n[\\s\\S]*?^end\\n","gm"),matches=[...text.matchAll(re)];need(matches.length===1,"one complete function "+name);return matches[0][0];}
 let funcs=0;
 for(const mod of manifest.modules){
   const own=x.technical.projection_modules.find(z=>z.path===mod.path),saved=report.modules.find(z=>z.path===mod.path);
   need(own&&saved,"module joins");eq(mod,own.projection,"independent projection");eq(mod,saved,"observed projection");eq(mod,id(staged[mod.path]),"complete new source");
   eq(mod.original,id(x.originals[mod.path]),"complete original source");
   eq(recipe.expected_source_outputs.find(z=>z.path===mod.path),mod,"recipe output");
   for(const row of saved.complete_function_relations){
     const a=body(x.originals[mod.path],row.function),b=body(staged[mod.path],row.function);
     eq(row.before,id(a),"original whole function");eq(row.after,id(b),"new whole function");
     need(row.changed===(a!==b),"function change flag");
     const expected=own.changed.some(z=>z.function===row.function);need(row.changed===expected,"independent changed-set");
     funcs++;
   }
   need(saved.complete_function_relations.length===own.original_function_count,"complete function table extent");
   need(mod.source_only===true&&mod.whole_source_inverse_equal===true&&mod.all_calls_resolved_locally===true,"module source-only flags");
 }
 need(funcs===206,"all original function records");
 for(const [author,own,whole]of [[report.before_inheritance,x.technical.inheritance_before,x.originals],[report.after_inheritance,x.technical.inheritance_after,staged]]){
  need(author.length===own.length,"inheritance extent");
  for(const row of author){
    const match=own.find(z=>z.from===row.source&&z.function===row.source_function&&z.to===row.target&&z.target_function===row.target_function);
    need(match&&row.complete_equal===true,"independent inherited row");
    eq(row.source_function_identity,match.source,"inherited source");eq(row.target_function_identity,match.target,"inherited target");
    eq(row.source_whole,id(whole[row.source]),"full inherited source");eq(row.target_whole,id(whole[row.target]),"full inherited target");
  }
 }
 const previous=x.previous,newSource=x.blobs[manifest.Python_generator_source.git_blob];
 eq(id(previous),provenance.original_pure_source,"copied original");
 for(const row of provenance.copied_complete_functions){
   const raw=previous.slice(row.source_start_byte,row.source_start_byte+row.bytes);
   eq(id(raw),row,"complete provenance span");
   need(raw.startsWith("def "+row.name+"("),"origin declaration");
   const start=newSource.indexOf("def "+row.name+"(");need(start>=0&&newSource.slice(start,start+row.bytes)===raw,"new exact copied span");
 }
 need(provenance.copied_complete_functions.length===10,"ten copied spans");
 const requiredStatus="SOURCE_BYTES_EDITED_AND_DATA_RELATIONS_CHECKED_PYTHON_GENERATOR_NOT_RUN";
 need(ready.status===requiredStatus&&manifest.status===requiredStatus&&report.status===requiredStatus,"distinct source observation status");
 need(manifest.Python_generator_invocations===0&&manifest.Python_AST_parses===0&&report.Python_generator_invocations===0&&report.Python_AST_parses===0&&recipe.actual_Python_invocations===0&&recipe.actual_AST_parses===0,"no invented Python runs");
 need(recipe.status==="SOURCE_ONLY_NOT_RUN"&&recipe.placeholders_are_not_activated===true,"inactive future recipe");
 for(const item of [manifest,report])need(item.new_stack_budget_qualified===false,"stack boundary");
 need(ready.qualifications.runtime_qualified===false&&ready.qualifications.compiler_invocations===0&&ready.qualifications.native_calls===0&&ready.qualifications.guest_calls===0,"runtime boundary");
 return{schema:"heptakernel.ready-remaining-source-publication-peer.v1",status:"PASS_COMPLETE_IMMUTABLE_PUBLICATION_BINDING",author_ready:id(x.readyText),leaves:ready.leaves,total_leaves:17,total_leaf_bytes:total,whole_candidate_count:9,whole_candidate_bytes:554172,whole_original_function_rows:funcs,complete_inheritance_rows:86,complete_copied_source_spans:10,identity_field_relations:joins,original_observation:{identity:id(x.blobs["1065b1cc523147e5f8cf45f1ff8974f8f5709a44"]),runtime:observation.runtime,started:observation.started,finished:observation.finished,method:observation.method,status:observation.status},author_source_editor_replayed:false,author_Python_generator_called:false,old_methods_called:false,new_compiler_or_native_executed:false,new_stack_bound_admitted:false,ref_writes:0};
}