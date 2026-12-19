// SPDX-License-Identifier: MIT
// Independent fixed-text/source comparison. No remapper or HIA is executed.
function reviewReadyClosure(toolText,manifestText,relationText,scopeText,whole,H){
 const id=s=>H.identityData(H.utf8Data(s)),same=(a,b)=>["bytes","sha256","git_blob"].every(k=>a[k]===b[k]),checks=[];
 const need=(v,m)=>{if(!v)throw Error(m);checks.push(m);};
 need(id(toolText).git_blob==="e861f3ab45aa7741b2086bdea81c63bb375c37ab","whole remapper source");
 need(id(manifestText).git_blob==="7110c634c7d34ce389e731fdea0461cea589a0fa","whole fixed candidate manifest");
 need(id(relationText).git_blob==="1f78de6849867f3574b83d1c9d3befcbcaf8b399","whole fixed author relations");
 need(id(scopeText).git_blob==="4153a877385cd051b8bdc59382fdcc6cb6461182","whole independently reviewed scope");
 const manifest=JSON.parse(manifestText),relation=JSON.parse(relationText),scope=JSON.parse(scopeText);
 const pins=JSON.parse(toolText.slice(toolText.indexOf("INPUTS = ")+9,toolText.indexOf("\nMODULES = ")));
 const specs=JSON.parse(toolText.slice(toolText.indexOf("MODULES = ")+10,toolText.indexOf("\ndef derive_family(")));
 const eq=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
 const leafs=["src/x86_native_ready_exchange.hepta","src/x86_native_running_block.hepta","src/x86_native_idle_select.hepta"];
 const oldRows=Object.fromEntries(scope.modules.map(x=>[x.source.path,x.source]));
 for(const [path,pin] of Object.entries(pins))need(same(id(whole[pin.git_blob]),pin),"whole original input "+path);
 need(Object.keys(pins).length===16&&Object.values(pins).reduce((s,x)=>s+x.bytes,0)===586663,"fixed sixteen input inventory");
 const paths=manifest.modules.map(x=>x.path),scoped=scope.minimal_first_three_source_closure.paths;
 need(paths.length===11&&new Set(paths).size===11&&eq([...paths].sort(),[...scoped].sort()),"exact eleven scoped outputs");
 const key=x=>[x.path,x.function,x.base,x.old_selector].join("|");
 const scopedTargets=scope.modules.flatMap(m=>m.minimal_inheritance_redirects.map(x=>key({path:m.source.path,function:x.caller,base:x.leaf,old_selector:x.old_selector}))).sort();
 const specTargets=specs.flatMap(m=>m.targets.map(x=>key({path:m.path,...x}))).sort();
 need(eq(scopedTargets,specTargets)&&specTargets.length===27,"literal target table matches independently reviewed complete inheritance map");
 function parse(s){
  const matches=[...s.matchAll(/^fn ([A-Za-z_][A-Za-z_0-9]*)\([^\n]*\n[\s\S]*?^end\n/gm)],at=s.indexOf("fn "),header=s.slice(0,at);
  need(at>=0&&header+matches.map(x=>x[0]).join("")===s,"complete source function coverage");
  const f=Object.fromEntries(matches.map(x=>[x[1],x[0]])),order=matches.map(x=>x[1]);
  need(Object.keys(f).length===order.length,"unique declarations");
  return {header,f,order,offsets:Object.fromEntries(matches.map(x=>[x[1],x.index]))};
 }
 const old=Object.fromEntries(Object.entries(pins).map(([p,row])=>[p,parse(whole[row.git_blob])]));
 const canonical=old["src/x86_ready_choose_bit_scan.hepta.in"].f.native_x86_ready_choose_bit_scan;
 const fls=old["src/linux_bit_scan.hepta.in"].f.native_linux_fls64;
 const rename=(s,oldName,newName,from,to)=>{s=s.replace("fn "+oldName+"(","fn "+newName+"(");return from?s.replace('{"function":"'+from+'"}','{"function":"'+to+'"}'):s;};
 const canonical2=rename(canonical,"native_x86_ready_choose_bit_scan","f2","native_linux_fls64","f3"),fls3=rename(fls,"native_linux_fls64","f3");
 need(canonical2===old["src/x86_native_ready_claim.hepta"].f.f2&&fls3===old["src/x86_native_ready_claim.hepta"].f.f3,"whole canonical reference pair");
 const results=[],currentByPath={};let changedTotal=0,unchangedTotal=0,oldCount=0,newCount=0;
 for(const row of manifest.modules){
  const path=row.path,a=old[path],rawOld=whole[pins[path].git_blob],rawNew=whole[row.git_blob],b=parse(rawNew);
  currentByPath[path]=rawNew;
  const spec=specs.find(x=>x.path===path),record=relation.modules.find(x=>x.path===path);
  need(same(id(rawNew),row)&&same(id(rawOld),row.original)&&same(id(rawOld),oldRows[path]),"whole old/new identity "+path);
  const pair=leafs.includes(path)?["f2","f3"]:["f38","f39"];
  need(eq(spec.new_pair,pair)&&pair.every(x=>!(x in a.f)),"new private pair unused "+path);
  const hs=rename(canonical2,"f2",pair[0],"f3",pair[1]),hp=rename(fls3,"f3",pair[1]),suffix=hs+hp;
  const targets=Object.fromEntries(spec.targets.map(x=>[x.function,x])),expected={},changed=[],unchanged=[];
  for(const name of a.order){
   if(!(name in targets)){expected[name]=a.f[name];unchanged.push(name);continue;}
   const t=targets[name],needle='  pick:u64 = call(cmask,cnum,ccursor) {"function":"'+t.old_selector+'"}\n',replacement=needle.replace('"'+t.old_selector+'"','"'+pair[0]+'"');
   need(a.f[name].split(needle).length===2,"unique approved call target "+path+"/"+name);
   expected[name]=a.f[name].replace(needle,replacement);
   need(b.f[name]===expected[name]&&b.f[name].replace(replacement,needle)===a.f[name],"whole changed function forward/inverse "+path+"/"+name);
   const change=record.changed_functions.find(x=>x.function===name);
   need(change&&same(change.before,id(a.f[name]))&&same(change.after,id(b.f[name]))&&change.old_line===needle&&change.new_line===replacement&&change.source_byte_offset===a.offsets[name]+a.f[name].indexOf(needle),"actual complete changed function record "+path+"/"+name);
   changed.push(name);
  }
  const expectedWhole=a.header+a.order.map(n=>expected[n]).join("")+suffix;
  need(rawNew===expectedWhole,"whole independently reconstructed candidate "+path);
  need(a.header===b.header&&eq(b.order,[...a.order,...pair]),"exact profile/header/declaration ordering "+path);
  need(unchanged.every(n=>a.f[n]===b.f[n]),"all untouched function bytes "+path);
  need(a.order.every(n=>a.f[n].split("\n")[0]===b.f[n].split("\n")[0]),"every prior ABI/effect declaration preserved "+path);
  need(b.f[pair[0]]===hs&&b.f[pair[1]]===hp&&rawNew.endsWith(suffix),"complete canonical helper bytes "+path);
  let inverse=b.header;
  for(const n of a.order){let s=b.f[n];if(n in targets){const oldTarget=targets[n].old_selector;s=s.replace('{"function":"'+pair[0]+'"}','{"function":"'+oldTarget+'"}');}inverse+=s;}
  need(inverse===rawOld,"whole inverse equality "+path);
  const calls=Object.fromEntries(b.order.map(n=>[n,[...b.f[n].matchAll(/\{"function":"([^"]+)"\}/g)].map(x=>x[1])]));
  need(Object.values(calls).flat().every(x=>x in b.f)&&eq(calls[pair[0]],[pair[1]])&&eq(calls[pair[1]],[]),"complete local call closure "+path);
  need(eq(Object.keys(record.call_graph).sort(),Object.keys(calls).sort())&&Object.keys(calls).every(n=>eq(calls[n],record.call_graph[n])),"author complete graph equals actual graph "+path);
  const exports=/^exports\(([^)]*)\)$/m.exec(b.header)[1].split(",").sort();
  need(eq(exports,row.exports)&&eq(exports,record.exports)&&pair.every(x=>!exports.includes(x)),"public exports unchanged private pair not exported "+path);
  need(eq(record.existing_function_order,a.order)&&eq(record.new_function_order,b.order),"author exact function orders "+path);
  need(eq(record.unchanged_functions.map(x=>x.function),unchanged)&&record.unchanged_functions.every(x=>same(x,id(b.f[x.function]))),"author full unchanged-function identities "+path);
  need(same(record.appended_pair.identity,id(suffix))&&same(row.new_private_functions.identity,id(suffix))&&same(record.appended_pair.selector_identity,id(hs))&&same(record.appended_pair.provider_identity,id(hp)),"full helper identities "+path);
  results.push({path,original:id(rawOld),candidate:id(rawNew),exports,original_functions:a.order.length,new_functions:b.order.length,changed_functions:changed,unchanged_function_count:unchanged.length,private_pair:pair,private_pair_identity:id(suffix),call_graph:calls});
  changedTotal+=changed.length;unchangedTotal+=unchanged.length;oldCount+=a.order.length;newCount+=b.order.length;
 }
 const prefix=(s,mark)=>{const n=s.indexOf(mark);need(n>=0,"prefix marker exists");return s.slice(0,n);};
 need(prefix(currentByPath["src/x86_native_dispatch_policy.hepta"],"fn f0(")===prefix(currentByPath["src/x86_native_reserved_policy.hepta"],"fn f0("),"complete new policy/reserved common prefix");
 const stack=currentByPath["src/x86_native_stack_bounded_dispatch.hepta"],frame=currentByPath["src/x86_native_frame_content.hepta"];
 need(prefix(stack,"fn f37(")===prefix(frame,"fn f34("),"complete new stack inherited prefix");
 need(stack.slice(stack.indexOf("fn f36("),stack.indexOf("fn f0(packed:"))===frame.slice(frame.indexOf("fn f36("),frame.indexOf("fn f0(packed:")),"complete new stack helper interval");
 const excluded=["src/x86_native_reserved_compensation.hepta","src/x86_native_rollback_compose.hepta"];
 need(excluded.every(p=>!paths.includes(p)&&same(pins[p],oldRows[p])),"excluded sources remain original");
 need(manifest.total_source_bytes===results.reduce((n,x)=>n+x.candidate.bytes,0)&&manifest.total_source_bytes===557492,"whole candidate inventory bytes");
 need(changedTotal===27&&newCount===oldCount+22,"exact source change cardinality");
 need(same(manifest.method,id(toolText))&&same(relation.method,id(toolText))&&same(manifest.source_relations,id(relationText)),"whole tool and relation joins");
 need(manifest.dependency_manifest_git_blob===id(scopeText).git_blob&&relation.dependency_manifest_git_blob===id(scopeText).git_blob,"whole reviewed scope provenance");
 need(relation.runtime_qualified===false&&relation.compiler_invocations===0&&relation.native_or_guest_executions===0&&relation.removed_legacy_selector_definitions===0,"source-only qualification scope");
 return {schema:"heptakernel.ready-selector-eleven-candidate-independent-source-data.v1",status:"PASS_FIXED_ELEVEN_SOURCE_CANDIDATES",tool:id(toolText),manifest:id(manifestText),relations:id(relationText),scope:id(scopeText),checks,check_count:checks.length,
 source_bytes:results.reduce((n,x)=>n+x.candidate.bytes,0),modules:results,original_function_count:oldCount,new_function_count:newCount,changed_old_functions:changedTotal,unchanged_old_functions:unchangedTotal,new_private_function_copies:newCount-oldCount,
 complete_forward_inverse_equal:true,all_original_ABI_and_effect_declarations_unchanged:true,all_non_target_original_bytes_unchanged:true,private_pairs_not_exported:true,whole_canonical_pair_bytes_only_alpha_renamed:true,old_noninherited_calls_preserved:true,policy_reserved_complete_common_prefix_equal:true,stack_complete_inherited_prefix_equal:true,stack_complete_helper_span_equal:true,
 qualification:"Complete source/byte/call-graph relations only. The remapper and HIA programs are not invoked. Existing runtime, concurrency and stack-budget results do not qualify these new modules.",
 legacy_test_maintenance_unresolved:true,compiler_calls:0,remapper_invocations:0,HIA_interpretations:0,object_executions:0,native_calls:0,guest_boots:0,old_methods_invoked:0,ref_updates:0};
}
