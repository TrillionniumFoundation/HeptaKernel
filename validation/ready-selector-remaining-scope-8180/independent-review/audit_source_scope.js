// SPDX-License-Identifier: MIT
// Fixed-source byte/graph audit only. Does not execute any saved project method.
function auditReadyScope(reportText,saved,H){
 const report=JSON.parse(reportText),checks=[];
 const need=(v,m)=>{if(!v)throw Error(m);checks.push(m);};
 const id=s=>H.identityData(H.utf8Data(s));
 const same=(a,b)=>["bytes","sha256","git_blob"].every(k=>a[k]===b[k]);
 need(id(reportText).git_blob==="4153a877385cd051b8bdc59382fdcc6cb6461182","fixed scope report");
 const inputs=[...report.modules.map(x=>x.source),...report.selected_tests];
 for(const row of inputs){need(typeof saved[row.path]==="string"&&same(id(saved[row.path]),row),"whole source "+row.path);need(H.utf8Data(saved[row.path]).length===saved[row.path].length,"ASCII offset domain "+row.path);}
 function parse(s){
  const ms=[...s.matchAll(/^fn (f[0-9]+)\([^\n]*\n[\s\S]*?^end\n/gm)], start=s.indexOf("fn ");
  const header=s.slice(0,start);
  need(start>0&&header+ms.map(x=>x[0]).join("")===s,"all functions whole source");
  need(new Set(ms.map(x=>x[1])).size===ms.length,"unique module names");
  const exportLine=/^exports\(([^)]*)\)$/m.exec(header);
  need(!!exportLine,"module exports");
  const f=Object.fromEntries(ms.map(x=>[x[1],x[0]]));
  const calls=Object.fromEntries(ms.map(x=>[x[1],[...x[0].matchAll(/\{"function":"(f[0-9]+)"\}/g)].map(y=>y[1])]));
  const exports=exportLine[1].split(",");
  need(new Set(exports).size===exports.length&&exports.every(x=>x in f),"unique declared exports");
  need(Object.values(calls).flat().every(x=>x in f),"all calls resolve locally");
  const reached=new Set(),visit=n=>{if(reached.has(n))return;reached.add(n);calls[n].forEach(visit);};exports.forEach(visit);
  return {header,exports,f,calls,reached};
 }
 const modules=Object.fromEntries(report.modules.map(x=>[x.source.path,parse(saved[x.source.path])]));
 const baseline=modules["src/x86_native_ready_bitmap.hepta"].f.f0;
 const normalize=s=>s.replace(/^fn f[0-9]+\(/,"fn SELECTOR(");
 let total=0,other=0,product=0,dead=0,highest=0;
 const rows=[];
 for(const row of report.modules){
  const path=row.source.path,m=modules[path];
  highest=Math.max(highest,...Object.keys(m.f).map(n=>Number(n.slice(1))));
  const selectors=Object.entries(m.f).filter(([,s])=>normalize(s)===normalize(baseline)).map(([name,s])=>({name,reachable:m.reached.has(name),identity:id(s)}));
  need(JSON.stringify(selectors.map(x=>x.name))===JSON.stringify(row.old_selectors.map(x=>x.name)),"all complete selector copies "+path);
  for(const x of selectors){const claimed=row.old_selectors.find(y=>y.name===x.name);need(x.reachable===claimed.reachable&&same(x.identity,claimed.whole_function),"whole selector/reachability "+path+"/"+x.name);total++;if(!path.endsWith("/x86_native_ready_claim.hepta"))other++;if(!path.endsWith("/x86_native_ready_claim.hepta")&&!path.endsWith("/x86_native_ready_bitmap.hepta")){if(x.reachable)product++;else dead++;}}
  need(JSON.stringify(m.exports)===JSON.stringify(row.exports.map(x=>x.name)),"whole exported set "+path);
  for(const e of row.exports)need(m.f[e.name].split("\n")[0]===e.declaration,"public ABI "+path+"/"+e.name);
  for(const call of row.selector_calls){
   need(saved[path].split("\n")[call.line-1]===call.exact_line&&m.f[call.from].includes(call.exact_line+"\n"),"selector exact call line "+path);
   need(m.calls[call.from].includes(call.to)&&m.reached.has(call.from)===call.caller_reachable,"selector actual edge "+path);
  }
  rows.push({path,functions:Object.keys(m.f).length,exports:m.exports,selector_names:selectors.map(x=>x.name),selector_reachability:selectors.map(x=>x.reachable)});
 }
 need(total===38&&other===37&&product===29&&dead===7&&highest===37,"exact remaining inventory and maximum ID");
 const leaves=["src/x86_native_ready_exchange.hepta","src/x86_native_running_block.hepta","src/x86_native_idle_select.hepta"],copies=[];
 for(const row of report.modules){
  const module=row.source.path,m=modules[module];
  for(const leaf of leaves){
   const l=modules[leaf];
   for(const [caller,body] of Object.entries(m.f))for(const target of new Set(m.calls[caller])){
    const mapping={f0:caller,f1:target},rewrite=s=>s.replace(/\bf[01]\b/g,x=>mapping[x]);
    if(body===rewrite(l.f.f0)&&m.f[target]===rewrite(l.f.f1))copies.push({module,leaf,caller,old_selector:target,reachable:m.reached.has(caller)});
   }
  }
 }
 const key=x=>[x.module,x.leaf,x.caller,x.old_selector].join("|"),derived=copies.map(key).sort();
 const claimed=report.modules.flatMap(m=>m.minimal_inheritance_redirects.map(x=>key({module:m.source.path,...x}))).sort();
 need(JSON.stringify(derived)===JSON.stringify(claimed)&&copies.length===27,"complete exact leaf inheritance copies");
 const paths=[...new Set(copies.map(x=>x.module))].sort();
 need(paths.length===11&&JSON.stringify(paths)===JSON.stringify([...report.minimal_first_three_source_closure.paths].sort()),"exact eleven-module closure");
 need(copies.filter(x=>!x.reachable).length===7,"seven dead inherited calls still part of source relation");
 for(const path of paths)need(!("f38" in modules[path].f)&&!("f39" in modules[path].f),"shared pair unused "+path);
 const policy=saved["src/x86_native_dispatch_policy.hepta"],reserved=saved["src/x86_native_reserved_policy.hepta"];
 need(policy.slice(0,policy.indexOf("fn f0("))===reserved.slice(0,reserved.indexOf("fn f0(")),"complete reserved policy common prefix");
 const frame=saved["src/x86_native_frame_content.hepta"],stack=saved["src/x86_native_stack_bounded_dispatch.hepta"];
 need(stack.slice(0,stack.indexOf("fn f37("))===frame.slice(0,frame.indexOf("fn f34(")),"complete stack inherited prefix");
 need(stack.slice(stack.indexOf("fn f36("),stack.indexOf("fn f0(packed:"))===frame.slice(frame.indexOf("fn f36("),frame.indexOf("fn f0(packed:")),"complete stack f36 helper span");
 const snippets=[];
 for(const row of report.nine_legacy_composers){
  const text=saved[row.source.path];
  for(const [kind,part] of [["prefix",row.prefix_relation],["files_map",row.complete_files_mapping_and_source_reads]]){
   need(text.slice(part.byte_offset,part.byte_offset+part.bytes)===part.text&&same(id(part.text),part),"whole exact original test excerpt "+row.source.path+"/"+kind);
   snippets.push({path:row.source.path,kind,identity:id(part.text)});
  }
  need(row.prefix_relation.text.includes('re.sub(rb"\\bf([01])\\b"')&&row.prefix_relation.text.includes('assert sources["policy"].startswith(composed)'),"legacy limited symbol map "+row.source.path);
  for(const oldCheck of row.later_related_checks)need(text.split("\n")[oldCheck.line-1]===oldCheck.text,"unchanged later hash/prefix assertion "+row.source.path);
 }
 const sr=report.stack_indirect_relation,st=saved[sr.source.path],se=sr.prefix_relation;
 need(st.slice(se.byte_offset,se.byte_offset+se.bytes)===se.text&&same(id(se.text),se),"stack whole excerpt identity");
 return {schema:"heptakernel.ready-selector-remaining-scope-independent-data.v1",status:"PASS_FIXED_SOURCE_SCOPE",report:id(reportText),snapshot:report.snapshot,inputs:inputs.map(x=>({path:x.path,...id(saved[x.path])})),inventory:{source_files:report.modules.length,source_bytes:report.modules.reduce((s,x)=>s+x.source.bytes,0),test_files:report.selected_tests.length,test_bytes:report.selected_tests.reduce((s,x)=>s+x.bytes,0),all_old_selector_definitions:total,other_fifteen_definitions:other,other_product_reachable_definitions:product,other_retained_unreachable_definitions:dead,highest_existing_f_suffix:highest},module_graphs:rows,closure:paths,whole_leaf_function_copies:copies,live_redirect_count:copies.filter(x=>x.reachable).length,dead_redirect_count:copies.filter(x=>!x.reachable).length,source_snippets:snippets,checks,check_count:checks.length,
 boundaries:{selected_sources_and_tests_only:true,graph_reachability_is_runtime_execution:false,unchanged_old_selector_definitions_must_be_preserved:true,other_noninherited_calls_to_old_selectors_unchanged:true,shared_pair_alone_fixes_legacy_test_composition:false,object_expectation_updates_require_new_actual_outputs:true},
 compiler_calls:0,HIA_execution:0,native_calls:0,guest_boots:0,old_methods_invoked:0,ref_updates:0};
}
