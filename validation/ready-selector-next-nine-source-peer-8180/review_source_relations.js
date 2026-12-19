function reviewRemainingRemapper(input,H) {
  function need(ok,m){if(!ok)throw Error(m);}
  const id=s=>H.identityData(H.utf8Data(s));
  const exact=(actual,pin,label)=>{for(const k of ["bytes","sha256","git_blob"])if(pin[k]!==undefined)need(actual[k]===pin[k],label+"/"+k);};
  const sourceId=id(input.source),previousId=id(input.previous),planId=id(input.plan),scopeId=id(input.scope);
  exact(sourceId,{bytes:30159,sha256:"7231f2a87f553a04af9bb1b2c7bfef974f7bb3ec12c68d73a77feee36b119c7e",git_blob:"9813d58913f2563b3705f49a7a7c8b66d2b3d75d"},"author source");
  exact(previousId,{bytes:24547,git_blob:"e861f3ab45aa7741b2086bdea81c63bb375c37ab"},"copied origin");
  exact(planId,{bytes:43861,git_blob:"ff773c25bc387154a32a129f6177924664c22508"},"action plan");
  exact(scopeId,{bytes:3918,git_blob:"78557ff86b0dc77c762c7f090cb7c50b06c086dd"},"scope ready");
  function pyFn(text,name) {
    const lines=text.split("\n"),first=lines.findIndex(x=>x.startsWith("def "+name+"("));
    need(first>=0,"Python function present "+name);
    let end=first+1;while(end<lines.length&&(!lines[end]||/^[ \t]/.test(lines[end])))end++;
    while(end>first+1&&lines[end-1]==="")end--;
    return lines.slice(first,end).join("\n")+"\n";
  }
  const copied=["require","identity","read_regular","write_fresh","json_bytes","functions","call_targets","rename_function","module_header","canonical_pair"].map(name=>{
    const before=pyFn(input.previous,name),after=pyFn(input.source,name);
    need(before===after,"complete copied function "+name);return{name,identity:id(after),complete_bytes_equal:true};
  });
  const a=input.source.indexOf("INPUTS = ")+9,b=input.source.indexOf("\n\nMODULES = ",a);
  need(a>9&&b>a,"input JSON span");
  const pins=JSON.parse(input.source.slice(a,b));
  const specMatch=input.source.match(/MODULES = json\.loads\(r'''([\s\S]*?)'''\)/);
  need(specMatch,"module JSON span");
  const specs=JSON.parse(specMatch[1]),plan=JSON.parse(input.plan),scope=JSON.parse(input.scope);
  need(specs.length===9&&plan.selected_modules.length===9,"nine module scope");
  need(Object.keys(input.files).sort().join("\n")===Object.keys(pins).sort().join("\n"),"exact source input set");
  const inputRows=[];
  for(const [path,pin]of Object.entries(pins)) {
    const got=id(input.files[path]);exact(got,pin,path);
    const tree=input.baseline.rows.find(x=>x.path===path);
    need(tree&&tree.git_blob===pin.git_blob&&tree.bytes===pin.bytes&&tree.mode==="100644","fixed commit tree "+path);
    inputRows.push({path,...got});
  }
  need(inputRows.length===12&&inputRows.reduce((n,x)=>n+x.bytes,0)===557748,"complete inputs");
  need(input.baseline.commit==="512ff37e6197c3732d2e15e50c09e067d67f93f1"&&input.source.includes('BASE_HEAD="'+input.baseline.commit+'"'),"declared baseline");
  const header="hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0)\n";
  function module(text,strict=true) {
    const rx=/^fn ([A-Za-z_][A-Za-z_0-9]*)\([^\n]*\n[\s\S]*?^end\n/gm;
    let m,first=-1;const order=[],body={};
    while((m=rx.exec(text))) {
      if(first<0)first=m.index;need(!Object.hasOwn(body,m[1]),"duplicate declaration");
      order.push(m[1]);body[m[1]]=m[0];
    }
    need(first>=0,"nonempty whole module");
    const prefix=text.slice(0,first);
    need(prefix+order.map(n=>body[n]).join("")===text,"complete contiguous function partition");
    if(strict)need(prefix===header,"exact public header");
    return{prefix,order,body};
  }
  const calls=s=>[...s.matchAll(/\{"function":"([A-Za-z_][A-Za-z_0-9]*)"\}/g)].map(m=>m[1]);
  function mapFn(s,oldName,newName,map) {
    need(s.startsWith("fn "+oldName+"("),"mapped declaration");
    const refs=calls(s);need(refs.every(n=>Object.hasOwn(map,n)),"complete explicit call map");
    return ("fn "+newName+"("+s.slice(("fn "+oldName+"(").length)).replace(/\{"function":"([A-Za-z_][A-Za-z_0-9]*)"\}/g,(whole,n)=>'{"function":"'+map[n]+'"}');
  }
  function closed(mod) {for(const n of mod.order)for(const target of calls(mod.body[n]))need(Object.hasOwn(mod.body,target),"full local call closure "+n+" -> "+target);}
  const claim=module(input.files["src/x86_native_ready_claim.hepta"],false);
  const selector=module(input.files["src/x86_ready_choose_bit_scan.hepta.in"],false);
  const provider=module(input.files["src/linux_bit_scan.hepta.in"],false);
  const canonicalSelector=mapFn(selector.body.native_x86_ready_choose_bit_scan,"native_x86_ready_choose_bit_scan","f38",{native_linux_fls64:"f39"});
  const canonicalProvider=mapFn(provider.body.native_linux_fls64,"native_linux_fls64","f39",{});
  const pair=canonicalSelector+canonicalProvider,legacy=claim.body.f1;
  need(mapFn(claim.body.f2,"f2","f38",{f3:"f39"})===canonicalSelector&&mapFn(claim.body.f3,"f3","f39",{})===canonicalProvider,"full canonical source maps");
  exact(id(pair),{bytes:2721,git_blob:"b064eb709be98f8b9c443226030d5bbc98ffa6d1"},"shared pair");
  const before={},after={},rows=[],projections={};
  let targetCount=0,appendCount=0,unchangedCount=0,oldFunctionCount=0,oldLegacy=0,newLegacy=0,incomingBefore=0,incomingAfter=0;
  for(const spec of specs) {
    const record=plan.selected_modules.find(x=>x.path===spec.path);
    need(record&&record.append_private_pair===spec.append_pair,"scope member");
    exact(pins[spec.path],record.input,"scope input");
    exact(spec.expected_output,record.prospective_identity,"scope expected");
    need(spec.targets.length===record.changed_functions.length,"scope target count");
    const original=input.files[spec.path],old=module(original);closed(old);
    before[spec.path]=old;oldFunctionCount+=old.order.length;
    const mapped={...old.body},changed=[];
    if(spec.append_pair){need(!Object.hasOwn(mapped,"f38")&&!Object.hasOwn(mapped,"f39"),"free shared names");appendCount++;}
    else need(original.endsWith(pair)&&mapped.f38+mapped.f39===pair,"existing canonical tail");
    for(const target of spec.targets) {
      const q=record.changed_functions.find(x=>x.function===target.function&&x.block===target.block&&x.from===target.old_selector&&x.to==="f38");
      need(q,"exact declared call target scope");
      const raw=old.body[target.function];
      need(typeof raw==="string"&&!changed.some(x=>x.function===target.function),"unique caller");
      const oldToken='{"function":"'+target.old_selector+'"}',newToken='{"function":"f38"}';
      const refs=calls(raw);need(refs.filter(x=>x===target.old_selector).length===1&&!refs.includes("f38"),"unambiguous reversible target");
      need(mapFn(old.body[target.old_selector],target.old_selector,"f1",{})===legacy,"complete old selector body");
      let block=null,hits=[];
      for(const line of raw.split("\n")){if(line.startsWith("block "))block=line.slice(6,line.indexOf("("));if(line.includes(" = call(")&&line.includes(oldToken))hits.push({block,line});}
      need(hits.length===1&&hits[0].block===target.block,"exact original block");
      const updated=raw.replace(oldToken,newToken);
      need(updated.replace(newToken,oldToken)===raw,"complete caller inverse");
      need(updated.split("\n")[0]===raw.split("\n")[0],"signature and effects");
      exact(id(raw),q.before,"original caller identity");
      exact(id(updated),q.prospective_after,"prospective caller identity");
      mapped[target.function]=updated;changed.push({function:target.function,block:target.block,from:target.old_selector,to:"f38",typed_declaration:raw.split("\n")[0],before:id(raw),after:id(updated),inverse_equal:true});
      targetCount++;
    }
    const candidate=old.prefix+old.order.map(n=>mapped[n]).join("")+(spec.append_pair?pair:"");
    exact(id(candidate),spec.expected_output,"complete independent projection");
    const next=module(candidate);closed(next);after[spec.path]=next;projections[spec.path]=candidate;
    need(next.order.join(",")===old.order.concat(spec.append_pair?["f38","f39"]:[]).join(","),"unchanged order plus only pair");
    const inverse=old.prefix+old.order.map(n=>{
      const c=changed.find(x=>x.function===n);
      if(!c){need(next.body[n]===old.body[n],"unchanged original whole function");unchangedCount++;return next.body[n];}
      return next.body[n].replace('{"function":"f38"}','{"function":"'+c.from+'"}');
    }).join("");
    need(inverse===original,"whole module inverse");
    const oldLegacyNames=old.order.filter(n=>old.body[n].replace(/^fn [^(]+\(/,"fn f1(")===legacy);
    const newLegacyNames=next.order.filter(n=>next.body[n].replace(/^fn [^(]+\(/,"fn f1(")===legacy);
    oldLegacy+=oldLegacyNames.length;newLegacy+=newLegacyNames.length;
    for(const n of old.order)incomingBefore+=calls(old.body[n]).filter(t=>oldLegacyNames.includes(t)).length;
    for(const n of next.order)incomingAfter+=calls(next.body[n]).filter(t=>newLegacyNames.includes(t)).length;
    rows.push({path:spec.path,original:id(original),projection:id(candidate),public_header:next.prefix,original_function_count:old.order.length,new_function_count:next.order.length,unchanged_original_functions:old.order.length-changed.length,changed,appended_pair:spec.append_pair,whole_inverse_equal:true,complete_local_calls_resolve:true,legacy_definition_count:newLegacyNames.length});
  }
  need(targetCount===23&&appendCount===3&&oldLegacy===27&&newLegacy===27&&incomingBefore===23&&incomingAfter===0,"complete change extent");
  need(Object.values(projections).reduce((n,s)=>n+s.length,0)===554172,"complete prospective output bytes");
  function inheritance(modules,withPair){
    const result=[],path=n=>"src/x86_native_"+n+".hepta";
    function one(from,fn,to,other,referenceMap){
      const a=modules[path(from)].body[fn],b=modules[path(to)].body[other];
      need(typeof a==="string"&&typeof b==="string","complete inherited function");
      const mapped=mapFn(a,fn,other,referenceMap);need(mapped===b,"whole inheritance "+from+"/"+fn+" -> "+to+"/"+other);
      result.push({from:path(from),function:fn,to:path(to),target_function:other,source:id(a),target:id(b),full_mapped_equal:true});
    }
    const idleMap={f0:"f4",f1:"f5",f38:"f38",f39:"f39"};
    for(const fn of ["f1","f0"].concat(withPair?["f38","f39"]:[]))one("idle_compensation",fn,"reserved_compensation",idleMap[fn],idleMap);
    const reservedMap={f0:"f10",f2:"f11",f4:"f12",f5:"f13",f38:"f38",f39:"f39"};
    for(const fn of modules[path("reserved_compensation")].order)one("reserved_compensation",fn,"rollback_compose",reservedMap[fn],reservedMap);
    const rollbackMap=Object.fromEntries(modules[path("rollback_compose")].order.map(fn=>[fn,fn==="f0"?"f17":fn]));
    for(const fn of Object.keys(rollbackMap))one("rollback_compose",fn,"dispatch_compose",rollbackMap[fn],rollbackMap);
    for(const name of ["terminal_dispatch","dispatch_failstop","restore_select","frame_content","stack_bounded_dispatch"])
      for(const fn of ["f12","f10","f31"].concat(withPair?["f38","f39"]:[])){
        const map=Object.fromEntries(calls(modules[path("dispatch_compose")].body[fn]).map(n=>[n,n]));
        one("dispatch_compose",fn,name,fn,map);
      }
    need(result.length===(withPair?51:35),"inheritance count");return result;
  }
  const inheritedBefore=inheritance(before,false),inheritedAfter=inheritance(after,true);
  need(scope.current_eleven_manifest_git_blob==="7110c634c7d34ce389e731fdea0461cea589a0fa"&&scope.current_test_maintenance_ready_git_blob==="42295a081861b8a087886e06146b6580e8198873","prior packets");
  return {
    schema:"heptakernel.ready-remaining-remapper-peer-data.v1",
    status:"PASS_WHOLE_SOURCE_RELATIONS_ONLY",
    author_source:sourceId,copied_function_origin:previousId,action_plan:planId,scope_ready:scopeId,
    baseline:input.baseline,
    copied_complete_functions:copied,
    source_inputs:inputRows,input_bytes:557748,
    projection_modules:rows,projection_bytes:554172,
    counts:{modules:9,changed_call_targets:targetCount,original_functions:oldFunctionCount,unchanged_original_functions:unchangedCount,appended_pairs:appendCount,reused_pairs:6,legacy_definitions_before:oldLegacy,legacy_definitions_after:newLegacy,incoming_legacy_calls_before:incomingBefore,incoming_legacy_calls_after:incomingAfter,before_whole_function_relations:inheritedBefore.length,after_whole_function_relations:inheritedAfter.length},
    inheritance_before:inheritedBefore,inheritance_after:inheritedAfter,canonical_pair:id(pair),
    execution:{reviewer_runtime:"One new functions.exec V8 independent source-text reader.",author_Python_generator_calls:0,Python_calls:0,old_project_method_calls:0,existing_helper_calls:0,HIA_evaluations:0,compiler_calls:0,native_calls:0,guest_calls:0,candidate_files_written:0,ref_writes:0},
    qualification:{complete_fixed_source_relation:true,generated_projection_only_in_memory:true,actual_author_CLI_success_observed:false,Python_syntax_compilation_performed:false,new_kernel_objects_observed:false,runtime_qualification:false,new_stack_bound_qualification:false}
  };
}