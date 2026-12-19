function inspectRollingSavedText(input, id) {
  const need=(v,label)=>{if(!v)throw new Error(label);};
  const canon=x=>Array.isArray(x)?x.map(canon):x&&typeof x==="object"?Object.fromEntries(Object.keys(x).sort().map(k=>[k,canon(x[k])])):x;
  const eq=(a,b)=>JSON.stringify(canon(a))===JSON.stringify(canon(b));
  const out={schema:"heptakernel.rolling-static-independent-text-relations.v1",subject_calls:0};
  function split(raw) {
    const start=raw.indexOf("\nfn ")+1;need(start>0,"function start");
    const f=[...raw.matchAll(/^fn ([A-Za-z_][A-Za-z_0-9]*)\([^\n]*\n[\s\S]*?^end\n/gm)].map(m=>({name:m[1],raw:m[0],offset:m.index}));
    need(raw.slice(start)===f.map(x=>x.raw).join(""),"full text coverage");
    return {header:raw.slice(0,start),f};
  }
  const c=split(input.candidate),p=split(input.parent),o=split(input.original_provider);
  need(c.header===p.header&&eq(c.f.map(x=>x.name),p.f.map(x=>x.name)),"source header/order");
  const d=JSON.parse(input.derivation),changed=["clock_admit","f10","clock_interrupt","clock_record"];
  need(c.f.length===28&&eq(d.complete_function_replacements.map(x=>x.name),changed),"function inventory");
  const matched=p.f.map((x,i)=>({name:x.name,before_offset:x.offset,after_offset:c.f[i].offset,before:id(x.raw),after:id(c.f[i].raw),same_bytes:x.raw===c.f[i].raw}));
  need(eq(matched.filter(x=>!x.same_bytes).map(x=>x.name),changed),"exact four changed functions");
  out.complete_function_relations=matched;out.unchanged_functions=matched.filter(x=>x.same_bytes).length;
  let edits=0;
  out.ordered_edits=d.complete_function_replacements.map(row=>{
    const before=p.f.find(x=>x.name===row.name).raw, after=c.f.find(x=>x.name===row.name).raw;
    need(before===row.old&&after===row.new,"full saved replacement text");
    let s=before;let offsets=[];
    if(row.name==="f10"){
      offsets=[...s.matchAll(/_quota\b/g)].map(x=>x.index);
      need(offsets.length===16&&eq(offsets,row.quota_to_capacity.occurrence_offsets),"all16 rename offsets");
      for(const at of offsets.slice().reverse())s=s.slice(0,at)+"_capacity"+s.slice(at+6);
    }
    const normalized=s;
    for(const e of row.edits){need(s.slice(e.offset_at_step,e.offset_at_step+e.old.length)===e.old,"exact edit");s=s.slice(0,e.offset_at_step)+e.new+s.slice(e.offset_at_step+e.old.length);}
    need(s===after,"whole edit forward");
    for(const e of row.edits.slice().reverse()){need(s.slice(e.offset_at_step,e.offset_at_step+e.new.length)===e.new,"exact inverse");s=s.slice(0,e.offset_at_step)+e.old+s.slice(e.offset_at_step+e.new.length);}
    need(s===normalized,"inverse to normalized");
    if(offsets.length)for(const at of offsets.map((x,i)=>x+3*i).reverse()){need(s.slice(at,at+9)==="_capacity","inverse rename");s=s.slice(0,at)+"_quota"+s.slice(at+9);}
    need(s===before,"whole inverse source");
    edits+=row.edits.length;
    return {name:row.name,edits:row.edits.length,rename_offsets:offsets,forward_inverse_equal:true};
  });
  need(edits===26,"26 edits");out.total_ordered_edits=edits;
  const rebuilt=p.header+p.f.map(x=>d.complete_function_replacements.find(r=>r.name===x.name)?.new??x.raw).join("");
  need(rebuilt===input.candidate,"whole module rebuilt");out.full_module_forward_equal=true;
  let prefix=input.original_provider.replace("exports(f7,f10,f11,f12,f13,f14)\n","exports(f7,f10,f11,f12,f13,f14,f15)\n").replaceAll('"function":"clock_arm"','"function":"clock_retry_arm"');
  need((input.original_provider.match(/"function":"clock_arm"/g)||[]).length===2&&input.parent.startsWith(prefix),"provider complete prefix");
  need(prefix.length===d.parent_chain.prefix_in_parent_bytes,"provider saved length");
  need(eq(p.f.filter(x=>x.offset>=prefix.length).map(x=>x.name),["f15","clock_retry_arm"]),"parent appendages");
  out.original_provider_prefix={bytes:prefix.length,identity:id(prefix),whole_prefix_equal:true,appended:["f15","clock_retry_arm"]};
  const calls=[];
  const params=s=>s===""?[]:s.split(",").map(x=>x.split(":"));
  const decl=new Map(c.f.map(x=>{const m=/^fn (\w+)\(([^()]*)\) -> \((\w+)\) effects\(([^()]*)\)/.exec(x.raw);need(m,"declaration");return[x.name,{params:params(m[2]),result:m[3],effects:m[4].split(",")}];}));
  for(const f of c.f)for(const q of f.raw.matchAll(/^  (\w+):(\w+) = call\(([^()]*)\) \{"function":"(\w+)"\}$/gm)){
    const target=decl.get(q[4]);need(target,"declared callee");
    need(q[2]===target.result&&target.effects.every(e=>decl.get(f.name).effects.includes(e)),"call result/effects");
    calls.push({caller:f.name,offset_in_function:q.index,target:q[4],args:q[3]===""?[]:q[3].split(","),result_type:q[2],callee_effects:target.effects,caller_effects_contain_callee:true});
  }
  need(calls.length===189&&eq(calls,d.declared_call_relations),"all189 saved call rows");
  out.complete_calls=calls;
  const phi=[];let blocks=0;
  for(const f of c.f.filter(x=>changed.includes(x.name))){
    const bs=new Map([...f.raw.matchAll(/^block (\w+)\(([^()]*)\)$/gm)].map(x=>[x[1],params(x[2])]));
    blocks+=bs.size;
    for(const q of f.raw.matchAll(/^  (?:branch|jump) [^\n]*$/gm)){
      const line=q[0];const edges=[...line.matchAll(/\b(\w+)\(([^()]*)\)/g)];
      for(const e of edges){const types=bs.get(e[1]);need(types,"known target");phi.push({function:f.name,source_line:line,target:e[1],args:e[2]===""?[]:e[2].split(","),expected_types:types.map(v=>v[1])});}
    }
  }
  need(phi.length===35&&blocks===26&&eq(phi,d.changed_function_phi_relations),"all35 changed phi rows");
  out.changed_function_blocks=blocks;out.complete_changed_phi=phi;
  for(const x of matched){const row=d.full_function_table.find(r=>r.name===x.name);need(row&&row.old_offset===x.before_offset&&row.new_offset===x.after_offset&&row.old.bytes===x.before.bytes&&row.old.sha256===x.before.sha256&&row.new.bytes===x.after.bytes&&row.new.sha256===x.after.sha256&&row.unchanged===x.same_bytes,"function saved table");}
  const abi=JSON.parse(input.abi),inv=JSON.parse(input.invariants),con=JSON.parse(input.consumers),si=JSON.parse(input.source_inputs);
  const cid=id(input.candidate);for(const v of [abi.source,inv.source,con.candidate,si.inputs.find(x=>x.role==="candidate")])need(v.bytes===cid.bytes&&v.sha256===cid.sha256&&v.git_blob===cid.git_blob,"candidate contract identity");
  need(eq(abi.header_fields.map(x=>[x.offset,x.bytes]),Array.from({length:14},(_,i)=>[8*i,8]).concat([[112,16]])),"complete saved ABI header");
  need(abi.header_fields[13].name==="epoch_limit"&&abi.header_fields[4].name==="record_capacity","saved meanings");
  need(eq(abi.observable_deadline.examples,[{origin:"0",required_delta:"649",minimum_limit:"650"},{origin:"0",required_delta:"1215",minimum_limit:"1216"}]),"deadline schema");
  need(inv.call_and_effect_scope.declared_direct_calls===189&&inv.call_and_effect_scope.changed_function_phi_edges===35,"saved source counts");
  need(eq(con.actual_existing_chain[1].current_arguments,["state=0x520000","quota=512"])&&con.actual_existing_chain[1].third_argument_supplied===false,"existing ABI mismatch retained");
  out.metadata_shape_checked={candidate_trios:4,header_rows:abi.header_fields.length,deadline_rows:abi.observable_deadline.examples.length,old_consumer_arity_adapted:false,whole_repository_consumer_scan_repeated:false};
  out.whole_input_identities=Object.fromEntries(Object.entries(input).map(([role,raw])=>[role,id(raw)]));
  out.scope={new_checker_imports:0,new_checker_calls:0,old_project_calls:0,HIA_interpretations:0,compiler:0,device:0,target:0,syntax_checks:0};
  return out;
}