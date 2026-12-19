function projectReadyStackCalls(oldText,newText,prior){
 const require=(x,m)=>{if(!x)throw Error(m)};
 const parse=s=>{const rows=[...s.matchAll(/^fn (f[0-9]+)\([^\n]*\n[\s\S]*?^end\n/gm)].map(m=>({name:m[1],raw:m[0],index:m.index}));require(rows.length>0,"functions");for(let i=0;i<rows.length-1;i++)require(rows[i].index+rows[i].raw.length===rows[i+1].index,"complete adjacent definitions");require(rows.at(-1).index+rows.at(-1).raw.length===s.length,"complete last function");return rows;};
 const calls=s=>[...s.matchAll(/\bcall\([^\n]*\) \{"function":"(f[0-9]+)"\}/g)].map(m=>m[1]);
 const old=parse(oldText),next=parse(newText);
 require(old.length===next.length&&oldText.slice(0,old[0].index)===newText.slice(0,next[0].index),"same function count and whole header");
 const expected={f12:"f13",f10:"f13",f31:"f27"},changes=[],unchanged=[];
 const frames=new Map(prior.functions.map(f=>[f.name,f]));
 require(frames.size===old.length+1&&frames.has("export_wrapper_f0"),"all original frames plus wrapper");
 for(let i=0;i<old.length;i++){
  const a=old[i],b=next[i];require(a.name===b.name,"same declaration order");
  const oc=calls(a.raw),nc=calls(b.raw),f=frames.get(a.name);require(f&&JSON.stringify(oc)===JSON.stringify(f.calls.map(c=>c.target_name)),"original complete machine/source call sequence "+a.name);
  if(Object.hasOwn(expected,a.name)){
   const from='{"function":"'+expected[a.name]+'"}',to='{"function":"f38"}';
   require(a.raw.split(from).length===2&&b.raw.split(to).length===2,"one declared target field "+a.name);
   require(a.raw.replace(from,to)===b.raw&&b.raw.replace(to,from)===a.raw,"whole function inverse "+a.name);
   require(oc.length===nc.length,"same call count");const j=oc.findIndex((x,k)=>x!==nc[k]);require(j>=0&&oc.filter((x,k)=>x!==nc[k]).length===1&&nc[j]==="f38","one changed call");
   changes.push({function:a.name,old_target:expected[a.name],new_target:"f38",old_call_instruction_address:f.calls[j].address,old_target_address:f.calls[j].target_address,new_target_address:frames.get("f38").address});
  }else{require(a.raw===b.raw,"whole unmodified function "+a.name);unchanged.push(a.name);}
 }
 require(changes.length===3,"three changes only");
 const oldGraph=new Map(prior.functions.map(f=>[f.name,{weight:f.one_frame_bound_bytes,targets:f.calls.map(c=>c.target_name)}]));
 for(const f of prior.functions)require(f.one_frame_bound_bytes===f.allocation_bytes+16,"original frame allocation relation");
 const newGraph=new Map([...oldGraph].map(([n,v])=>[n,{weight:v.weight,targets:[...v.targets]}]));
 for(const f of next)newGraph.get(f.name).targets=calls(f.raw);
 const bounds=(graph,via=null)=>{const memo=new Map(),visiting=new Set();function walk(n){if(memo.has(n))return memo.get(n);require(!visiting.has(n)&&graph.has(n),"resolved acyclic graph "+n);visiting.add(n);const f=graph.get(n);let best={bytes:0,chain:[]};for(const t of f.targets){const v=walk(t);if(v.bytes>best.bytes)best=v;}const out={bytes:f.weight+best.bytes,chain:[n,...best.chain]};memo.set(n,out);visiting.delete(n);return out;}for(const n of graph.keys())walk(n);return memo;};
 const before=bounds(oldGraph),after=bounds(newGraph);
 for(const f of prior.functions)require(JSON.stringify(before.get(f.name))===JSON.stringify(f.transitive_fixed_frame_bound),"all old bounds reproduced "+f.name);
 const viaMemo=new Map();function via(n){if(viaMemo.has(n))return viaMemo.get(n);let out=null;if(n==="f38")out=after.get(n);else{for(const t of newGraph.get(n).targets){const v=via(t);if(v&&(!out||v.bytes+newGraph.get(n).weight>out.bytes))out={bytes:newGraph.get(n).weight+v.bytes,chain:[n,...v.chain]};}}viaMemo.set(n,out);return out;}
 return {status:"SOURCE_CALL_GRAPH_PROJECTION_ONLY_NEW_OBJECT_NOT_OBSERVED",changed_call_sites:changes,whole_unchanged_source_functions:unchanged,frames_assumed_from_exact_prior_object:frames.size,all_original_transitive_bounds_reproduced:true,projected_export_bound:after.get("export_wrapper_f0"),projected_path_via_new_selector:via("export_wrapper_f0"),projected_per_function:[...after].map(([name,bound])=>({name,...bound,change_bytes:bound.bytes-before.get(name).bytes})),actual_new_object_qualification:false,required_machine_observation:"Complete new object must preserve every byte of the earlier object except the three explicit direct-call relative-displacement fields, including the unchanged ELF layout, all frame allocations, all control-flow instructions and all helper definitions. Otherwise this projection does not establish any new machine bound.",unchanged_conditions:prior.model_conditions};
}