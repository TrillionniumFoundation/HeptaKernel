function reviewSavedF10Graph(r) {
  const need=(v,m)=>{if(!v)throw Error(m);};
  const canon=v=>v===null||typeof v!=="object"?JSON.stringify(v):Array.isArray(v)?"["+v.map(canon).join(",")+"]":"{"+Object.keys(v).sort().map(k=>JSON.stringify(k)+":"+canon(v[k])).join(",")+"}";
  const equal=(a,b,m)=>need(canon(a)===canon(b),m);
  const rows=r.instructions, by=new Map(rows.map(x=>[x.text_offset,x])), edges=[], pred={}, targets=[];
  for(const x of rows)pred[x.text_offset]=[];
  const edge=(at,to,kind,call=false)=>{need(by.has(to),"internal target boundary");const e={from:at,to,kind,coverage:"within_full_function",target_decoded_here:true};if(call){e.requires_callee_returns_normally_to_exact_continuation=true;e.callee_contract_adopted=false;}edges.push(e);pred[to].push(at);};
  const signed=bytes=>{let n=0;for(let i=0;i<bytes.length;i++)n+=bytes[i]*2**(8*i);return n>=2**(8*bytes.length-1)?n-2**(8*bytes.length):n;};
  const external=new Map([[27047,["f38",70373,71924,"e839a90000"]],[27404,["f11",18083,20002,"e892dbffff"]],[27530,["f12",22013,25073,"e86eeaffff"]]]);
  const ret=[],calls=[];
  for(const x of rows){const at=x.text_offset,b=x.raw_hex.match(/../g).map(v=>parseInt(v,16)),next=at+b.length,c=x.control;
    if(b[0]===0xe9){need(b.length===5&&x.mnemonic==="jmp"&&c.kind==="direct_jump"&&c.fallthrough===null,"jmp raw kind");const to=next+signed(b.slice(1));need(c.target===to,"rel32 target");edge(at,to,"direct_jump");targets.push({at,target:to});}
    else if(b[0]===0x0f&&b[1]===0x84){need(b.length===6&&x.mnemonic==="je"&&c.kind==="conditional_branch"&&c.fallthrough===next,"conditional kind");const to=next+signed(b.slice(2));need(c.target===to,"signed conditional target");edge(at,to,"conditional_branch");edge(at,next,"fallthrough");targets.push({at,target:to});}
    else if(b[0]===0xe8){const wanted=external.get(at);need(wanted&&b.length===5&&x.raw_hex===wanted[3]&&x.mnemonic==="call"&&c.kind==="direct_call"&&c.fallthrough===next&&c.call_fallthrough_requires_normal_return===true,"fixed CALL");const to=next+signed(b.slice(1));need(c.target===to&&to===wanted[1],"signed CALL target");edges.push({from:at,to,kind:"direct_call",coverage:"external_fixed_callee_entry",target_decoded_here:false,callee:wanted[0],callee_interval:[wanted[1],wanted[2]],callee_contract_adopted:false});edge(at,next,"fallthrough",true);calls.push({callee:wanted[0],callee_contract_adopted:false,normal_continuation:next,offset:at,raw_hex:x.raw_hex,target:to});targets.push({at,target:to});}
    else if(x.raw_hex==="c3"){need(x.mnemonic==="ret"&&c.kind==="return"&&c.fallthrough===null,"return");edges.push({from:at,to:"return_to_caller",kind:"return",coverage:"architectural_return_boundary",target_decoded_here:false,return_address_and_CET_validity_proved:false});ret.push(at);}
    else{need(c.kind==="fallthrough"&&c.fallthrough===next&&c.target===null,"normal continuation");edge(at,next,"fallthrough");}
  }
  for(const v of Object.values(pred))v.sort((a,b)=>a-b);
  equal(edges,r.graph.edges,"complete edge relation");equal(pred,r.graph.predecessors,"all predecessor records");equal(calls,r.graph.calls,"three complete call records");
  equal(ret,[27445,27571,27611],"three returns");equal(r.graph.traps,[],"no direct trap");
  const inside=edges.filter(e=>e.coverage==="within_full_function");
  need(edges.length===409&&inside.length===403&&targets.length===21&&calls.length===3,"graph dimensions");
  const reached=new Set(),work=[25073],adj=new Map();for(const e of inside){if(!adj.has(e.from))adj.set(e.from,[]);adj.get(e.from).push(e.to);}
  while(work.length){const n=work.pop();if(reached.has(n))continue;reached.add(n);work.push(...(adj.get(n)||[]));}need(reached.size===400,"conservative reachability with conditional normal call return");
  const d=r.data_controls,a=d.truncated_instruction_rejections,b=d.restricted_profile_and_boundary_rejections;
  equal(a.map(x=>x.label),rows.map(x=>"final-byte-truncation@"+x.text_offset),"all saved per-row refusals");
  need(a.length===400&&b.length===21&&d.total_rejections===421,"421 saved refusals");
  need(new Set([...a,...b].map(x=>x.label)).size===421&&[...a,...b].every(x=>x.result==="REJECTED"&&typeof x.reason==="string"&&x.reason.length),"saved reasons");
  need(r.graph.machine_calls===3&&r.graph.callee_effects_and_normal_return_are_not_qualified===true&&r.graph.source_value_return_atomic_or_fence_semantics_proved===false&&Object.values(r.scope).every(v=>v===false),"scope retained");
  return {status:"SAVED_F10_COMPLETE_GRAPH_RELATION_PASS",edges:409,internal_edges:403,external_call_edges:3,return_edges:3,conservative_reachable_records:400,recomputed_signed_direct_targets:targets,calls,returns:ret,traps:[],saved_refusal_records:421,author_controls_rerun:false,producer_or_target_calls:0};
}
