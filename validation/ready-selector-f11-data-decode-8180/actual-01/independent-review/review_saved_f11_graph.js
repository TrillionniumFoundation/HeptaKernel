function reviewSavedF11Graph(r) {
  const need=(v,m)=>{if(!v)throw Error(m);};
  const canon=v=>v===null||typeof v!=="object"?JSON.stringify(v):Array.isArray(v)?"["+v.map(canon).join(",")+"]":"{"+Object.keys(v).sort().map(k=>JSON.stringify(k)+":"+canon(v[k])).join(",")+"}";
  const equal=(a,b,m)=>need(canon(a)===canon(b),m);
  const rows=r.instructions, by=new Map(rows.map(x=>[x.text_offset,x])), edges=[], pred={}, targets=[];
  for(const x of rows)pred[x.text_offset]=[];
  const edge=(at,to,kind,normal=false)=>{need(by.has(to),"target boundary");const e={from:at,to,kind,coverage:"within_full_function",target_decoded_here:true};if(normal){e.requires_instruction_normal_completion=true;e.physical_atomicity_or_ordering_proved=false;}edges.push(e);pred[to].push(at);};
  const signed=(bytes)=>{let n=0;for(let i=0;i<bytes.length;i++)n+=bytes[i]*2**(8*i);return n>=2**(8*bytes.length-1)?n-2**(8*bytes.length):n;};
  const ret=[],traps=[];
  for(const x of rows){const at=x.text_offset,b=x.raw_hex.match(/../g).map(v=>parseInt(v,16)),next=at+b.length,c=x.control;
    if(b[0]===0xe9){need(b.length===5&&x.mnemonic==="jmp"&&c.kind==="direct_jump"&&c.fallthrough===null,"jmp raw kind");const to=next+signed(b.slice(1));need(c.target===to,"rel32 target");edge(at,to,"direct_jump");targets.push({at,target:to});}
    else if((b[0]===0x0f&&b[1]===0x84)||b[0]===0x72||b[0]===0x74){const wide=b[0]===0x0f;need(b.length===(wide?6:2)&&x.mnemonic===(b[0]===0x72?"jb":"je")&&c.kind==="conditional_branch"&&c.fallthrough===next,"conditional kind");const to=next+signed(b.slice(wide?2:1));need(c.target===to,"signed conditional target");edge(at,to,"conditional_branch");edge(at,next,"fallthrough");targets.push({at,target:to});}
    else if(x.raw_hex==="0f0b"){need(x.mnemonic==="ud2"&&c.kind==="trap"&&c.trap==="#UD"&&c.fallthrough===null,"trap");edges.push({from:at,to:"#UD",kind:"trap",coverage:"architectural_trap_boundary",target_decoded_here:false});traps.push(at);}
    else if(x.raw_hex==="c3"){need(x.mnemonic==="ret"&&c.kind==="return"&&c.fallthrough===null,"return");edges.push({from:at,to:"return_to_caller",kind:"return",coverage:"architectural_return_boundary",target_decoded_here:false,return_address_and_CET_validity_proved:false});ret.push(at);}
    else{need(c.kind==="fallthrough"&&c.fallthrough===next&&c.target===null,"normal continuation");edge(at,next,"fallthrough",["cmpxchg","mfence"].includes(x.mnemonic));}
  }
  for(const v of Object.values(pred))v.sort((a,b)=>a-b);
  equal(edges,r.graph.edges,"complete 344-edge relation");equal(pred,r.graph.predecessors,"all predecessor records");
  equal(ret,[19921,19961,20001],"three returns");equal(traps,[18940,18996,19062,19094,19691,19723,19795],"seven traps");
  const inside=edges.filter(e=>e.coverage==="within_full_function");
  need(edges.length===344&&inside.length===334&&targets.length===16,"graph dimensions");
  const reached=new Set(),work=[18083],adj=new Map();for(const e of inside){if(!adj.has(e.from))adj.set(e.from,[]);adj.get(e.from).push(e.to);}
  while(work.length){const n=work.pop();if(reached.has(n))continue;reached.add(n);work.push(...(adj.get(n)||[]));}need(reached.size===334,"conservative reachability");
  const shifts=r.graph.checked_shifts;need(shifts.length===6,"six guards");
  for(const g of shifts){need(g.guard_truth_or_trap_unreachability_proved===false,"not semantic shift proof");need(by.get(g.CMP).raw_hex==="4883f940"&&by.get(g.JB).raw_hex==="7202"&&by.get(g.UD2).raw_hex==="0f0b"&&g.shift===g.UD2+2&&by.get(g.shift).mnemonic===g.operation,"guard group raw identity");}
  const d=r.data_controls,a=d.truncated_instruction_rejections,b=d.restricted_profile_and_boundary_rejections;
  equal(a.map(x=>x.label),rows.map(x=>"final-byte-truncation@"+x.text_offset),"all original per-row refusals");
  need(a.length===334&&b.length===18&&d.total_rejections===352,"352 saved controls");
  need(new Set([...a,...b].map(x=>x.label)).size===352&&[...a,...b].every(x=>x.result==="REJECTED"&&typeof x.reason==="string"&&x.reason.length),"saved controls reasons");
  need(r.graph.machine_calls===0&&r.graph.source_value_return_atomic_or_fence_semantics_proved===false&&Object.values(r.scope).every(v=>v===false),"limited interpretation");
  return {status:"SAVED_F11_COMPLETE_GRAPH_RELATION_PASS",edges:344,internal_edges:334,conservative_reachable_records:334,recomputed_signed_direct_targets:targets,returns:ret,traps,six_guard_groups:shifts,saved_control_records:352,author_controls_rerun:false,producer_or_target_calls:0};
}
