function reviewSavedPrefixData(report, abi, object, H) {
  const need=(b,m)=>{if(!b)throw Error(m);};
  const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
  const hex=b=>Array.from(b,x=>x.toString(16).padStart(2,"0")).join("");
  const oldRows=new Map(abi.sites.flatMap(s=>s.independently_decoded_instructions).map(r=>[r.at,r]));
  need(H.identityData(object).git_blob==="ee8035b0ebab314f02a2bfa7f262f80721dd24bd","whole fixed object");
  const scalar=(v,w)=>BigInt.asUintN(w,BigInt(v)).toString();
  function operand(d,old,isLEA) {
    need(d.kind===old.kind,"operand kind");
    if(d.kind==="register") need(d.parent===old.name&&d.width===old.width&&d.bit_offset===0,"register width/alias");
    else if(d.kind==="memory") {
      need(d.base===old.base&&d.index===old.index&&d.scale===old.scale&&d.displacement===old.displacement,"address fields");
      need(d.address_width===64&&d.rip_relative_target===null&&d.segment==="default","memory profile");
      if(isLEA) need(d.access==="address"&&d.width===null&&old.width===64,"LEA address-only width");
      else need(d.width===old.width,"memory data width");
    } else if(d.kind==="immediate") need(d.operation_width===old.width&&scalar(d.effective_value,old.width)===scalar(old.value,old.width),"lossless effective immediate");
    else throw Error("unsupported comparison kind");
  }
  const sites=[],all=new Set();let totalBytes=0,totalEdges=0,totalBoundary=0,totalTraps=0,operands=0;
  need(report.prefixes.length===3&&same(report.prefixes.map(p=>p.name),["f12","f10","f31"]),"exact selected prefixes");
  for(const p of report.prefixes) {
    const rows=report.instructions.filter(d=>d.prefix===p.name),by=new Map(rows.map(d=>[d.text_offset,d]));
    need(rows.length===p.instructions&&by.size===rows.length,"prefix count and uniqueness");
    const actualID=H.identityData(object.slice(64+p.start,64+p.end));need(["bytes","sha256","git_blob"].every(k=>actualID[k]===p.identity[k]),"whole prefix identity");
    let at=p.start;const edges=[];
    for(const d of rows) {
      need(d.text_offset===at&&d.next_offset===at+d.size&&d.size>0&&d.size<=15,"continuous prefix");
      need(!all.has(at)&&d.raw_hex===hex(object.slice(64+at,64+d.next_offset)),"all raw bytes");all.add(at);
      const b=oldRows.get(at);need(b&&b.hex===d.raw_hex&&b.end===d.next_offset&&b.op===d.mnemonic,"complete prior ABI projection");
      if(b.target!==null) need(d.control.target===b.target&&d.operands.length===1&&d.operands[0].text_offset===b.target,"control target");
      else {
        const expected=d.mnemonic==="push"?[b.src]:[b.dst,b.src].filter(x=>x!==null);
        need(expected.length===d.operands.length,"explicit operands");
        expected.forEach((x,i)=>{operand(d.operands[i],x,d.mnemonic==="lea"&&i===1);operands++;});
      }
      const c=d.control,add=(kind,to)=>edges.push({from:at,kind,to});
      if(c.kind==="fallthrough") {need(c.fallthrough===d.next_offset,"fallthrough next");add("fallthrough",c.fallthrough);}
      else if(c.kind==="conditional_branch"){need(c.fallthrough===d.next_offset,"conditional fallthrough");add("conditional_branch",c.target);add("fallthrough",c.fallthrough);}
      else if(c.kind==="direct_jump")add("direct_jump",c.target);
      else if(c.kind==="trap"){need(c.trap==="#UD","trap kind");add("trap_terminal",c.trap);}
      else if(c.kind==="direct_call"){need(at===p.call&&c.target===70373&&d.next_offset===p.end&&c.call_fallthrough_requires_normal_return,"final CALL boundary");add("direct_call",c.target);add("normal_call_return_continuation",d.next_offset);}
      else throw Error("control kind");
      totalBytes+=d.size;at=d.next_offset;
    }
    need(at===p.end,"complete final byte");
    const g=report.graph.prefixes.find(x=>x.name===p.name);need(g,"graph");
    const key=e=>[e.from,e.kind,e.to].join(":");
    need(same(edges.map(key).sort(),g.edges.map(key).sort()),"all graph edge equations");
    const expectedBoundary=edges.filter(e=>e.kind!=="direct_call"&&e.kind!=="trap_terminal"&&!by.has(e.to));
    need(same(expectedBoundary.map(key).sort(),g.boundary_exits.map(key).sort()),"explicit boundary partition");
    const traps=edges.filter(e=>e.kind==="trap_terminal").map(e=>e.from);
    need(same(traps,g.trap_sites),"trap partition");
    for(const e of g.edges) {
      if(e.coverage==="within_decoded_prefix")need(by.has(e.to)&&e.target_instruction_decoded_here===true,"internal target");
      if(e.coverage==="boundary_exit")need(e.target_instruction_decoded_here===false&&e.to>=p.end&&e.to<p.full_end,"external caller boundary");
    }
    totalEdges+=edges.length;totalBoundary+=expectedBoundary.length;totalTraps+=traps.length;
    sites.push({name:p.name,instructions:rows.length,bytes:p.end-p.start,edges:edges.length,boundary_exits:expectedBoundary.length,UD2:traps.length});
  }
  need(all.size===760&&totalBytes===4675&&totalEdges===781&&totalBoundary===12&&totalTraps===9,"fixed finite totals");
  return {schema:"heptakernel.ready-selector-prefix-root-saved-data-review.v1",status:"COMPLETE_RAW_OPERAND_AND_EDGE_JOIN_PASS",sites,totals:{instructions:all.size,bytes:totalBytes,edges:totalEdges,boundary_exits:totalBoundary,UD2:totalTraps,explicit_noncontrol_operands:operands},comparison:"New decoded records against whole original object and prior saved ABI projection; all graph edge equations and boundary partitions. LEA memory width is an address annotation, not a memory read.",actions:{author_methods:0,decoders:0,compilers:0,targets:0,guests:0},scope:"Saved data relation only; no source-value, branch reachability, physical mapping or runtime theorem."};
}
