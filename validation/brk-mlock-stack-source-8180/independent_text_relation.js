// Independent fixed-source text comparison only. Does not execute, interpret, compile or validate HIA.
// Call with the exact predecessor7d84 and candidate33cff bytes decoded as ASCII.
function reviewTextRelation(oldSource,newSource) {
  const need=(ok,msg)=>{if(!ok)throw Error(msg);};
  const extract=raw=>[...raw.matchAll(/^fn (\w+)\([^\n]*\n[\s\S]*?^end\n/gm)].map(m=>({name:m[1],raw:m[0],start:m.index,end:m.index+m[0].length}));
  const field=s=>s?s.split(",").map(v=>{const z=v.split(":");need(z.length===2,"typed field");return {name:z[0],type:z[1]};}):[];
  const term=s=>{
    let m=s.match(/^  ret\((\w+)\)$/);if(m)return {kind:"ret",value:m[1],edges:[]};
    m=s.match(/^  jump (\w+)\(([^)]*)\)$/);if(m)return {kind:"jump",edges:[{name:m[1],args:m[2]?m[2].split(","):[]}]};
    m=s.match(/^  branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)$/);
    need(m,"term syntax");return {kind:"branch",value:m[1],edges:[{name:m[2],args:m[3]?m[3].split(","):[]},{name:m[4],args:m[5]?m[5].split(","):[]}]};
  };
  const emitTerm=t=>t.kind==="ret"?"  ret("+t.value+")":t.kind==="jump"?"  jump "+t.edges[0].name+"("+t.edges[0].args.join(",")+")":"  branch "+t.value+" "+t.edges.map(e=>e.name+"("+e.args.join(",")+")").join(" ");
  const blocks=raw=>{const lines=raw.split("\n");need(lines.at(-1)===""&&lines.at(-2)==="end","fn suffix");const out=[];for(const line of lines.slice(1,-2)){let m=line.match(/^block (\w+)\(([^)]*)\)$/);if(m)out.push({name:m[1],header:line,params:field(m[2]),lines:[]});else{need(out.length,"missing block");out.at(-1).lines.push(line);}}for(const b of out){b.terminator=b.lines.at(-1);b.term=term(b.terminator);need(emitTerm(b.term)===b.terminator,"canonical original term");b.body=b.lines.slice(0,-1);}return out;};
  const oldFns=extract(oldSource),newFns=extract(newSource),oldMap=Object.fromEntries(oldFns.map(x=>[x.name,x.raw])),newMap=Object.fromEntries(newFns.map(x=>[x.name,x.raw]));
  const target="native_disk_init_brk_mlock_syscall";
  need(oldFns.length===92&&newFns.length===115,"counts");
  need(oldSource.slice(0,oldFns[0].start)===newSource.slice(0,newFns[0].start),"module ABI header");
  const same=oldFns.filter(x=>x.name!==target);
  need(same.every(x=>newMap[x.name]===x.raw),"old body changed");
  const added=newFns.filter(x=>!(x.name in oldMap));
  need(added.length===23&&added.every(x=>/^bms_/.test(x.name)),"added helpers");
  const oldBlocks=blocks(oldMap[target]),newBlocks=blocks(newMap[target]);
  need(oldBlocks.length===45&&JSON.stringify(oldBlocks.map(x=>x.name))===JSON.stringify(newBlocks.map(x=>x.name)),"same block order");
  const ob=Object.fromEntries(oldBlocks.map(x=>[x.name,x])),nb=Object.fromEntries(newBlocks.map(x=>[x.name,x]));
  const helper=Object.fromEntries(added.map(x=>{const bs=blocks(x.raw);need(bs.length===1,"single-block helper");return [x.name,bs[0]];}));
  const live={};for(const b of oldBlocks){const uses=new Set([...b.body.join("\n").matchAll(/\b[A-Za-z_]\w*\b/g)].map(m=>m[0]));if(b.term.value)uses.add(b.term.value);live[b.name]=new Set(b.params.filter(p=>uses.has(p.name)).map(p=>p.name));}
  let iterations=0,changed=true;while(changed){changed=false;iterations++;for(const b of oldBlocks)for(const edge of b.term.edges){const targetBlock=ob[edge.name];need(targetBlock&&targetBlock.params.length===edge.args.length,"old edge target");for(let i=0;i<edge.args.length;i++)if(live[edge.name].has(targetBlock.params[i].name)&&b.params.some(p=>p.name===edge.args[i])&&!live[b.name].has(edge.args[i])){live[b.name].add(edge.args[i]);changed=true;}}}
  const dead=[],edgeChanges=[],inverseBlocks=[],helperUses={},helperChecks=[];
  for(const b of oldBlocks){
    const n=nb[b.name],kept=b.params.filter(p=>live[b.name].has(p.name));
    need(JSON.stringify(kept)===JSON.stringify(n.params),"parameter projection "+b.name);
    for(let i=0;i<b.params.length;i++)if(!live[b.name].has(b.params[i].name))dead.push({block:b.name,index:i,...b.params[i]});
    const projected=JSON.parse(JSON.stringify(b.term));for(const e of projected.edges)e.args=e.args.filter((_,i)=>live[e.name].has(ob[e.name].params[i].name));
    need(emitTerm(projected)===n.terminator,"projected term "+b.name);
    if(n.terminator!==b.terminator)edgeChanges.push(b.name);
    const expanded=[];
    for(const line of n.body){
      const m=line.match(/^  (\w+):(\w+) = call\(([^)]*)\) \{"function":"(bms_\w+)"\}$/);
      if(!m){expanded.push(line);continue;}
      const h=helper[m[4]];need(h,"helper reference");const args=m[3]?m[3].split(","):[];
      need(JSON.stringify(args)===JSON.stringify(h.params.map(p=>p.name)),"identity parameter substitution");
      need(h.term.kind==="ret"&&h.term.value===m[1],"result identity");
      const fnhead=newMap[m[4]].split("\n")[0].match(/^fn \w+\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\) entry\(start\)$/);
      need(fnhead&&JSON.stringify(field(fnhead[1]))===JSON.stringify(h.params)&&fnhead[2]===m[2],"helper signature");
      expanded.push(...h.body);helperUses[m[4]]=(helperUses[m[4]]||0)+1;
      helperChecks.push({name:m[4],block:b.name,parameters:h.params,return_name:m[1],result:m[2],instruction_lines:h.body.length,word_count:h.params.reduce((a,p)=>a+(["readbuf","mutbuf"].includes(p.type)?2:1),0),borrow_statements:h.body.filter(x=>/= borrow\./.test(x)).length,loan_ends:h.body.filter(x=>/= loan.end/.test(x)).length});
    }
    need(expanded.join("\n")===b.body.join("\n"),"expanded body mismatch "+b.name);
    inverseBlocks.push(b.header+"\n"+expanded.join("\n")+(expanded.length?"\n":"")+b.terminator+"\n");
  }
  need(dead.length===51&&added.every(x=>helperUses[x.name]===1),"dead and helper count");
  const reconstructed=oldMap[target].split("\n")[0]+"\n"+inverseBlocks.join("")+"end\n";
  need(reconstructed===oldMap[target],"whole inverse");
  const addedBodies=added.map(x=>x.raw).join("");
  return {old_functions:92,new_functions:115,old_bodies_unchanged:same.length,imports:11,module_header_exact:true,blocks:45,dead_parameters:dead,liveness_iterations:iterations,projected_terminator_blocks:edgeChanges,helpers:helperChecks,complete_entry_inverse_exact:true,old_entry_bytes:oldMap[target].length,candidate_entry_bytes:newMap[target].length,borrow_count_old:(oldMap[target].match(/= borrow\./g)||[]).length,borrow_count_new:(newMap[target].concat(addedBodies).match(/= borrow\./g)||[]).length,loan_end_count_old:(oldMap[target].match(/= loan\.end/g)||[]).length,loan_end_count_new:(newMap[target].concat(addedBodies).match(/= loan\.end/g)||[]).length,source_logic_executed:false};
}
