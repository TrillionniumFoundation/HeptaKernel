function inspectBitmapPosToOrdSource(source) {
  const req=(x,m)=>{if(!x)throw Error(m);}, name="[A-Za-z_][A-Za-z_0-9]*";
  const params=t=>t?t.split(",").map(x=>{const m=x.match(/^([A-Za-z_][A-Za-z_0-9]*):(u64|usize|u8|bool|readbuf)$/);req(m,"parameter");return [m[1],m[2]];}):[];
  const args=t=>t?t.split(","):[];
  const lines=source.split("\n");req(lines.pop()===""&&source.length<=65536&&lines.length<=1024,"source bounds");
  req(lines[0]==="hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf"&&lines[1]==="exports(native_linux_bitmap_pos_to_ord32_v1,native_linux_bitmap_pos_to_ord64_v1)","exact profile");
  const functions=[];let f=null,b=null;
  for(const line of lines.slice(2)){
    let m=line.match(/^fn ([A-Za-z_][A-Za-z_0-9]*)\(([^)]*)\) -> \(u64\) effects\(read,trap\) entry\(start\)$/);
    if(m){req(!f,"nested function");f={name:m[1],parameters:params(m[2]),blocks:{}};functions.push(f);b=null;continue;}
    if(line==="end"){req(f&&b,"function end");f=b=null;continue;}
    req(f,"line outside function");m=line.match(/^block ([A-Za-z_][A-Za-z_0-9]*)\(([^)]*)\)$/);
    if(m){req(!f.blocks[m[1]],"duplicate block");b={parameters:params(m[2]),instructions:[]};f.blocks[m[1]]=b;continue;}
    req(b&&line.startsWith("  "),"instruction line");b.instructions.push(line.slice(2));
  }
  req(!f&&functions.length===2,"complete functions");const results=[];let allEdges=0;
  for(const fn of functions){
    req(/^native_linux_bitmap_pos_to_ord(?:32|64)_v1$/.test(fn.name),"export");
    req(JSON.stringify(fn.parameters)===JSON.stringify(fn.blocks.start.parameters),"entry parameters");
    req(JSON.stringify(fn.parameters.map(x=>x[1]))===JSON.stringify(["readbuf","u64","u64"]),"four physical entry words");
    req(Object.keys(fn.blocks).length<=40,"block cap");
    const definitions=new Set(),edges=[];let maxTyped=0,maxPhysical=0,maxInstructions=0,IR=0;
    for(const [label,bl]of Object.entries(fn.blocks)){
      const scope=new Map(bl.parameters),physical=bl.parameters.reduce((n,x)=>n+(x[1]==="readbuf"?2:1),0);
      req(scope.size===bl.parameters.length&&scope.size<=16&&physical<=16,"typed/physical block16");
      for(const n of scope.keys()){req(!definitions.has(n),"function-wide parameter SSA");definitions.add(n);}
      req(bl.instructions.length>0&&bl.instructions.length<=16,"IR/block16");
      maxTyped=Math.max(maxTyped,scope.size);maxPhysical=Math.max(maxPhysical,physical);maxInstructions=Math.max(maxInstructions,bl.instructions.length);IR+=bl.instructions.length;
      const edge=(target,raw)=>{req(fn.blocks[target]&&target!=="start","edge target");const a=args(raw);req(a.every(x=>scope.has(x)),"edge values");req(JSON.stringify(a.map(x=>scope.get(x)))===JSON.stringify(fn.blocks[target].parameters.map(x=>x[1])),"complete typed edge");edges.push({from:label,to:target,arguments:a.length,physical:fn.blocks[target].parameters.reduce((n,x)=>n+(x[1]==="readbuf"?2:1),0)});};
      for(let k=0;k<bl.instructions.length;k++){
        const line=bl.instructions[k],last=k===bl.instructions.length-1;
        let m=line.match(new RegExp("^("+name+"):(u64|usize|u8|bool) = ([a-z.]+)\\(([^)]*)\\)(?: (\\{.*\\}))?$"));
        if(m){
          req(!last,"terminal missing");const [,n,t,op,raw,ann]=m,a=args(raw),types=a.map(x=>scope.get(x));req(a.every(x=>scope.has(x))&&!definitions.has(n),"instruction SSA");
          if(op==="const"){const q=ann&&ann.match(/^\{"value":([0-9]+)\}$/);req(a.length===0&&q,"constant");req(BigInt(q[1])<=(t==="bool"?1n:t==="u8"?255n:18446744073709551615n),"literal range");}
          else if(["int.add.wrap","int.sub.wrap","int.mul.wrap"].includes(op))req(!ann&&["u64","usize"].includes(t)&&types.length===2&&types.every(x=>x===t),"arithmetic");
          else if(["int.shl.checked","int.shr.checked","bit.and","bit.or"].includes(op))req(!ann&&t==="u64"&&types.length===2&&types.every(x=>x==="u64"),"integer operator");
          else if(/^compare\.(eq|ne|lt|le|gt|ge)$/.test(op))req(!ann&&t==="bool"&&types.length===2&&types[0]===types[1]&&["u64","usize"].includes(types[0]),"compare");
          else if(op==="buffer.len")req(!ann&&t==="usize"&&JSON.stringify(types)==='["readbuf"]',"length");
          else if(op==="buffer.load")req(!ann&&t==="u8"&&JSON.stringify(types)==='["readbuf","usize"]',"readonly load");
          else if(op==="int.cast")req(ann==='{"mode":"wrap"}'&&types.length===1&&["u64","usize","u8"].includes(types[0])&&["u64","usize","u8"].includes(t),"cast");
          else throw Error("unallowed operator "+op);
          scope.set(n,t);definitions.add(n);continue;
        }
        m=line.match(new RegExp("^branch ("+name+") ("+name+")\\(([^)]*)\\) ("+name+")\\(([^)]*)\\)$"));
        if(m){req(last&&scope.get(m[1])==="bool","branch");edge(m[2],m[3]);edge(m[4],m[5]);continue;}
        m=line.match(new RegExp("^jump ("+name+")\\(([^)]*)\\)$"));if(m){req(last,"jump");edge(m[1],m[2]);continue;}
        m=line.match(new RegExp("^ret\\(("+name+")\\)$"));req(m&&last&&scope.get(m[1])==="u64","return");
      }
    }
    const reached=new Set(),pending=["start"];while(pending.length){const x=pending.pop();if(reached.has(x))continue;reached.add(x);pending.push(...edges.filter(e=>e.from===x).map(e=>e.to));}
    req(reached.size===Object.keys(fn.blocks).length,"complete reachability");
    allEdges+=edges.length;results.push({entry:fn.name,blocks:Object.keys(fn.blocks).length,instructions:IR,maximum_typed_parameters:maxTyped,maximum_physical_parameters:maxPhysical,maximum_block_instructions:maxInstructions,edges,block_costs:Object.fromEntries(Object.entries(fn.blocks).map(([k,v])=>[k,v.instructions.length]))});
  }
  return {source_lines:lines.length,functions:results,counts:{functions:2,blocks:results.reduce((n,x)=>n+x.blocks,0),instructions:results.reduce((n,x)=>n+x.instructions,0)},typed_edges:allEdges,no_stores_or_calls:true,project_executions:0};
}
