function checkReplaceMutationText(source){
 const need=(c,m)=>{if(!c)throw Error(m);},out=[],lines=source.split("\n");need(lines.pop()==="","LF");
 const E=["native_linux_bitmap_replace32_v1","native_linux_bitmap_replace64_v1"],P=s=>s?s.split(",").map(v=>{const m=/^(\w+):(mutbuf|u64|usize|u8|bool)$/.exec(v);need(m,"parameter");return[m[1],m[2]];}):[];
 need(lines[0]==="hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf"&&lines[1]==="exports("+E.join(",")+")","profile");
 let f,b;for(const line of lines.slice(2)){let m=/^fn (\w+)\((.*)\) -> \(u64\) effects\(read,write,trap\) entry\(start\)$/.exec(line);if(m){need(!f,"fn");f={name:m[1],params:P(m[2]),blocks:[]};out.push(f);continue;}if(line==="end"){need(f&&b,"end");f=b=null;continue;}m=/^block (\w+)\((.*)\)$/.exec(line);if(m){need(f,"block");b={name:m[1],params:P(m[2]),code:[]};f.blocks.push(b);continue;}need(b&&line.startsWith("  "),"line");b.code.push(line.slice(2));}
 need(!f&&out.map(x=>x.name).join()===E.join(),"complete exports");let checks=0;
 const results=out.map((f,idx)=>{const W=idx?8:4,T=Object.fromEntries(f.blocks.map(b=>[b.name,b])),seen=new Set(),edges=[];need(f.blocks.length<=40&&Object.keys(T).length===f.blocks.length,"blocks");need(JSON.stringify(f.params)===JSON.stringify(T.start.params)&&f.params.map(x=>x[1]).join()==="mutbuf,u64,u64,u64","ABI");
 for(const b of f.blocks){need(b.params.length<=16&&b.params.reduce((a,[,t])=>a+(t==="mutbuf"?2:1),0)<=16,"16 caps");need(b.code.length>0&&b.code.length<=16,"IR cap");const s=Object.fromEntries(b.params);for(const[n]of b.params){need(!seen.has(n),"unique param");seen.add(n);}
 const edge=(t,as)=>{const a=as?as.split(","):[];need(t!=="start"&&T[t]&&a.length===T[t].params.length&&a.every((x,j)=>s[x]===T[t].params[j][1]),"typed edge");edges.push([b.name,t]);checks++;};
 b.code.forEach((line,i)=>{const last=i===b.code.length-1;let m=/^(\w+):(u64|usize|u8|bool) = ([a-z.]+)\(([^)]*)\)(?: (\{.*\}))?$/.exec(line);if(m){const[,n,t,op,as,an]=m,a=as?as.split(","):[],ts=a.map(x=>s[x]);need(!last&&!seen.has(n)&&ts.every(Boolean),"SSA");let ok=false;
 if(op==="const"){need(!a.length&&/^\{"value":[0-9]+\}$/.test(an),"constant");const v=BigInt(an.slice(9,-1));ok=v<=(t==="u8"?255n:t==="bool"?1n:(1n<<64n)-1n);}
 else if(op==="buffer.len")ok=t==="usize"&&ts.join()==="mutbuf"&&!an;
 else if(op==="buffer.load")ok=t==="u8"&&ts.join()==="mutbuf,usize"&&!an;
 else if(op==="bit.not")ok=["u8","u64"].includes(t)&&ts.join()===t&&!an;
 else if(["bit.and","bit.or"].includes(op))ok=["u8","u64"].includes(t)&&ts.join()===t+","+t&&!an;
 else if(op==="int.cast")ok=["u8","u64","usize"].includes(t)&&ts.length===1&&["u8","u64","usize"].includes(ts[0])&&an==='{"mode":"wrap"}';
 else if(["int.add.wrap","int.sub.wrap","int.mul.wrap"].includes(op))ok=["u64","usize"].includes(t)&&ts.join()===t+","+t&&!an;
 else if(op==="int.shr.checked")ok=t==="u64"&&ts.join()==="u64,u64"&&!an;
 else if(["compare.eq","compare.ne","compare.le","compare.lt"].includes(op))ok=t==="bool"&&ts.length===2&&ts[0]===ts[1]&&["u64","usize"].includes(ts[0])&&!an;
 need(ok,"opcode types "+op);s[n]=t;seen.add(n);checks++;return;}
 m=/^_ = buffer.store\(([^)]*)\)$/.exec(line);if(m){need(!last&&b.name.startsWith("write")&&m[1].split(",").map(x=>s[x]).join()==="mutbuf,usize,u8","store");checks++;return;}
 m=/^jump (\w+)\(([^)]*)\)$/.exec(line);if(m){need(last,"jump");edge(m[1],m[2]);return;}
 m=/^branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)$/.exec(line);if(m){need(last&&s[m[1]]==="bool","branch");edge(m[2],m[3]);edge(m[4],m[5]);return;}
 m=/^ret\((\w+)\)$/.exec(line);need(last&&m&&s[m[1]]==="u64","ret");checks++;
 });}
 const reached=new Set(),q=["start"];while(q.length){const x=q.pop();if(reached.has(x))continue;reached.add(x);for(const[a,z]of edges)if(a===x)q.push(z);}need(reached.size===f.blocks.length,"reachable");
 const reads=Array.from({length:W},(_,i)=>T["read"+i]),writes=f.blocks.filter(b=>b.name.startsWith("write"));
 reads.forEach((b,i)=>need(b.code.length===11&&b.code.filter(x=>x.includes("buffer.load(")).length===3&&b.params.filter(([,t])=>t==="u8").length===i&&b.code.at(-1).startsWith("jump "+(i+1===W?"write0":"read"+(i+1))+"("),"whole-word read barrier"));
 need(writes.reduce((a,b)=>a+b.code.filter(x=>x.startsWith("_ = buffer.store(")).length,0)===W,"whole-word stores");
 const fixed=f.blocks.filter(b=>!b.name.startsWith("read")&&!b.name.startsWith("write")&&b.name!=="invalid"),F=fixed.reduce((a,b)=>a+b.code.length,0),C=reads.concat(writes).reduce((a,b)=>a+b.code.length,0);
 need(F===57&&fixed.length===15&&C===(W===4?54:107),"exact costs");
 return{entry:f.name,word_bits:W*8,blocks:f.blocks.length,instructions:f.blocks.reduce((a,b)=>a+b.code.length,0),edges:edges.length,max_typed:Math.max(...f.blocks.map(b=>b.params.length)),max_physical:Math.max(...f.blocks.map(b=>b.params.reduce((a,[,t])=>a+(t==="mutbuf"?2:1),0))),max_block_instructions:Math.max(...f.blocks.map(b=>b.code.length)),fixed_instructions:F,word_instructions:C,fixed_blocks:15,word_blocks:reads.length+writes.length,max_instructions:F+C*4096/W,max_blocks:15+(reads.length+writes.length)*4096/W,block_costs:Object.fromEntries(f.blocks.map(b=>[b.name,b.code.length]))};
 });
 return{schema:"heptakernel.bitmap-replace.static-shape-cost.v1",checks,functions:results,project_execution:0,HIA_VM_execution:0,compiler_execution:0};
}