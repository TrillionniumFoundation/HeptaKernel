(function reviewPredicatesArityRepair(original, candidate, inverse, compiler, I) {
 "use strict";
 const checks=[];
 function need(ok,label,data){checks.push({label,pass:!!ok,...(data===undefined?{}:{data})});if(!ok)throw Error(label);}
 const id=(s)=>I.identity(s);
 const same=(a,b)=>["bytes","sha256","git_blob","mode"].every(k=>a[k]===b[k]);
 const params=s=>s===""?[]:s.split(",").map(x=>{const m=/^([A-Za-z_][A-Za-z_0-9]*):([A-Za-z_][A-Za-z_0-9]*)$/.exec(x);if(!m)throw Error("bad parameter "+x);return {name:m[1],type:m[2]};});
 const words=ps=>ps.reduce((n,p)=>n+(/^(readbuf|mutbuf)$/.test(p.type)?2:1),0);
 function read(t){
  const heads=[...t.matchAll(/^fn (\w+)\(([^)]*)\) -> \(([^)]*)\) effects\(([^)]*)\) entry\((\w+)\)$/gm)];
  return heads.map((m,i)=>{
   const raw=t.slice(m.index,i+1<heads.length?heads[i+1].index:t.length);
   const bs=[...raw.matchAll(/^block (\w+)\(([^)]*)\)\n([\s\S]*?)(?=^block |^end(?:\n|$))/gm)].map(x=>({name:x[1],params:params(x[2]),instructions:x[3].split("\n").filter(l=>l.trim()!==""),raw:x[0]}));
   return {name:m[1],header:m[0],params:params(m[2]),returns:m[3],effects:m[4],entry:m[5],raw,blocks:bs};
  });
 }
 need(same(id(original),inverse.parent),"complete original HIA identity");
 need(same(id(candidate),inverse.candidate),"complete candidate HIA identity");
 let f=original;
 for(const [i,e] of inverse.edits.entries()){
  need(f.slice(e.position,e.position+e.old.length)===e.old,"forward positioned complete edit "+i);
  need(f.split(e.old).length-1===e.old_count,"forward old uniqueness "+i);
  f=f.slice(0,e.position)+e.new+f.slice(e.position+e.old.length);
  need(f.split(e.new).length-1===e.new_count,"forward new uniqueness "+i);
 }
 need(f===candidate,"whole forward text equals actual candidate");
 for(const [i,e] of [...inverse.edits].reverse().entries()){
  need(f.slice(e.position,e.position+e.new.length)===e.new,"reverse positioned complete edit "+i);
  f=f.slice(0,e.position)+e.old+f.slice(e.position+e.new.length);
 }
 need(f===original,"whole reverse text equals actual parent");
 const old=read(original),neu=read(candidate);
 need(old.length===12&&neu.length===12,"twelve complete functions");
 const census={functions:12,blocks:0,instructions:0,edges:[],function_rows:[],block_rows:[],max_typed:0,max_physical:0,max_edge_typed:0,max_edge_physical:0};
 const suffix=/_((?:mf|s24|o1|o2|o3))$/;
 const removedDefinitions=[
  '  co_mf:u64 = const() {"value":255}','  co_s24:u64 = const() {"value":24}',
  '  co_o1:usize = const() {"value":1}','  co_o2:usize = const() {"value":2}','  co_o3:usize = const() {"value":3}'
 ];
 const localDefinitions=[
  '  wl_o1:usize = const() {"value":1}','  wh_o2:usize = const() {"value":2}',
  '  wh_o3:usize = const() {"value":3}','  wh_s24:u64 = const() {"value":24}','  ac_mf:u64 = const() {"value":255}'
 ];
 const stripEdge=l=>/^\s*(?:branch|jump)\b/.test(l)?l.replace(/(\w+)\(([^()]*)\)/g,(all,n,s)=>n+"("+s.split(",").filter(x=>!suffix.test(x)).join(",")+")"):l;
 const changed=[];
 const cost=[];
 for(let i=0;i<neu.length;i++){
  const a=old[i],b=neu[i];need(a.name===b.name&&a.header===b.header,"unchanged public header "+b.name);
  const isWeight=/^native_linux_bitmap_weight(?:32|64)_v1$/.test(b.name);
  if(!isWeight)need(a.raw===b.raw,"ten unchanged complete bodies "+b.name);
  else{
   changed.push(b.name);
   need(a.blocks.length===13&&b.blocks.length===13,"thirteen unchanged weight block labels "+b.name);
   for(const l of removedDefinitions)need(a.raw.split(l).length-1===1&&!b.raw.includes(l),"single removed original constant "+b.name+"/"+l.split(":")[0].trim());
   for(const l of localDefinitions)need(b.raw.split(l).length-1===1&&!a.raw.includes(l),"single exact local rematerialization "+b.name+"/"+l.split(":")[0].trim());
   for(let j=0;j<a.blocks.length;j++){
    const ab=a.blocks[j],bb=b.blocks[j];
    need(ab.name===bb.name,"same weight block order "+b.name+"/"+bb.name);
    need(JSON.stringify(ab.params.filter(p=>!suffix.test(p.name)))===JSON.stringify(bb.params),"only five invariant parameter suffixes removed "+b.name+"/"+bb.name);
    const ai=ab.instructions.filter(l=>!removedDefinitions.includes(l)).map(stripEdge);
    const bi=bb.instructions.filter(l=>!localDefinitions.includes(l));
    need(JSON.stringify(ai)===JSON.stringify(bi),"all nonconstant operations and normalized terminators identical "+b.name+"/"+bb.name);
   }
   const cr=b.blocks.map((x,j)=>({block:x.name,old_IR:a.blocks[j].instructions.length,new_IR:x.instructions.length,typed:x.params.length,physical:words(x.params)}));
   cost.push({function:b.name,blocks:cr});
  }
  const byName=Object.fromEntries(b.blocks.map(x=>[x.name,x]));
  need(JSON.stringify(b.params)===JSON.stringify(byName[b.entry].params),"entry parameter signature "+b.name);
  const defs=new Set();
  for(const block of b.blocks){
   for(const p of block.params){need(!defs.has(p.name),"function-global unique block parameter "+b.name+"/"+p.name);defs.add(p.name);}
   for(const l of block.instructions){const m=/^\s+(\w+):(\w+) = /.exec(l);if(m){need(!defs.has(m[1]),"function-global unique result "+b.name+"/"+m[1]);defs.add(m[1]);}}
  }
  census.function_rows.push({function:b.name,header_identity:id(b.header+"\n"),old_identity:id(a.raw),new_identity:id(b.raw),unchanged:a.raw===b.raw,definitions:defs.size});
  for(const block of b.blocks){
   const env=Object.fromEntries(block.params.map(x=>[x.name,x.type]));
   need(block.params.length<=16,"compiler typed block cap "+b.name+"/"+block.name);
   need(words(block.params)<=16,"conservative physical block cap "+b.name+"/"+block.name);
   census.block_rows.push({function:b.name,block:block.name,typed:block.params.length,physical:words(block.params),IR:block.instructions.length});
   census.max_typed=Math.max(census.max_typed,block.params.length);census.max_physical=Math.max(census.max_physical,words(block.params));
   census.blocks++;census.instructions+=block.instructions.length;
   for(let j=0;j<block.instructions.length;j++){
    const l=block.instructions[j],m=/^\s+(\w+):(\w+) = ([\w.]+)\(([^)]*)\)(.*)$/.exec(l);
    if(m){for(const use of m[4]?m[4].split(","):[])need(Object.hasOwn(env,use),"block-local definition "+b.name+"/"+block.name+"/"+use);env[m[1]]=m[2];continue;}
    need(j===block.instructions.length-1,"one final block terminator "+b.name+"/"+block.name);
    if(l.trim().startsWith("ret(")){const x=/^\s*ret\((\w+)\)$/.exec(l);need(!!x&&env[x[1]]===b.returns,"return type "+b.name+"/"+block.name);continue;}
    if(l.trim().startsWith("branch ")){const c=/^\s*branch (\w+) /.exec(l);need(!!c&&env[c[1]]==="bool","branch Boolean type "+b.name+"/"+block.name);}
    else need(l.trim().startsWith("jump "),"known static terminator "+b.name+"/"+block.name);
    for(const e of l.matchAll(/(\w+)\(([^()]*)\)/g)){
     const target=byName[e[1]],args=e[2]?e[2].split(","):[];
     need(!!target&&args.length===target.params.length,"edge complete arity "+b.name+"/"+block.name+"/"+e[1]);
     need(args.length<=16,"compiler jump-argument cap "+b.name+"/"+block.name+"/"+e[1]);
     const actual=args.map(x=>({name:x,type:env[x]}));need(actual.every((p,k)=>p.type===target.params[k].type),"edge exact types "+b.name+"/"+block.name+"/"+e[1]);
     need(words(actual)<=16,"conservative physical edge cap "+b.name+"/"+block.name+"/"+e[1]);
     const row={function:b.name,from:block.name,to:e[1],typed:args.length,physical:words(actual)};census.edges.push(row);
     census.max_edge_typed=Math.max(census.max_edge_typed,args.length);census.max_edge_physical=Math.max(census.max_edge_physical,words(actual));
    }
   }
  }
 }
 need(changed.length===2,"only two weight functions changed");
 need(census.blocks===154&&census.instructions===844,"same source blocks and static IR count");
 need(census.edges.length===216,"all 216 typed edges");
 const cf=read(compiler),byCF=Object.fromEntries(cf.map(x=>[x.name,x]));
 const f2=byCF.f2.raw,f3=byCF.f3.raw,f4=byCF.f4.raw,f5=byCF.f5.raw;
 need(f2.includes('  v64:u64 = const() {"value":16}\n  v65:bool = compare.ge(v48,v64)\n  branch v65 b6(v45,v46) b7('),"fixed f2 rejects seventeenth typed parameter before storage");
 need(f2.includes('block b6(v66:readbuf,v67:mutbuf)\n  v80:u64 = const() {"value":7}\n  v81:u64 = call(v67,v80) {"function":"f35"}\n  ret(v81)'),"fixed f2 failure branch");
 need(f3.includes('  v143:u64 = const() {"value":0}\n  v144:u64 = call(v137,v139,v143) {"function":"f2"}'),"fixed f3 uses f2 mode0 for block parameters");
 need(f4.includes('  v54:u64 = const() {"value":16}\n  v55:bool = compare.ge(v40,v54)\n  branch v55 b6(v37,v38) b7('),"fixed f4 rejects seventeenth argument before storage");
 need(f4.includes('block b6(v56:readbuf,v57:mutbuf)\n  v70:u64 = const() {"value":15}\n  v71:u64 = call(v57,v70) {"function":"f35"}\n  ret(v71)'),"fixed f4 failure branch");
 need(f5.includes('  v81:u64 = const() {"value":1}\n  v82:u64 = call(v68,v70,v81) {"function":"f4"}'),"fixed f5 uses f4 mode1 for instruction/jump argument list");
 const allCosts=[];
 for(const cr of cost){
  const costs=Object.fromEntries(cr.blocks.map(x=>[x.block,x.new_IR])),oldCosts=Object.fromEntries(cr.blocks.map(x=>[x.block,x.old_IR]));
  const before=["start","normalize","extent","initialize","constants"].reduce((s,k)=>s+costs[k],0);
  const cycle=["work_low","work_high","popcount","accumulate"].reduce((s,k)=>s+costs[k],0);
  const after=costs.mask_last+costs.finish;
  need(before===43&&cycle===45&&after===3,"exact raw-text instruction cost "+cr.function);
  const oldBefore=["start","normalize","extent","initialize","constants"].reduce((s,k)=>s+oldCosts[k],0),oldCycle=["work_low","work_high","popcount","accumulate"].reduce((s,k)=>s+oldCosts[k],0);
  need(oldBefore===48&&oldCycle===40,"exact original raw-text cost "+cr.function);
  const width=cr.function.includes("weight32")?32n:64n;
  let maxIR=0n,maxBlocks=0n,maxDelta=0n;
  for(let n=1n;n<=32768n;n++){
   const chunks=(n+31n)/32n,extent=((n+width-1n)/width)*(width/8n),read=4n*chunks;
   const total=BigInt(before+after)+BigInt(cycle)*chunks;
   const prior=BigInt(oldBefore+after)+BigInt(oldCycle)*chunks;
   const blocks=7n+4n*chunks;
   if(!(read<=extent&&extent<=4096n&&total<=65536n&&blocks<=8192n&&total-prior===5n*(chunks-1n)))throw Error("integer path bound "+n);
   if(total>maxIR)maxIR=total;if(blocks>maxBlocks)maxBlocks=blocks;if(total-prior>maxDelta)maxDelta=total-prior;
  }
  need(maxIR===46126n&&maxBlocks===4103n&&maxDelta===5115n,"all admitted positive count cost bounds "+cr.function);
  need(costs.start+costs.invalid===6&&costs.start+costs.normalize+costs.return_zero===11&&costs.start+costs.normalize+costs.extent+costs.invalid===20,"cap/zero/extent terminal costs "+cr.function);
  allCosts.push({function:cr.function,before,cycle,once_after:after,nonzero_formula:"46 + 45 * ceil(n / 32)",original_formula:"51 + 40 * ceil(n / 32)",delta_formula:"5 * (ceil(n / 32) - 1)",max_instructions:Number(maxIR),max_blocks:Number(maxBlocks),max_delta:Number(maxDelta),max_read_bytes:4096,positive_counts_checked:32768,refusal_or_zero:{cap:6,zero:11,extent:20}});
 }
 return {checks,census,changed,cost_by_block:cost,costs:allCosts,compiler_functions:Object.fromEntries(["f2","f3","f4","f5"].map(n=>[n,{identity:id(byCF[n].raw),complete_text:byCF[n].raw}])),qualification:"Static source structure and integer formulas only; no HIA interpreter, project, compiler, native or H execution."};
})
