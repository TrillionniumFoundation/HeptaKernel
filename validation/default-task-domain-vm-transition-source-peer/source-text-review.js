// Static source text review only; no HIA execution or repository imports.
// Not a released compiler, native decoder, or formal ownership proof.
const reviewTransitionSourceText = function(raw){
 const err=[],fns={},imports={},exports=raw.match(/^exports\(([^)]*)\)$/m)[1].split(",");
 const params=s=>s? s.split(",").map(p=>{const [name,type]=p.split(":");return{name,type}}):[];
 const words=p=>p.reduce((n,x)=>n+(/buf$/.test(x.type)?2:1),0);
 for(const m of raw.matchAll(/^import (\w+)\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\)$/gm)) imports[m[1]]={params:m[2].split(",").map(type=>({type})),result:m[3],effects:m[4].split(",")};
 for(const m of raw.matchAll(/^fn (\w+)\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\) entry\((\w+)\)\n([\s\S]*?)^end$/gm)){
  const b=m[6],blocks=[];
  const headers=[...b.matchAll(/^block (\w+)\(([^)]*)\)\n/gm)]; for(let j=0;j<headers.length;j++){const q=headers[j],end=j+1<headers.length?headers[j+1].index:b.length;blocks.push({name:q[1],params:params(q[2]),lines:b.slice(q.index+q[0].length,end).trimEnd().split("\n").map(x=>x.trim())});}
  fns[m[1]]={name:m[1],params:params(m[2]),result:m[3],effects:m[4].split(","),entry:m[5],blocks,calls:[],loans:[],definitions:0,consts:0};
 }
 const signatures={...imports,...fns},numeric=t=>/^(u8|u32|u64|usize)$/.test(t),expect=(v,msg)=>{if(!v)err.push(msg)};
 const terminalTargets=[];
 for(const f of Object.values(fns)){
  const bm=Object.fromEntries(f.blocks.map(b=>[b.name,b]));
  expect(!!bm[f.entry],`${f.name}: missing entry`);
  expect(JSON.stringify(bm[f.entry]?.params)===JSON.stringify(f.params),`${f.name}: entry params`);
  const globalDef=new Set();
  for(const b of f.blocks){
   const local=new Map(b.params.map(p=>[p.name,p.type])),known=new Map(),active=new Map(),ended=new Set();
   const context=f.name+"/"+b.name, typed=a=>a.map(x=>local.get(x));
   for(const p of b.params){expect(!globalDef.has(p.name),context+": duplicate parameter "+p.name);globalDef.add(p.name);f.definitions++}
   let terminated=false;
   for(let i=0;i<b.lines.length;i++){
    const l=b.lines[i];
    expect(!terminated,context+": after terminator");
    if(/^(branch |jump |ret\()/.test(l)){
     terminated=true;expect(active.size===0,context+": live loans at terminator");
     if(l.startsWith("ret(")){const a=l.slice(4,-1).split(",");expect(a.length===1&&local.get(a[0])===f.result,context+": return type")}
     else{
      const rest=l.startsWith("branch ")?l.replace(/^branch (\w+) /,(_,cond)=>{expect(local.get(cond)==="bool",context+": branch condition");return""}):l.slice(5);
      const targets=[...rest.matchAll(/(\w+)\(([^)]*)\)/g)];
      expect(targets.length===(l.startsWith("branch ")?2:1),context+": target count");
      for(const t of targets){const tb=bm[t[1]],a=t[2]?t[2].split(","):[];expect(!!tb,context+": missing target "+t[1]);if(tb)expect(a.length===tb.params.length&&a.every((x,j)=>local.get(x)===tb.params[j].type),context+": edge type "+t[1]);terminalTargets.push({fn:f.name,from:b.name,to:t[1]})}
     }
     continue;
    }
    const m=l.match(/^(?:(\w+):(\w+)|(_)) = ([\w.]+)\(([^)]*)\)(?: (.*))?$/);
    if(!m){err.push(context+": unparsed "+l);continue}
    const [,name,type,discard,op,as,meta]=m,a=as?as.split(","):[],ts=typed(a);
    for(const x of a){expect(local.has(x),context+": undefined "+x);expect(!ended.has(x),context+": use after loan.end "+x);if(!op.startsWith("borrow.")&&op!=="loan.end")expect(![...active.values()].some(v=>v.parent===x),context+": parent used with live child "+x);}
    if(name){expect(!globalDef.has(name),context+": duplicate "+name);globalDef.add(name);f.definitions++}
    const same=()=>a.length===2&&numeric(ts[0])&&ts[0]===ts[1]&&type===ts[0];
    if(op==="const"){
     const v=meta.match(/^\{"value":(true|false|[0-9]+)\}$/)?.[1];
     expect(a.length===0&&v!==undefined,context+": const syntax");f.consts++;
     if(v==="true"||v==="false")expect(type==="bool",context+": bool constant type");
     else{expect(numeric(type),context+": integer const type");if(v){const n=BigInt(v),bits=type==="u8"?8:type==="u32"?32:64;expect(n<(1n<<BigInt(bits)),context+": integer range");known.set(name,n)}}
    }else if(op==="call"){
     const callee=meta.match(/^\{"function":"(\w+)"\}$/)?.[1],sig=signatures[callee];expect(!!sig,context+": missing call "+callee);
     if(sig){expect(a.length===sig.params.length&&a.every((_,j)=>ts[j]===sig.params[j].type),context+": call types "+callee);expect(type===sig.result,context+": call return "+callee);expect(sig.effects.every(e=>f.effects.includes(e)),context+": call effects "+callee)}
     f.calls.push(callee);
    }else if(op.startsWith("compare."))expect(a.length===2&&numeric(ts[0])&&ts[0]===ts[1]&&type==="bool",context+": comparison types");
    else if(op.startsWith("bool."))expect(a.length===2&&ts.every(t=>t==="bool")&&type==="bool",context+": boolean types");
    else if(op==="select")expect(a.length===3&&ts[0]==="bool"&&ts[1]===ts[2]&&type===ts[1],context+": select types");
    else if(op==="int.cast"){expect(a.length===1&&numeric(ts[0])&&numeric(type),context+": cast types");if(known.has(a[0]))known.set(name,known.get(a[0]));}
    else if(op.startsWith("int.")||op.startsWith("bit.")){expect(same(),context+": arithmetic types "+op);if(a.every(x=>known.has(x))){const x=known.get(a[0]),y=known.get(a[1]);let z;if(op==="int.add.wrap")z=x+y;if(op==="int.sub.wrap")z=x-y;if(op==="int.mul.wrap")z=x*y;if(z!==undefined)known.set(name,BigInt.asUintN(type==="u8"?8:type==="u32"?32:64,z));}}
    else if(op==="buffer.len")expect(a.length===1&&/^(readbuf|mutbuf)$/.test(ts[0])&&type==="usize",context+": length types");
    else if(op==="buffer.load")expect(a.length===2&&/^(readbuf|mutbuf)$/.test(ts[0])&&ts[1]==="usize"&&type==="u8",context+": load types");
    else if(op==="buffer.store"){expect(a.length===3&&ts[0]==="mutbuf"&&ts[1]==="usize"&&ts[2]==="u8"&&discard==="_",context+": store types");expect(f.effects.includes("write"),context+": store effect")}
    else if(op.startsWith("borrow.")){
      const mut=op==="borrow.mut_range",ranged=op.endsWith("_range");
      expect((mut?ts[0]==="mutbuf":/^(readbuf|mutbuf)$/.test(ts[0]))&&(ranged?a.length===3&&ts[1]==="usize"&&ts[2]==="usize":a.length===1)&&type===(mut?"mutbuf":"readbuf"),context+": loan types");
      const off=ranged?known.get(a[1]):0n,len=ranged?known.get(a[2]):undefined;
      const row={fn:f.name,block:b.name,name,parent:a[0],kind:op,offset:off===undefined?null:off.toString(),bytes:len===undefined?null:len.toString()};
      for(const other of active.values())if(other.parent===a[0]&&(mut||other.kind==="borrow.mut_range")&&off!==undefined&&len!==undefined&&other.offset!==null&&other.bytes!==null){const lo=BigInt(other.offset),hi=lo+BigInt(other.bytes);expect(off+len<=lo||hi<=off,context+": overlapping mutable siblings")}
      active.set(name,row);f.loans.push(row);
    }else if(op==="loan.end"){expect(a.length===1&&active.has(a[0])&&discard==="_",context+": loan end");active.delete(a[0]);ended.add(a[0]);}
    else err.push(context+": unsupported op "+op);
    if(name)local.set(name,type);
   }
   expect(terminated,context+": no terminator");
  }
 }
 const reachable=new Set(),visiting=new Set();
 function visit(n){if(imports[n])return;if(visiting.has(n)){err.push("recursive "+n);return}if(reachable.has(n))return;visiting.add(n);for(const x of fns[n]?.calls||[])visit(x);visiting.delete(n);reachable.add(n)}
 for(const e of exports)visit(e);
 const rows=Object.values(fns);
 return{schema:"heptakernel.transition-peer.text-inventory.v1",scope:"Static JavaScript parsing of source text only; no HIA compilation, interpretation, subject execution, or released compiler/loan proof.",function_count:rows.length,block_count:rows.reduce((n,f)=>n+f.blocks.length,0),calls:rows.reduce((n,f)=>n+f.calls.length,0),external_call_sites:rows.flatMap(f=>f.calls.filter(c=>imports[c]).map(c=>({caller:f.name,callee:c}))),definitions:rows.reduce((n,f)=>n+f.definitions,0),integer_and_boolean_constants:rows.reduce((n,f)=>n+f.consts,0),loans:rows.flatMap(f=>f.loans),reachable_functions:[...reachable].sort(),unreachable_functions:Object.keys(fns).filter(x=>!reachable.has(x)),max_function_register_words:Math.max(...rows.map(f=>words(f.params))),max_block_parameters:Math.max(...rows.flatMap(f=>f.blocks.map(b=>b.params.length))),imports,exports,terminal_edges:terminalTargets,errors:err};
};
