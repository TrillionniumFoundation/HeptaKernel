"use strict";
function checkGenericMulAddDivSource(source) {
  const blocks=[];
  for(const chunk of source.slice(source.indexOf("\nblock ")+1,source.lastIndexOf("\nend\n")).split(/(?=^block )/m)){
    if(!chunk)continue;
    const lines=chunk.trimEnd().split("\n"),m=/^block (\w+)\((.*)\)$/.exec(lines.shift());
    if(!m)throw Error("block header");
    blocks.push({name:m[1],params:m[2]?m[2].split(",").map(p=>p.split(":")):[],lines});
  }
  const names=new Set(),edges=[],operations={},targets=new Map(blocks.map(b=>[b.name,b]));
  let typed=0,branches=0,jumps=0,returns=0;
  function target(expr,env,from){
    const m=/^(\w+)\((.*)\)$/.exec(expr);
    if(!m||!targets.has(m[1]))throw Error("target");
    const args=m[2]?m[2].split(","):[],p=targets.get(m[1]).params;
    if(args.length!==p.length)throw Error("arity");
    args.forEach((a,i)=>{if(env.get(a)!==p[i][1])throw Error("edge type");});
    edges.push([from,m[1]]);
  }
  for(const block of blocks){
    const env=new Map();
    for(const [n,t] of block.params){if(names.has(n))throw Error("duplicate");names.add(n);env.set(n,t);}
    for(let i=0;i<block.lines.length;i++){
      const l=block.lines[i],m=/^  (\w+):(u64|bool) = ([a-z.]+)\(([^)]*)\)(?: (\{.*\}))?$/.exec(l);
      if(m){
        if(i===block.lines.length-1||names.has(m[1]))throw Error("declaration");
        const [,n,t,op,argText,json]=m,args=argText?argText.split(","):[];
        if(args.some(a=>!env.has(a)))throw Error("use-before-def");
        if(op==="const"){
          const val=JSON.parse(json).value;
          if(t!=="u64"||!Number.isSafeInteger(val)||val<0||args.length)throw Error("const");
        }else if(op.startsWith("compare.")){
          if(!["compare.eq","compare.ne","compare.ge","compare.lt"].includes(op)||t!=="bool"||args.length!==2||args.some(a=>env.get(a)!=="u64"))throw Error("compare");
        }else if(!["bit.and","bit.or","int.shr.checked","int.div.checked","int.add.wrap","int.sub.wrap","int.mul.wrap"].includes(op)||t!=="u64"||args.length!==2||args.some(a=>env.get(a)!=="u64"))throw Error("operation");
        env.set(n,t);names.add(n);typed++;operations[op]=(operations[op]||0)+1;continue;
      }
      if(i!==block.lines.length-1)throw Error("early terminator");
      let q;
      if((q=/^  branch (\w+) (\w+\([^)]*\)) (\w+\([^)]*\))$/.exec(l))){
        if(env.get(q[1])!=="bool")throw Error("branch");
        target(q[2],env,block.name);target(q[3],env,block.name);branches++;
      }else if((q=/^  jump (\w+\([^)]*\))$/.exec(l))){target(q[1],env,block.name);jumps++;}
      else if((q=/^  ret\((\w+)\)$/.exec(l))){if(env.get(q[1])!=="u64")throw Error("ret");returns++;}
      else throw Error("line");
    }
  }
  const seen=new Set(["multiply"]);let changed=true;
  while(changed){changed=false;for(const [a,b] of edges)if(seen.has(a)&&!seen.has(b)){seen.add(b);changed=true;}}
  if(seen.size!==blocks.length)throw Error("unreachable");
  if(/\n\nfn /.test(source)||source.includes("call "))throw Error("unexpected function/call");
  return {functions:1,blocks:blocks.length,typed_operations:typed,unique_typed_names:names.size,
    branches,jumps,returns,edges,operation_inventory:operations,all_blocks_reachable:true,
    all_local_uses_defined_before_use:true,edge_argument_types_and_arity_match:true};
}
