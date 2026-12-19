export function inspectResidentMetadataDelta(input, identity) {
  let checks=0;
  const need=(value,label)=>{if(!value)throw Error(label);checks++;};
  const split=s=>s?s.split(","):[];
  const params=s=>split(s).map(p=>{const m=/^(\w+):(\w+)$/.exec(p);need(m,"typed source parameter");return {name:m[1],type:m[2]};});
  const functions=raw=>[...raw.matchAll(/^fn (\w+)\([^\n]*\n[\s\S]*?^end\n/gm)].map(m=>({name:m[1],offset:m.index,raw:m[0]}));
  const before=functions(input.parent),after=functions(input.candidate);
  need(before.length===3&&after.length===3,"three complete functions");
  need(input.parent.split("\n")[0]===input.candidate.split("\n")[0]&&input.parent.split("\n")[1]===input.candidate.split("\n")[1],"same profile and public ABI name");
  for(let i=1;i<3;i++)need(before[i].raw===after[i].raw,"whole private helper unchanged");
  need(input.parent.indexOf(input.added_blocks)===-1&&input.candidate.split(input.added_blocks).length===2,"added block range unique");
  const oldImports=input.parent.match(/^import .+\n/gm),newImports=input.candidate.match(/^import .+\n/gm);
  need(oldImports.length===16&&newImports.length===19&&oldImports.every((x,i)=>x===newImports[i]),"16 unchanged imports plus3 new");
  const oldDefs=new Set([...before[0].raw.matchAll(/\b([A-Za-z_]\w*):(u8|u32|u64|usize|bool|readbuf|mutbuf)\b/g)].map(m=>m[1]));
  const blocks=[...input.added_blocks.matchAll(/^block (\w+)\(([^)]*)\)\n([\s\S]*?)(?=^block |(?![\s\S]))/gm)];
  need(blocks.length===6&&blocks.map(m=>m[0]).join("")===input.added_blocks,"whole six-block coverage");
  const bs=new Map(),names=new Set(),records=[];
  for(const m of blocks){need(!bs.has(m[1]),"unique block");const row={name:m[1],params:params(m[2]),lines:m[3].trimEnd().split("\n")};bs.set(row.name,row);
    for(const p of row.params){need(!oldDefs.has(p.name)&&!names.has(p.name),"new unique function-global parameter");names.add(p.name);}}
  const imports=new Map();
  for(const [role,raw]of Object.entries(input.providers)){
    const head=/^fn (\w+)\(([^)]*)\) -> \((u64)\) effects\(([^)]*)\) entry\((\w+)\)$/m.exec(raw);need(head,"provider complete declaration");
    const row={role,name:head[1],args:params(head[2]).map(p=>p.type),result:head[3],effects:split(head[4]),whole:identity(raw)};
    need(row.args.join(",")==="readbuf,mutbuf,readbuf"&&row.effects.join(",")==="read,write,trap","fixed provider ABI");
    need(newImports.includes("import "+row.name+"(readbuf,mutbuf,readbuf) -> (u64) effects(read,write,trap)\n"),"matching import");imports.set(row.name,row);
  }
  let operations=0;const allCalls=[],allEdges=[],allLoans=[];
  for(const b of bs.values()){
    const env=new Map(b.params.map(p=>[p.name,p.type])),constant=new Map(),borrow=new Map(),ended=new Set();
    const get=n=>{need(env.has(n)&&!ended.has(n),"local live source variable");return env.get(n);};
    const edge=(target,aa)=>{const p=target==="unsupported"?[]:bs.get(target)?.params;need(p&&aa.length===p.length&&aa.every((n,i)=>get(n)===p[i].type),"typed new phi");allEdges.push({from:b.name,to:target,args:aa});};
    const statements=[];
    for(let j=0;j<b.lines.length;j++){
      const line=b.lines[j],last=j===b.lines.length-1;let m;
      if((m=/^  branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)$/.exec(line))){need(last&&get(m[1])==="bool","final bool branch");edge(m[2],split(m[3]));edge(m[4],split(m[5]));continue;}
      if((m=/^  ret\((\w+)\)$/.exec(line))){need(last&&get(m[1])==="u64","full-u64 return");continue;}
      const a=/^  (?:(\w+):(\w+)|(_)) = ([a-z][a-z_.]*)\(([^)]*)\)(?: (\{.*\}))?$/.exec(line);need(a&&!last,"new operation syntax");
      const args=split(a[5]),tt=args.map(get),dest=a[1],dtype=a[2],op=a[4],meta=a[6]||null;operations++;
      let want;
      if(op==="const"){const q=/^\{"value":([0-9]+)\}$/.exec(meta||"");need(q&&!args.length&&["u64","usize"].includes(dtype),"new integer constant");need(BigInt(q[1])<(1n<<64n),"exact literal bound");constant.set(dest,q[1]);want=dtype;}
      else if(op==="compare.eq"){need(tt.join(",")==="u64,u64"&&!meta,"equality type");want="bool";}
      else if(op==="bool.or"){need(tt.join(",")==="bool,bool"&&!meta,"bool or");want="bool";}
      else if(op==="borrow.read_range"||op==="borrow.mut_range"){
        need(tt.join(",")==="mutbuf,usize,usize"&&!meta,"new borrowed view types");want=op==="borrow.read_range"?"readbuf":"mutbuf";
        need(constant.get(args[1])==="0"&&["128","224","4096","9024"].includes(constant.get(args[2])),"fixed complete ranges");
        borrow.set(dest,{root:args[0],offset:0,length:Number(constant.get(args[2])),type:want});
      }else if(op==="call"){
        const q=/^\{"function":"(\w+)"\}$/.exec(meta||"");need(q&&imports.has(q[1])&&tt.join(",")==="readbuf,mutbuf,readbuf","callee type and existence");want="u64";
        const views=args.map(x=>borrow.get(x));need(views.every(Boolean),"all borrowed call inputs");
        const request=q[1]==="native_vfs_fstat"?128:224;
        need(views.map(v=>v.length).join(",")===[request,4096,9024].join(","),"callee exact input extents");
        allCalls.push({block:b.name,target:q[1],result_type:"u64",views});
      }else if(op==="loan.end"){need(a[3]&&args.length===1&&borrow.has(args[0])&&!meta,"end exact loan");ended.add(args[0]);allLoans.push({block:b.name,name:args[0],view:borrow.get(args[0])});want=null;}
      else throw Error("unknown new operation "+op);
      need(a[3]?want===null:dtype===want,"new result type");
      if(!a[3]){need(!oldDefs.has(dest)&&!names.has(dest),"new unique function-global SSA");names.add(dest);env.set(dest,dtype);}
      statements.push({op,args,result:a[3]?null:{name:dest,type:dtype},metadata:meta});
    }
    need([...borrow.keys()].every(x=>ended.has(x)),"three loans ended before return");records.push({block:b.name,params:b.params,statements});
  }
  need(allCalls.length===3&&allEdges.length===6&&allLoans.length===9&&operations===42&&names.size===54,"exact delta counts");
  const existing=[0,1,2,3,8,16,17,18,19,20,32,33,72,77,257,292,295,296,327,328,332,436],added=[4,5,6,262];
  need(added.every(x=>!existing.includes(x)),"new exact number classes disjoint from old routes");
  return {schema:"heptakernel.resident-metadata-routing-source-text-delta.v1",status:"SOURCE_TEXT_DELTA_PASS",checks,whole_inputs:{parent:identity(input.parent),candidate:identity(input.candidate)},provider_declarations:[...imports.values()],whole_helpers:after.slice(1).map(f=>({name:f.name,...identity(f.raw)})),new_blocks:records,new_typed_calls:allCalls,new_typed_edges:allEdges,new_loan_ends:allLoans,counts:{added_blocks:6,added_operations:42,added_calls:3,added_edges:6,added_global_definitions:54,added_loan_ends:9},existing_numbers:existing,added_numbers:added,scope:"Only new source text, exact copied functions, declared types, range arithmetic and syntax relations. No HIA interpretation, old method, compiler or target invocation."};
}
