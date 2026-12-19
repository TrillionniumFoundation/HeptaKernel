function inspectFixedHeadroomText(raw,newNames){
  const need=(v,m)=>{if(!v)throw Error(m);};
  const params=s=>s===""?[]:s.split(",").map(x=>{const m=/^([A-Za-z_]\w*):([A-Za-z_]\w*)$/.exec(x);need(m,"parameter "+x);return {name:m[1],type:m[2]};});
  const args=s=>s===""?[]:s.split(",");
  const header=/^fn ([A-Za-z_]\w*)\(([^)]*)\) -> \(([^)]*)\) effects\(([^)]*)\) entry\(([^)]*)\)$/gm;
  const matches=Array.from(raw.matchAll(header));need(matches.length===29,"function count");
  const all=new Map();const order=[];
  for(let i=0;i<matches.length;i++){const m=matches[i];need(!all.has(m[1]),"duplicate function");
    const f={name:m[1],parameters:params(m[2]),result:m[3],effects:m[4].split(",").filter(Boolean),entry:m[5],offset:m.index,body:raw.slice(m.index,i+1<matches.length?matches[i+1].index:raw.length)};
    const bm=Array.from(f.body.matchAll(/^block ([A-Za-z_]\w*)\(([^)]*)\)$/gm));f.blocks=new Map();
    for(let j=0;j<bm.length;j++){const b=bm[j];need(!f.blocks.has(b[1]),"duplicate block");let lines=f.body.slice(b.index+b[0].length+1,j+1<bm.length?bm[j+1].index:f.body.length).split("\n");if(j+1===bm.length){need(lines[lines.length-2]==="end","function end");lines=lines.slice(0,-2);}else if(lines[lines.length-1]==="")lines.pop();f.blocks.set(b[1],{name:b[1],parameters:params(b[2]),lines});}
    need(f.blocks.has(f.entry),"entry missing");need(JSON.stringify(f.parameters)===JSON.stringify(f.blocks.get(f.entry).parameters),"entry signature");all.set(f.name,f);order.push(f.name);
  }
  const summaries=[],calls=[],edges=[],newOperationTypes=[];let totalPhiArguments=0;
  for(const name of order){const f=all.get(name),definitions=new Map(),localNew=newNames.includes(name);
    let operations=0,fnCalls=0,fnEdges=0,phi=0;
    for(const b of f.blocks.values())for(const p of b.parameters){need(!definitions.has(p.name),name+" duplicate SSA parameter "+p.name);definitions.set(p.name,p.type);}
    for(const b of f.blocks.values())for(const line of b.lines){const a=/^  ([A-Za-z_]\w*):([A-Za-z_]\w*) = /.exec(line);if(a){need(!definitions.has(a[1]),name+" duplicate SSA assignment "+a[1]);definitions.set(a[1],a[2]);}}
    const transfer=(b,target,values,env)=>{const d=f.blocks.get(target);need(d&&d.parameters.length===values.length,name+" edge arity "+target);values.forEach((v,j)=>need(env.get(v)===d.parameters[j].type,name+" edge type "+v));edges.push({function:name,from:b.name,to:target,arguments:values,types:d.parameters.map(p=>p.type)});fnEdges++;phi+=values.length;};
    for(const b of f.blocks.values()){const env=new Map(b.parameters.map(p=>[p.name,p.type]));let terminal=false;
      for(let j=0;j<b.lines.length;j++){const line=b.lines[j];need(!terminal,name+" after terminator");const a=/^  (?:(\w+):(\w+)|(_)) = ([\w.]+)\(([^)]*)\)(?: (\{.*\}))?$/.exec(line);
        if(a){const dst=a[1]||"_",type=a[2]||null,op=a[4],values=args(a[5]),types=values.map(v=>{need(env.has(v),name+" use-before-definition "+v);return env.get(v);});operations++;
          if(op==="call"){const target=/^\{"function":"(\w+)"\}$/.exec(a[6]||"");need(target,"call annotation");const cf=all.get(target[1]);need(cf&&cf.parameters.length===types.length,"call arity");types.forEach((t,k)=>need(t===cf.parameters[k].type,name+" call type"));need(type===cf.result,"call return type");for(const e of cf.effects)need(f.effects.includes(e),name+" missing effect "+e);calls.push({caller:name,block:b.name,callee:cf.name,arguments:values,argument_types:types,result:type,callee_effects:cf.effects});fnCalls++;}
          if(localNew){const ints=["u8","u16","u32","u64","usize"],same=()=>types.every(t=>t===type);
            if(op==="const"){need(values.length===0&&type!==null,"const signature");const c=/^\{"value":(true|false|[0-9]+)\}$/.exec(a[6]||"");need(c,"const annotation");if(type==="bool")need(c[1]==="true"||c[1]==="false","bool const");else{need(ints.includes(type)&&/^[0-9]+$/.test(c[1]),"integer const");const bits=type==="usize"?64:Number(type.slice(1));need(BigInt(c[1])<(1n<<BigInt(bits)),"const range");}}
            else if(op==="buffer.len")need(types.length===1&&["readbuf","mutbuf"].includes(types[0])&&type==="usize","buffer.len");
            else if(op.startsWith("compare."))need(types.length===2&&types[0]===types[1]&&type==="bool","compare");
            else if(op==="bool.and"||op==="bool.or")need(types.length===2&&types.every(t=>t==="bool")&&type==="bool","bool binary");
            else if(op==="bool.not")need(types.length===1&&types[0]==="bool"&&type==="bool","bool.not");
            else if(op==="select")need(types.length===3&&types[0]==="bool"&&types[1]===type&&types[2]===type,"select");
            else if(op==="int.cast")need(types.length===1&&ints.includes(types[0])&&ints.includes(type)&&a[6]==='{"mode":"wrap"}',"cast");
            else if(["int.add.wrap","int.sub.wrap","int.mul.wrap","bit.and","bit.or","bit.xor","int.div.checked","int.shl.checked","int.shr.checked"].includes(op)){need(types.length===2&&same()&&ints.includes(type),"integer operation");if(op.endsWith(".checked"))need(f.effects.includes("trap"),"checked trap effect");}
            else need(op==="call","unexpected added operation "+op);
            newOperationTypes.push({function:name,block:b.name,operation:op,operand_types:types,result_type:type});
          }
          if(dst!=="_")env.set(dst,type);continue;
        }
        let t=/^  branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)$/.exec(line);
        if(t){need(env.get(t[1])==="bool","branch condition");transfer(b,t[2],args(t[3]),env);transfer(b,t[4],args(t[5]),env);terminal=true;}
        else if((t=/^  jump (\w+)\(([^)]*)\)$/.exec(line))){transfer(b,t[1],args(t[2]),env);terminal=true;}
        else if((t=/^  ret\((\w+)\)$/.exec(line))){need(env.get(t[1])===f.result,name+" return type");terminal=true;}
        else throw Error(name+" unrecognized line "+line);
      }need(terminal,name+" unterminated block "+b.name);
    }
    totalPhiArguments+=phi;summaries.push({name,bytes:f.body.length,offset:f.offset,blocks:f.blocks.size,operations,calls:fnCalls,edges:fnEdges,edge_arguments:phi,function_unique_definitions:definitions.size,effects:f.effects,new_body_checked_operations:localNew});
  }
  return {scope:"FINITE_SOURCE_TEXT_RELATIONS_NO_HIA_EXECUTION",summaries,calls,edges,newOperationTypes,totals:{functions:all.size,blocks:summaries.reduce((n,x)=>n+x.blocks,0),operations:summaries.reduce((n,x)=>n+x.operations,0),calls:calls.length,edges:edges.length,edge_arguments:totalPhiArguments,new_typed_operations:newOperationTypes.length}};
}