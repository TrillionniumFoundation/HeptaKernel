export function inspectFrameResidentConnection(input, identity) {
  let checks=0;
  const need=(ok,label)=>{if(!ok)throw Error(label);checks++;};
  const list=s=>s?s.split(","):[];
  const params=s=>list(s).map(x=>{const m=/^([A-Za-z_]\w*):([A-Za-z_]\w*)$/.exec(x);need(m,"typed parameter");return {name:m[1],type:m[2]};});
  const parse=raw=>{
    need(typeof raw==="string"&&raw.length<300000&&/^[\x0a\x20-\x7e]*$/.test(raw)&&raw.endsWith("\n"),"complete ASCII source");
    const matches=[...raw.matchAll(/^fn (\w+)\(([^\n]*)\) -> \((\w+)\) effects\(([^)]*)\) entry\((\w+)\)\n([\s\S]*?)^end\n/gm)];
    need(matches.length>0,"functions present");
    const header=raw.slice(0,matches[0].index),decl=new Map(),imports=[];
    const headLines=header.trimEnd().split("\n");
    need(headLines[0]==="hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf","retained disjoint profile");
    const ex=/^exports\(([^)]*)\)$/.exec(headLines[1]);need(ex,"exports");
    for(const line of headLines.slice(2)){
      const m=/^import (\w+)\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\)$/.exec(line);need(m,"complete import syntax");
      const row={name:m[1],args:list(m[2]),result:m[3],effects:list(m[4]),import:true};need(!decl.has(row.name),"unique import");decl.set(row.name,row);imports.push(row);
    }
    let cursor=header.length;const fns=[],separators=[];
    for(const m of matches){
      const gap=raw.slice(cursor,m.index);
      need((gap===""||(m[1]==="native_vfs_statx"&&gap==="\n"))&&!decl.has(m[1]),"complete nonoverlapping function coverage with explicit inherited separator");
      if(gap!=="")separators.push({offset:cursor,next_function:m[1],literal:gap});
      cursor=m.index+m[0].length;
      const f={name:m[1],params:params(m[2]),result:m[3],effects:list(m[4]),entry:m[5],raw:m[0],offset:m.index,body:m[6]};
      fns.push(f);decl.set(f.name,{name:f.name,args:f.params.map(x=>x.type),result:f.result,effects:f.effects,import:false});
    }
    need(cursor===raw.length&&list(ex[1]).every(x=>decl.has(x)&&!decl.get(x).import),"whole source/export coverage");
    for(const f of fns){
      const blockMatches=[...f.body.matchAll(/^block (\w+)\(([^)]*)\)\n([\s\S]*?)(?=^block |(?![\s\S]))/gm)];
      let bc=0;const blocks=new Map(),global=new Set();
      for(const m of blockMatches){need(m.index===bc&&!blocks.has(m[1]),"complete block coverage");bc+=m[0].length;
        const row={name:m[1],params:params(m[2]),lines:m[3].trimEnd().split("\n")};blocks.set(row.name,row);
        for(const p of row.params){need(!global.has(p.name),"unique function-global parameter");global.add(p.name);}}
      need(bc===f.body.length&&blocks.has(f.entry)&&JSON.stringify(blocks.get(f.entry).params)===JSON.stringify(f.params),"whole function and entry");
      const calls=[],edges=[];let operations=0;
      for(const b of blocks.values()){
        const env=new Map(b.params.map(x=>[x.name,x.type]));
        const get=n=>{need(env.has(n),"local source SSA");return env.get(n);};
        const edge=(to,a)=>{const row=blocks.get(to);need(row&&row.params.length===a.length&&a.every((n,i)=>get(n)===row.params[i].type),"typed phi edge");edges.push({from:b.name,to,args:a});};
        for(let i=0;i<b.lines.length;i++){
          const line=b.lines[i],last=i===b.lines.length-1;let m;
          if((m=/^  jump (\w+)\(([^)]*)\)$/.exec(line))){need(last,"final jump");edge(m[1],list(m[2]));}
          else if((m=/^  branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)$/.exec(line))){need(last&&get(m[1])==="bool","final bool branch");edge(m[2],list(m[3]));edge(m[4],list(m[5]));}
          else if((m=/^  ret\((\w+)\)$/.exec(line))){need(last&&get(m[1])===f.result,"full typed return");}
          else{
            need(!last,"terminator exists");
            const m=/^  (?:(\w+):(\w+)|(_)) = ([a-z][a-z0-9_.]*)\(([^)]*)\)(?: (\{.*\}))?$/.exec(line);need(m,"whole assignment syntax");
            const a=list(m[5]),tt=a.map(get);operations++;
            if(m[4]==="call"){const a=/^\{"function":"(\w+)"\}$/.exec(m[6]||"");need(a,"call target annotation");const d=decl.get(a[1]);
              need(d&&JSON.stringify(d.args)===JSON.stringify(tt)&&d.result===m[2]&&!m[3],"exact call types");
              need(d.effects.every(x=>f.effects.includes(x)),"call effect closure");calls.push({block:b.name,target:d.name,args:list(m[5]),argtypes:tt,result:m[2],effects:d.effects,import:d.import});}
            if(!m[3]){need(!global.has(m[1]),"function-global unique SSA");global.add(m[1]);env.set(m[1],m[2]);}
          }
        }
      }
      f.summary={name:f.name,whole:identity(f.raw),offset:f.offset,params:f.params,result:f.result,effects:f.effects,blocks:blocks.size,global_definitions:global.size,operations,calls,edges};
    }
    return {profile:headLines[0],exports:list(ex[1]),imports,fns,separators,whole:identity(raw)};
  };
  const parent=parse(input.parent),candidate=parse(input.candidate),bridge=parse(input.bridge);
  need(parent.fns.length===98&&candidate.fns.length===99&&bridge.fns.length===1,"complete module counts");
  need(parent.separators.length===1&&candidate.separators.length===1&&bridge.separators.length===0,"one exact inherited separator in parent/candidate only");
  const before=new Map(parent.fns.map(f=>[f.name,f])),after=new Map(candidate.fns.map(f=>[f.name,f]));
  const unchanged=[];
  for(const [name,f]of before)if(name!=="native_vfs_resident_bridge"){need(after.has(name)&&f.raw===after.get(name).raw,"whole original function "+name);unchanged.push({name,before:identity(f.raw),after:identity(after.get(name).raw)});}
  need(unchanged.length===97&&JSON.stringify(parent.exports)===JSON.stringify(candidate.exports),"97 preserved and exports unchanged");
  need(after.get("native_vfs_resident_bridge_statx").raw===bridge.fns[0].raw,"entire new bridge body embedded");
  need(candidate.imports.length===5&&JSON.stringify(candidate.imports.slice(0,4))===JSON.stringify(parent.imports),"four old imports retained exactly");
  const added=candidate.imports[4],linked=bridge.imports[2];
  need(JSON.stringify(added)===JSON.stringify(linked)&&added.name==="native_linux_vfs_dispatch_statx","new typed import equals actual bridge import");
  const wrapper=after.get("native_vfs_resident_bridge").summary;
  need(wrapper.blocks===1&&wrapper.operations===1&&wrapper.calls.length===1&&wrapper.edges.length===0,"minimal public wrapper");
  need(wrapper.calls[0].target==="native_vfs_resident_bridge_statx"&&!wrapper.calls[0].import&&wrapper.calls[0].argtypes.join(",")==="readbuf,mutbuf,mutbuf"&&wrapper.calls[0].result==="u64","actual local full-u64 delegation");
  const main=after.get("native_vfs_frame_bridge").summary;
  need(main.calls.filter(c=>c.target==="native_vfs_resident_bridge").length===1,"existing generic dispatch reaches public wrapper");
  need(main.calls.filter(c=>c.target==="native_linux_vfs_dispatch").length===1,"original cleanup import retained");
  need(after.get("frame_path_metadata_select").summary.calls.filter(c=>c.target==="native_vfs_statx").length===1,"existing raw statx branch retained");
  return {schema:"heptakernel.frame-statx-resident-source-text-review.v1",status:"SOURCE_TEXT_RELATIONS_PASS",checks,whole_inputs:{parent:parent.whole,candidate:candidate.whole,embedded_bridge:bridge.whole},exports:candidate.exports,imports:candidate.imports,separators:{parent:parent.separators,candidate:candidate.separators,bridge:bridge.separators},whole_unchanged_functions:unchanged,functions:candidate.fns.map(f=>f.summary),public_wrapper:wrapper,scope:"Full text coverage, global SSA/local uses, typed call/phi/return and exact copied-function relations. No HIA instruction evaluation or compiler/borrow-verifier execution.",old_methods_called:0,HIA_calls:0,compiler_calls:0,native_device_guest_calls:0};
}
