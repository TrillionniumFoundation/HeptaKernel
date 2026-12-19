function inspectDeadlineSourceText(source,provider,epoch,identity){
  const checks=[];const need=(ok,label)=>{checks.push({label,pass:ok===true});if(ok!==true)throw Error(label);};
  const signature=text=>text===""?[]:text.split(",").map(x=>{const m=/^([A-Za-z_][A-Za-z_0-9]*):([a-z][a-z0-9]*)$/.exec(x);if(!m)throw Error("parameter "+x);return{name:m[1],type:m[2]};});
  const words=text=>text===""?[]:text.split(",");
  function parse(text){
    const prefixEnd=text.indexOf("\n",text.indexOf("\n")+1)+1;
    const matches=[...text.matchAll(/^fn ([A-Za-z_][A-Za-z_0-9]*)\(([^)]*)\) -> \(([^)]*)\) effects\(([^)]*)\) entry\(([^)]*)\)\n([\s\S]*?)^end\n/gm)];
    let next=prefixEnd;const fns=[];
    for(const m of matches){
      need(m.index===next,"complete function extent "+m[1]);next=m.index+m[0].length;
      const blocks=[...m[6].matchAll(/^block ([A-Za-z_][A-Za-z_0-9]*)\(([^)]*)\)\n([\s\S]*?)(?=^block |$(?![\s\S]))/gm)];
      let off=0;const parsed=[];
      for(const b of blocks){
        need(b.index===off,"complete block extent "+m[1]+"."+b[1]);off=b.index+b[0].length;
        parsed.push({name:b[1],params:signature(b[2]),lines:b[3].trimEnd().split("\n")});
      }
      need(off===m[6].length,"all block bytes "+m[1]);
      fns.push({name:m[1],offset:m.index,bytes:m[0].length,raw:m[0],params:signature(m[2]),results:words(m[3]),effects:words(m[4]),entry:m[5],blocks:parsed});
    }
    need(next===text.length,"complete module suffix");
    need(new Set(fns.map(f=>f.name)).size===fns.length,"unique complete function names");
    return{prefix:text.slice(0,prefixEnd),functions:fns};
  }
  const module=parse(source),old=parse(provider),helper=parse(epoch),byName=new Map(module.functions.map(x=>[x.name,x]));
  need(module.functions.length===31&&old.functions.length===28&&helper.functions.length===2,"31 complete functions from 28+2+1");
  const inheritance=[];
  for(const [origin,items] of [["rolling_provider",old.functions],["epoch_limit_provider",helper.functions]]){
    for(const before of items){const after=byName.get(before.name);need(!!after&&after.raw===before.raw,"whole inherited body "+before.name);inheritance.push({name:before.name,origin,old_offset:before.offset,new_offset:after.offset,...identity(after.raw)});}
  }
  need(module.prefix===old.prefix.replace("exports(f7,f10,f11,f12,f13,f14,f15)","exports(f7,f10,f11,f12,f13,f14,f15,prepare_for_deadline)"),"only appended export in retained kernel profile");
  const exports=/^exports\(([^)]*)\)\n$/m.exec(module.prefix)[1].split(",");
  need(exports.length===8&&exports.every(x=>byName.has(x)),"eight defined exports");
  const calls=[],edges=[],functions=[];
  for(const fn of module.functions){
    const blockMap=new Map(fn.blocks.map(x=>[x.name,x])),global=new Map();
    need(blockMap.size===fn.blocks.length,"unique block names "+fn.name);
    const entry=blockMap.get(fn.entry);
    need(!!entry&&JSON.stringify(entry.params)===JSON.stringify(fn.params),"entry full parameter relation "+fn.name);
    let operationCount=0;
    for(const block of fn.blocks){
      const local=new Map();
      for(const v of block.params){need(!global.has(v.name),"function-global unique parameter "+fn.name+"."+v.name);global.set(v.name,v.type);local.set(v.name,v.type);}
      let ended=false;
      const use=v=>{need(local.has(v),"block-local definition "+fn.name+"."+block.name+"."+v);return local.get(v);};
      const edge=(target,values,kind)=>{
        const dst=blockMap.get(target);need(!!dst,"defined phi target "+fn.name+"."+target);
        const types=values.map(use);need(types.length===dst.params.length&&types.every((t,i)=>t===dst.params[i].type),"complete typed phi "+fn.name+"."+block.name+"->"+target);
        edges.push({function:fn.name,block:block.name,kind,target,args:values,types});
      };
      for(const line of block.lines){
        need(!ended,"terminator last "+fn.name+"."+block.name);
        let m=/^  ret\(([^)]*)\)$/.exec(line);
        if(m){const vals=words(m[1]),types=vals.map(use);need(JSON.stringify(types)===JSON.stringify(fn.results),"typed return "+fn.name+"."+block.name);ended=true;continue;}
        m=/^  jump ([A-Za-z_][A-Za-z_0-9]*)\(([^)]*)\)$/.exec(line);
        if(m){edge(m[1],words(m[2]),"jump");ended=true;continue;}
        m=/^  branch ([A-Za-z_][A-Za-z_0-9]*) ([A-Za-z_][A-Za-z_0-9]*)\(([^)]*)\) ([A-Za-z_][A-Za-z_0-9]*)\(([^)]*)\)$/.exec(line);
        if(m){need(use(m[1])==="bool","boolean branch "+fn.name+"."+block.name);edge(m[2],words(m[3]),"true");edge(m[4],words(m[5]),"false");ended=true;continue;}
        m=/^  (?:([A-Za-z_][A-Za-z_0-9]*):([a-z][a-z0-9]*)|(_)) = ([A-Za-z0-9_.]+)\(([^)]*)\)(?: (\{.*\}))?$/.exec(line);
        need(!!m,"complete operation grammar "+fn.name+"."+block.name);
        const name=m[1],type=m[2],opcode=m[4],args=words(m[5]),types=args.map(use);operationCount++;
        if(name){need(!global.has(name),"function-global unique result "+fn.name+"."+name);global.set(name,type);local.set(name,type);}
        if(opcode==="call"){
          const attr=JSON.parse(m[6]);need(Object.keys(attr).length===1&&typeof attr.function==="string","exact call attribute "+fn.name);
          const callee=byName.get(attr.function);need(!!callee,"defined local callee "+attr.function);
          need(types.length===callee.params.length&&types.every((t,i)=>t===callee.params[i].type),"complete call arguments "+fn.name+"->"+callee.name);
          need(name!==undefined&&callee.results.length===1&&type===callee.results[0],"complete call result "+fn.name+"->"+callee.name);
          need(callee.effects.every(e=>fn.effects.includes(e)),"callee effects contained "+fn.name+"->"+callee.name);
          calls.push({caller:fn.name,block:block.name,result:name,result_type:type,target:callee.name,args,argument_types:types,callee_effects:callee.effects});
        }else if(fn.name==="prepare_for_deadline"){
          if(opcode==="const"){need(type==="u64"&&args.length===0&&(m[6]==='{"value":18446744073709551615}'||m[6]==='{"value":0}'),"new entry exact u64 constant");}
          else{need(opcode==="compare.ne"&&type==="bool"&&types.length===2&&types.every(t=>t==="u64"),"new entry exact equality comparison");}
        }
      }
      need(ended,"complete block termination "+fn.name+"."+block.name);
    }
    const reached=new Set([fn.entry]);let progress=true;while(progress){progress=false;for(const e of edges.filter(x=>x.function===fn.name))if(reached.has(e.block)&&!reached.has(e.target)){reached.add(e.target);progress=true;}}
    need(reached.size===fn.blocks.length,"all declared blocks syntactically reached "+fn.name);
    functions.push({name:fn.name,offset:fn.offset,...identity(fn.raw),parameters:fn.params,results:fn.results,effects:fn.effects,entry:fn.entry,blocks:fn.blocks.length,operations:operationCount,global_definitions:global.size,calls:calls.filter(x=>x.caller===fn.name).length,phi_edges:edges.filter(x=>x.function===fn.name).length});
  }
  const wrapper=byName.get("prepare_for_deadline");
  need(wrapper.params.map(x=>x.name).join(",")==="state,record_capacity,latest_origin,configured_rto","explicit caller upper-bound names");
  need(calls.filter(x=>x.caller==="prepare_for_deadline").length===2,"only two new calls");
  need(calls.find(x=>x.caller==="prepare_for_deadline"&&x.target==="f10").args.join(",")==="prepare_state,prepare_capacity,prepare_limit","three explicit delegated parameters");
  need(wrapper.raw.includes('  rejected:u64 = const() {"value":0}\n  ret(rejected)\n'),"pure helper refusal uses existing preparation failure zero");
  return{schema:"heptakernel.tcp6-rolling-deadline-source-text-relations.v1",status:"COMPLETE_SOURCE_TEXT_RELATIONS_PASS",complete_checks:checks.length,checks,functions,inheritance,calls,phi_edges:edges,totals:{functions:functions.length,blocks:functions.reduce((n,x)=>n+x.blocks,0),operations:functions.reduce((n,x)=>n+x.operations,0),direct_calls:calls.length,phi_edges:edges.length,global_definitions:functions.reduce((n,x)=>n+x.global_definitions,0)},limits:"New text/type/call/effect/SSA inspection only. Intrinsics in the 30 inherited complete functions are preserved byte-for-byte, not evaluated or given new hardware/compiler semantics.",invocation_counts:{HIA:0,compiler:0,AST_library:0,device:0,target:0,guest:0,old_methods:0,refs:0}};
}
