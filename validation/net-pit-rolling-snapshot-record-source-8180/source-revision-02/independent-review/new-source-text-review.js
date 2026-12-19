return function reviewSnapshotText(oldText,newText,revisionRaw,identity) {
  "use strict";
  const need=(v,m)=>{if(!v)throw Error(m);};
  const identifier=/^[A-Za-z_][A-Za-z_0-9]*$/;
  const scalars=new Set(["u8","u64","usize","bool"]);
  const split=s=>s===""?[]:s.split(",");
  const params=s=>split(s).map(p=>{const m=/^([A-Za-z_][A-Za-z_0-9]*):(readbuf|u8|u64|usize|bool)$/.exec(p);need(m,"parameter:"+p);return {name:m[1],type:m[2]};});
  function parse(raw) {
    need(/^[\x0a\x20-\x7e]*$/.test(raw)&&raw.endsWith("\n"),"ASCII LF");
    const lines=raw.split("\n");need(lines[0]==="hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf","header");
    need(lines[1]==="exports(native_pit_rolling_snapshot_record_offset)","exports");
    const fs=[];let f=null,b=null;
    for(let i=2;i<lines.length;i++){
      const line=lines[i]; if(line===""){need(i===lines.length-1,"unexpected blank");continue;}
      let m=/^fn ([A-Za-z_][A-Za-z_0-9]*)\(([^()]*)\) -> \((u64)\) effects\((read,trap)\) entry\(([A-Za-z_][A-Za-z_0-9]*)\)$/.exec(line);
      if(m){need(f===null,"nested fn");f={name:m[1],params:params(m[2]),result:m[3],effects:m[4].split(","),entry:m[5],header:line,blocks:[],raw:line+"\n"};fs.push(f);b=null;continue;}
      need(f!==null,"outside fn");
      f.raw+=line+"\n";
      if(line==="end"){need(b&&b.terminal,"missing terminal before end");f=null;b=null;continue;}
      m=/^block ([A-Za-z_][A-Za-z_0-9]*)\(([^()]*)\)$/.exec(line);
      if(m){need(b===null||b.terminal,"unterminated block");b={name:m[1],params:params(m[2]),header:line,ops:[],terminal:null,raw:line+"\n"};f.blocks.push(b);continue;}
      need(b&&!b.terminal,"instruction position");b.raw+=line+"\n";
      m=/^  ([A-Za-z_][A-Za-z_0-9]*):(u8|u64|usize|bool) = ([a-z.]+)\(([^()]*)\)(?: (\{.*\}))?$/.exec(line);
      if(m){b.ops.push({name:m[1],type:m[2],op:m[3],args:split(m[4]),attrs:m[5]||"",line});continue;}
      m=/^  branch ([A-Za-z_][A-Za-z_0-9]*) ([A-Za-z_][A-Za-z_0-9]*)\(([^()]*)\) ([A-Za-z_][A-Za-z_0-9]*)\(([^()]*)\)$/.exec(line);
      if(m){b.terminal={kind:"branch",condition:m[1],edges:[{to:m[2],args:split(m[3])},{to:m[4],args:split(m[5])}]};continue;}
      m=/^  jump ([A-Za-z_][A-Za-z_0-9]*)\(([^()]*)\)$/.exec(line);
      if(m){b.terminal={kind:"jump",edges:[{to:m[1],args:split(m[2])}]};continue;}
      m=/^  ret\(([A-Za-z_][A-Za-z_0-9]*)\)$/.exec(line);
      if(m){b.terminal={kind:"ret",value:m[1],edges:[]};continue;}
      throw Error("unrecognized source line "+(i+1)+":"+line);
    }
    need(f===null,"unclosed function");need(fs.length===2,"function count");return fs;
  }
  const old=parse(oldText), now=parse(newText);const functions=new Map(now.map(f=>[f.name,f]));
  need(functions.size===2&&functions.has("pit_rolling_snapshot_load64"),"functions unique");
  const expectedMaps={locate:{one:"locate_one"},record:{one:"record_one",zero:"record_zero"},terminal:{zero:"terminal_expected_zero"}};
  const records=[],oldDuplicates=[],typedCalls=[],edges=[],definitions=[],constants=[];let opCount=0,returnCount=0,loadSites=0;
  for(const f of now){
    const byBlock=new Map(f.blocks.map(b=>[b.name,b]));need(byBlock.size===f.blocks.length,"unique blocks");
    need(f.blocks[0].name===f.entry,"entry order");need(JSON.stringify(f.params)===JSON.stringify(f.blocks[0].params),"entry signature");
    const global=new Map(),register=(p,block,kind)=>{need(!global.has(p.name),"duplicate global "+f.name+":"+p.name);global.set(p.name,{type:p.type,block,kind});};
    for(const b of f.blocks){for(const p of b.params)register(p,b.name,"block_parameter");for(const op of b.ops)register(op,b.name,"assignment");}
    definitions.push({function:f.name,count:global.size,entries:[...global].map(([name,v])=>({name,...v}))});
    for(const b of f.blocks){
      const local=new Map(b.params.map(p=>[p.name,p.type]));
      for(const o of b.ops){
        opCount++;for(const a of o.args){need(identifier.test(a)&&local.has(a),"nonlocal/forward use "+f.name+":"+b.name+":"+a);}
        const types=o.args.map(a=>local.get(a)),is=(a,r)=>JSON.stringify(types)===JSON.stringify(a)&&o.type===r;
        if(o.op==="const"){
          need(types.length===0&&["u8","u64","usize"].includes(o.type),"const type");
          const m=/^\{"value":(0|[1-9][0-9]*)\}$/.exec(o.attrs);need(m,"const attr");
          const v=BigInt(m[1]);need(v<=(o.type==="u8"?255n:18446744073709551615n),"const range");
          constants.push({function:f.name,block:b.name,name:o.name,type:o.type,decimal:m[1]});
        }else if(o.op==="buffer.len"){need(is(["readbuf"],"usize")&&o.attrs==="","len");}
        else if(o.op==="buffer.load"){need(is(["readbuf","usize"],"u8")&&o.attrs==="","load");loadSites++;}
        else if(o.op.startsWith("compare.")){need(["compare.eq","compare.ne","compare.lt","compare.le","compare.ge"].includes(o.op)&&types.length===2&&types[0]===types[1]&&scalars.has(types[0])&&o.type==="bool"&&o.attrs==="","compare");}
        else if(["bool.and","bool.or"].includes(o.op)){need(is(["bool","bool"],"bool")&&o.attrs==="","bool");}
        else if(["int.add.wrap","int.sub.wrap","int.mul.wrap","int.div.checked","int.shl.checked","bit.or"].includes(o.op)){need(is(["u64","u64"],"u64")&&o.attrs==="","integer/bit op");}
        else if(o.op==="int.cast"){need((is(["u64"],"usize")||is(["u8"],"u64"))&&o.attrs==='{"mode":"wrap"}',"cast");}
        else if(o.op==="call"){
          const m=/^\{"function":"([A-Za-z_][A-Za-z_0-9]*)"\}$/.exec(o.attrs);need(m&&functions.has(m[1]),"call target");
          const callee=functions.get(m[1]);need(JSON.stringify(types)===JSON.stringify(callee.params.map(p=>p.type))&&o.type===callee.result,"call ABI");
          need(callee.effects.every(e=>f.effects.includes(e)),"call effects");
          typedCalls.push({function:f.name,block:b.name,result:o.name,target:m[1],args:o.args,types,result_type:o.type});
        }else{throw Error("unknown operation "+o.op);}
        need(!local.has(o.name),"local duplicate");local.set(o.name,o.type);
      }
      if(b.terminal.kind==="branch")need(local.get(b.terminal.condition)==="bool","branch predicate");
      if(b.terminal.kind==="ret"){need(local.get(b.terminal.value)===f.result,"return type");returnCount++;}
      for(const e of b.terminal.edges){
        const target=byBlock.get(e.to);need(target&&e.args.length===target.params.length,"edge arity");
        need(e.args.every((a,i)=>local.get(a)===target.params[i].type),"edge types");
        edges.push({function:f.name,from:b.name,to:e.to,args:e.args,target_parameters:target.params,kind:b.terminal.kind});
      }
    }
    const reached=new Set([f.entry]);let grew=true;while(grew){grew=false;for(const b of f.blocks)if(reached.has(b.name))for(const e of b.terminal.edges)if(!reached.has(e.to)){reached.add(e.to);grew=true;}}
    need(reached.size===f.blocks.length,"unreachable text block");
    const before=old.find(g=>g.name===f.name);need(before&&before.header===f.header&&before.blocks.length===f.blocks.length,"same original signature/shape");
    const seen=new Map();for(const b of before.blocks)for(const p of [...b.params,...b.ops]){if(!seen.has(p.name))seen.set(p.name,[]);seen.get(p.name).push({block:b.name,type:p.type});}
    oldDuplicates.push({function:f.name,duplicates:[...seen].filter(([,a])=>a.length>1).map(([name,sites])=>({name,sites}))});
    let rebuilt=before.raw;
    for(let i=0;i<f.blocks.length;i++){
      const ob=before.blocks[i],nb=f.blocks[i];need(ob.name===nb.name,"block order");const map=f.name==="native_pit_rolling_snapshot_record_offset"?(expectedMaps[ob.name]||{}):{};
      const expected=ob.raw.replace(/\b[A-Za-z_][A-Za-z_0-9]*\b/g,n=>map[n]||n);need(expected===nb.raw,"entire block rename "+ob.name);
      const inverse=Object.fromEntries(Object.entries(map).map(([a,z])=>[z,a]));
      need(nb.raw.replace(/\b[A-Za-z_][A-Za-z_0-9]*\b/g,n=>inverse[n]||n)===ob.raw,"entire inverse "+ob.name);
      need(rebuilt.split(ob.raw).length===2,"unique original block");rebuilt=rebuilt.split(ob.raw).join(nb.raw);
      records.push({function:f.name,block:ob.name,before:identity(ob.raw),after:identity(nb.raw),renames:map,unchanged:ob.raw===nb.raw});
    }
    need(rebuilt===f.raw,"complete function relation");
  }
  const revision=JSON.parse(revisionRaw);let forward=oldText;
  for(const edit of revision.exact_ordered_block_edits){need(forward.indexOf(edit.before)===edit.offset_at_step&&forward.split(edit.before).length===2,"author hunk location");forward=forward.split(edit.before).join(edit.after);}
  need(forward===newText,"full ordered forward");
  let reverse=newText;for(const edit of [...revision.exact_ordered_block_edits].reverse()){need(reverse.split(edit.after).length===2,"unique reverse");reverse=reverse.split(edit.after).join(edit.before);}
  need(reverse===oldText,"full ordered reverse");
  need(opCount===142&&edges.length===20&&typedCalls.length===19&&loadSites===1&&returnCount===3,"complete counts");
  need(definitions[0].count===168&&definitions[1].count===22,"global definitions count");
  const totalBlocks=now.reduce((n,f)=>n+f.blocks.length,0);need(totalBlocks===14,"blocks");
  need(records.filter(x=>!x.unchanged).length===3,"only three blocks");
  return {
    schema:"heptakernel.pit-rolling-snapshot-source-independent-text-review.v1",
    status:"COMPLETE_SOURCE_TEXT_RELATIONS_PASS_NOT_COMPILER_OR_HIA_EXECUTION",
    inputs:{previous:identity(oldText),source:identity(newText),revision:identity(revisionRaw)},
    counts:{functions:2,blocks:14,operations:opCount,control_edges:edges.length,private_calls:typedCalls.length,syntactic_load_sites:loadSites,return_sites:returnCount,store_sites:0,changed_blocks:3,unchanged_blocks:11},
    function_wide_definitions:definitions,old_source_duplicate_definitions:oldDuplicates,whole_block_relations:records,
    typed_calls:typedCalls,typed_edges:edges,exact_decimal_constants:constants,
    full_ordered_forward:true,full_ordered_inverse:true,function_signature_parameters_not_double_counted:true,
    all_uses_block_local_and_preceded_by_definition:true,all_defined_blocks_graph_reachable:true,
    effects_checked_for_calls:true,public_and_private_effects:["read","trap"],
    source_rules_only:true,no_HIA_interpretation_or_compiler_or_target_call:true
  };
};