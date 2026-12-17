/* Static text/type/edge inventory only. This does not evaluate HIA. */
function inspectVmStatSource(raw, expectedExport) {
  function need(ok, message) { if (!ok) throw new Error(message); }
  function params(text) {
    if (text === "") return [];
    return text.split(",").map(item => {
      const match = /^([A-Za-z_][A-Za-z0-9_]*):(readbuf|mutbuf|usize|u64|u32|u8|bool)$/.exec(item);
      need(match, "parameter syntax");
      return {name: match[1], type: match[2]};
    });
  }
  function args(text) { return text === "" ? [] : text.split(","); }
  const lines = raw.split("\n");
  need(lines.pop() === "" && lines.every(x => x && x.trimEnd() === x), "canonical lines");
  need(lines.shift() === "hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf", "profile");
  need(lines.shift() === "exports(" + expectedExport + ")", "single export");
  const functions = new Map();
  let fn = null, block = null;
  for (const line of lines) {
    let m;
    if ((m = /^fn (\w+)\(([^)]*)\) -> \((u64|u32|bool)\) effects\(([a-z,]*)\) entry\((\w+)\)$/.exec(line))) {
      need(fn === null && !functions.has(m[1]), "duplicate/unclosed function");
      fn = {name:m[1], parameters:params(m[2]), result:m[3], effects:m[4]?m[4].split(","):[], entry:m[5], blocks:new Map()};
      functions.set(fn.name, fn);
    } else if ((m = /^block (\w+)\(([^)]*)\)$/.exec(line))) {
      need(fn && (!block || block.term) && !fn.blocks.has(m[1]), "block boundary");
      block={name:m[1], parameters:params(m[2]), statements:[], term:null};
      fn.blocks.set(block.name,block);
    } else if (line === "end") {
      need(fn && block && block.term, "function end");
      fn=null;block=null;
    } else {
      need(fn && block && !block.term && line.startsWith("  "), "statement boundary");
      const s=line.slice(2);
      if (/^(branch |jump |ret\()/.test(s)) block.term=s;
      else block.statements.push(s);
    }
  }
  need(fn === null && functions.size === 5, "function closure/count");
  const integers=new Set(["usize","u64","u32","u8"]);
  const weights={readbuf:2,mutbuf:2,usize:1,u64:1,u32:1,u8:1,bool:1};
  const report={functions:[],calls:[],edges:[],typed_values:0,effect_statements:0,terminators:0,blocks:0,maximum_function_machine_words:0};
  for (const f of functions.values()) {
    need(f.blocks.has(f.entry),"entry exists");
    need(JSON.stringify(f.parameters.map(x=>x.type))===JSON.stringify(f.blocks.get(f.entry).parameters.map(x=>x.type)),"entry parameter types");
    const globalNames=new Set(), inferred=new Set();
    const functionWords=f.parameters.reduce((n,p)=>n+weights[p.type],0);
    report.maximum_function_machine_words=Math.max(report.maximum_function_machine_words,functionWords);
    const fr={name:f.name,parameters:f.parameters,result:f.result,effects:f.effects,blocks:[],machine_argument_words:functionWords};
    for(const b of f.blocks.values()){
      report.blocks++;
      const env=new Map();
      const declared=(name,type)=>{
        need(!env.has(name)&&!globalNames.has(name),"duplicate SSA "+f.name+" "+name);
        env.set(name,type);globalNames.add(name);
      };
      b.parameters.forEach(p=>declared(p.name,p.type));
      const operand=name=>{need(env.has(name),"unbound operand "+f.name+" "+b.name+" "+name);return env.get(name);};
      const constants=new Map();
      for (const s of b.statements) {
        const m=/^(?:(\w+):(\w+)|(_)) = ([a-z.]+)\(([^)]*)\)(?: (\{.*\}))?$/.exec(s);
        need(m,"typed/effect statement syntax");
        const name=m[1]||"_",type=m[2]||null,op=m[4],operands=args(m[5]),attrs=m[6]?JSON.parse(m[6]):{};
        const types=operands.map(operand);
        const plain=()=>need(Object.keys(attrs).length===0,"unexpected attributes "+op);
        if(op==="const"){
          need(operands.length===0&&integers.has(type)&&Object.keys(attrs).join(",")==="value","const types/attributes");
          need(Number.isSafeInteger(attrs.value)&&attrs.value>=0,"constant representation outside fixed checker");
          const bits={usize:64,u64:64,u32:32,u8:8}[type];
          need(BigInt(attrs.value)<(1n<<BigInt(bits)),"constant width");
          constants.set(name,String(attrs.value));
        } else if(op==="buffer.len"){
          plain();need(types.length===1&&["readbuf","mutbuf"].includes(types[0])&&type==="usize","buffer.len types");
        } else if(op==="buffer.load"){
          plain();need(types.length===2&&["readbuf","mutbuf"].includes(types[0])&&types[1]==="usize"&&type==="u8","buffer.load types");
          inferred.add("read");inferred.add("trap");
        } else if(op==="buffer.store"){
          plain();need(name==="_"&&types.length===3&&types[0]==="mutbuf"&&types[1]==="usize"&&types[2]==="u8","buffer.store types");
          inferred.add("write");inferred.add("trap");
        } else if(op==="int.cast"){
          need(types.length===1&&integers.has(types[0])&&integers.has(type)&&Object.keys(attrs).join(",")==="mode"&&attrs.mode==="wrap","cast shape");
        } else if(["int.add.wrap","int.mul.wrap","int.shl.checked","int.shr.checked","bit.and","bit.or"].includes(op)){
          plain();need(types.length===2&&integers.has(type)&&types.every(t=>t===type),"integer operation types "+op);
          if(op.endsWith(".checked"))inferred.add("trap");
        } else if(["compare.eq","compare.ne","compare.lt"].includes(op)){
          plain();need(types.length===2&&types[0]===types[1]&&integers.has(types[0])&&type==="bool","comparison types");
        } else if(op==="bool.and"||op==="bool.or"){
          plain();need(types.length===2&&types.every(t=>t==="bool")&&type==="bool","boolean types");
        } else if(op==="call"){
          need(Object.keys(attrs).join(",")==="function"&&functions.has(attrs.function),"closed local call");
          const target=functions.get(attrs.function);
          need(type===target.result&&JSON.stringify(types)===JSON.stringify(target.parameters.map(p=>p.type)),"call signature");
          target.effects.forEach(e=>inferred.add(e));
          report.calls.push({function:f.name,block:b.name,target:target.name,arguments:operands,constant_arguments:operands.map(a=>constants.has(a)?constants.get(a):null)});
        } else throw new Error("unsupported operation "+op);
        if(name==="_")report.effect_statements++;
        else {declared(name,type);report.typed_values++;}
      }
      function edge(label,actual){
        need(f.blocks.has(label),"unknown block "+label);
        const wanted=f.blocks.get(label).parameters.map(p=>p.type);
        const got=actual.map(operand);
        need(JSON.stringify(got)===JSON.stringify(wanted),"edge type/arity "+f.name+" "+b.name+" -> "+label);
        report.edges.push({function:f.name,from:b.name,to:label,arguments:actual});
      }
      let m;
      if((m=/^ret\(([^)]*)\)$/.exec(b.term))){
        const actual=args(m[1]);need(actual.length===1&&operand(actual[0])===f.result,"return type");
      } else if((m=/^jump (\w+)\(([^)]*)\)$/.exec(b.term)))edge(m[1],args(m[2]));
      else if((m=/^branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)$/.exec(b.term))){
        need(operand(m[1])==="bool","branch condition");edge(m[2],args(m[3]));edge(m[4],args(m[5]));
      } else throw new Error("unsupported terminator");
      report.terminators++;
      fr.blocks.push({name:b.name,parameters:b.parameters,statement_count:b.statements.length,terminator:b.term});
    }
    need(inferred.size===f.effects.length&&f.effects.every(x=>inferred.has(x)),"declared effect union "+f.name);
    report.functions.push(fr);
  }
  need(report.typed_values===85&&report.effect_statements===1&&report.terminators===23&&report.blocks===23&&report.calls.length===12,"fixed source totals");
  need(report.maximum_function_machine_words===4,"four-word maximum");
  const publicCalls=report.calls.filter(x=>x.function===expectedExport);
  need(publicCalls.length===12,"all calls belong to public coordinator");
  const reads=publicCalls.filter(x=>x.target==="data_rlimit_read_word");
  const writes=publicCalls.filter(x=>x.target==="data_rlimit_write_word");
  need(reads.length===6&&reads.every(x=>x.block==="read_values"),"six pre-read sites");
  need(JSON.stringify(reads.map(x=>x.constant_arguments[1]))===JSON.stringify(["0","8","16","24","32","40"]),"read offsets");
  need(writes.length===4&&writes.every(x=>x.block==="publish"),"sole store-call frontier");
  need(JSON.stringify(writes.map(x=>x.constant_arguments[1]))===JSON.stringify(["0","8","16","24"]),"write offsets");
  const publicFn=report.functions.find(x=>x.name===expectedExport);
  const refused=publicFn.blocks.find(x=>x.name==="refused");
  need(refused.statement_count===1&&refused.terminator==="ret(shape_refused)","shape refusal block");
  const callEdges=new Map(report.functions.map(x=>[x.name,report.calls.filter(c=>c.function===x.name).map(c=>c.target)]));
  function depth(name,active){
    need(!active.has(name),"recursive function call");
    const next=new Set(active);next.add(name);
    return 1+Math.max(0,...callEdges.get(name).map(n=>depth(n,next)));
  }
  report.maximum_local_call_depth=depth(expectedExport,new Set());
  need(report.maximum_local_call_depth===2,"local call depth");
  report.total_instructions=report.typed_values+report.effect_statements+report.terminators;
  report.inference_scope="Closed exact-source text/type/edge checks only; not native HIA admission, execution, general loan proof, or native stack proof.";
  return report;
}
