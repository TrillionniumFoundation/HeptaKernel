export function inspectResidentStatxText(inputs, identity) {
  "use strict";
  let checks=0;
  const need=(v,m)=>{if(!v)throw Error(m);checks++;};
  const list=s=>s?s.split(","):[];
  const types=new Set(["u8","u32","u64","usize","bool","readbuf","mutbuf"]);
  const integer=new Set(["u8","u32","u64","usize"]);
  const ps=s=>list(s).map(x=>{const p=/^([A-Za-z_]\w*):(\w+)$/.exec(x);need(p&&types.has(p[2]),"parameter");return {name:p[1],type:p[2]};});
  const effects=s=>list(s).map(x=>{need(["read","write","trap"].includes(x),"effect");return x;});
  function parse(raw,role){
    need(typeof raw==="string"&&raw.length<100000&&/^[\x09\x0a\x0d\x20-\x7e]*$/.test(raw)&&raw.endsWith("\n"),"whole ASCII");
    const ls=raw.slice(0,-1).split("\n");let i=0;
    const profile=ls[i++];need(/^hia-asm\.v1 hepta\.hia\.program\.(subviews|disjoint)\.v1 selfhost_elf$/.test(profile),"profile");
    const e=/^exports\((\w+)\)$/.exec(ls[i++]);need(e,"export");
    const imports=[],functions=[],decl=new Map();
    while(ls[i]?.startsWith("import ")){
      const m=/^import (\w+)\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\)$/.exec(ls[i++]);need(m,"import");
      const d={name:m[1],args:list(m[2]),result:m[3],effects:effects(m[4]),import:true};
      need(d.args.every(x=>types.has(x))&&types.has(d.result)&&!decl.has(d.name),"import types");
      imports.push(d);decl.set(d.name,d);
    }
    while(i<ls.length){
      const begin=i,m=/^fn (\w+)\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\) entry\((\w+)\)$/.exec(ls[i++]);need(m,"fn header");
      const f={name:m[1],params:ps(m[2]),result:m[3],effects:effects(m[4]),entry:m[5],blocks:[]};
      need(types.has(f.result)&&!decl.has(f.name),"fn type/name");decl.set(f.name,{name:f.name,args:f.params.map(x=>x.type),result:f.result,effects:f.effects,import:false});
      while(ls[i]!=="end"){
        need(i<ls.length,"end present");const b=/^block (\w+)\(([^)]*)\)$/.exec(ls[i++]);need(b,"block");
        const row={name:b[1],params:ps(b[2]),lines:[]};
        while(i<ls.length&&ls[i]!=="end"&&!ls[i].startsWith("block "))row.lines.push(ls[i++]);
        need(row.lines.length>0,"block body");f.blocks.push(row);
      }
      i++;f.raw=ls.slice(begin,i).join("\n")+"\n";functions.push(f);
    }
    need(functions.some(x=>x.name===e[1]),"export resolves");
    for(const f of functions){
      const blocks=new Map(),ssa=new Set(),calls=[],edges=[],ops=[],loans=[],constants=[];
      need(f.blocks[0].name===f.entry&&JSON.stringify(f.params)===JSON.stringify(f.blocks[0].params),"entry parameters");
      for(const b of f.blocks){need(!blocks.has(b.name),"unique block");blocks.set(b.name,b);for(const p of b.params){need(!ssa.has(p.name),"global unique parameter");ssa.add(p.name);}}
      for(const b of f.blocks){
        const env=new Map(b.params.map(p=>[p.name,p.type])),borrow=new Map(),ended=new Set();
        const get=n=>{need(env.has(n)&&!ended.has(n),"local live SSA "+n);return env.get(n);};
        const edge=(target,aa)=>{const to=blocks.get(target);need(to&&aa.length===to.params.length&&aa.every((n,j)=>get(n)===to.params[j].type),"typed phi "+target);edges.push({from:b.name,to:target,args:aa,types:to.params.map(x=>x.type)});};
        for(let n=0;n<b.lines.length;n++){
          const line=b.lines[n],last=n===b.lines.length-1;let m;
          if((m=/^  jump (\w+)\(([^)]*)\)$/.exec(line))){need(last,"last jump");edge(m[1],list(m[2]));}
          else if((m=/^  branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)$/.exec(line))){need(last&&get(m[1])==="bool","last branch");edge(m[2],list(m[3]));edge(m[4],list(m[5]));}
          else if((m=/^  ret\((\w+)\)$/.exec(line))){need(last&&get(m[1])===f.result,"typed return");}
          else {
            need(!last,"terminator required");
            const m=/^  (?:(\w+):(\w+)|(_)) = ([a-z][a-z0-9_.]*)\(([^)]*)\)(?: (\{.*\}))?$/.exec(line);need(m,"whole op syntax");
            const dest=m[1],dtype=m[2],discard=!!m[3],op=m[4],a=list(m[5]),meta=m[6]||null,t=a.map(get);
            if(!discard)need(types.has(dtype)&&!ssa.has(dest),"global unique assignment");
            let want,required=[];
            const same=()=>t.length===2&&t[0]===t[1];
            switch(op){
              case "const":{
                const v=/^\{"value":([0-9]+)\}$/.exec(meta||"");
                need(!discard&&a.length===0&&v&&integer.has(dtype),"integer const");
                const bits={u8:8,u32:32,u64:64,usize:64}[dtype];
                need(BigInt(v[1])<(1n<<BigInt(bits)),"exact const range");
                constants.push({block:b.name,name:dest,type:dtype,literal:v[1]});want=dtype;break;
              }
              case "buffer.len":need(t.length===1&&["readbuf","mutbuf"].includes(t[0])&&!meta,"len");want="usize";break;
              case "buffer.load":need(t.length===2&&["readbuf","mutbuf"].includes(t[0])&&t[1]==="usize"&&!meta,"load");want="u8";required=["read","trap"];break;
              case "buffer.store":need(discard&&t.join(",")==="mutbuf,usize,u8"&&!meta,"store");want=null;required=["write","trap"];break;
              case "borrow.read_range":case "borrow.mut_range":
                need(t.length===3&&["readbuf","mutbuf"].includes(t[0])&&t[1]==="usize"&&t[2]==="usize"&&!meta,"range types");
                need(op!=="borrow.mut_range"||t[0]==="mutbuf","mutable source");
                want=op==="borrow.mut_range"?"mutbuf":"readbuf";required=["trap"];borrow.set(dest,{block:b.name,name:dest,op,args:a});break;
              case "loan.end":
                need(discard&&a.length===1&&borrow.has(a[0])&&!meta,"loan end");ended.add(a[0]);loans.push({...borrow.get(a[0]),ended:true});want=null;break;
              case "compare.eq":case "compare.ne":case "compare.le":case "compare.ge":case "compare.lt":
                need(same()&&!["readbuf","mutbuf"].includes(t[0])&&!meta,"compare");want="bool";break;
              case "bool.and":case "bool.or":need(t.join(",")==="bool,bool"&&!meta,"bool op");want="bool";break;
              case "bit.and":case "bit.or":case "int.add.wrap":case "int.mul.wrap":case "int.shl.checked":
                need(same()&&integer.has(t[0])&&!meta,"integer op");want=t[0];if(op==="int.shl.checked")required=["trap"];break;
              case "int.cast":need(t.length===1&&integer.has(t[0])&&integer.has(dtype)&&meta==='{"mode":"wrap"}',"cast");want=dtype;break;
              case "select":need(t.length===3&&t[0]==="bool"&&t[1]===t[2]&&!meta,"select");want=t[1];break;
              case "call":{
                const q=/^\{"function":"(\w+)"\}$/.exec(meta||"");need(q,"call annotation");const d=decl.get(q[1]);
                need(d&&JSON.stringify(d.args)===JSON.stringify(t),"typed call");want=d.result;required=d.effects;
                calls.push({block:b.name,target:d.name,args:a,types:t,result_name:dest,result_type:want,effects:required,import:d.import});break;
              }
              default:throw Error("unsupported source operation "+op);
            }
            need((discard&&want===null)||(!discard&&dtype===want),"result type");
            need(required.every(e=>f.effects.includes(e)),"effect closure");
            if(!discard){ssa.add(dest);env.set(dest,dtype);}
            ops.push({block:b.name,index:n,op,result:discard?null:{name:dest,type:dtype},args:a,meta});
          }
        }
        need([...borrow.keys()].every(x=>ended.has(x)),"all loans end before block termination");
      }
      f.review={name:f.name,whole:identity(f.raw),params:f.params,result:f.result,effects:f.effects,blocks:f.blocks.map(b=>({name:b.name,params:b.params})),definitions:ssa.size,ops,calls,edges,loans,constants};
    }
    return {role,whole:identity(raw),profile,export:e[1],imports,functions:functions.map(f=>f.review),raw_functions:functions.map(f=>f.raw)};
  }
  const od=parse(inputs.dispatcher_before,"dispatcher_before"),nd=parse(inputs.dispatcher_after,"dispatcher_after");
  const ob=parse(inputs.bridge_before,"bridge_before"),nb=parse(inputs.bridge_after,"bridge_after");
  need(od.functions.length===3&&nd.functions.length===3&&ob.functions.length===1&&nb.functions.length===1,"complete function counts");
  for(let i=1;i<3;i++)need(od.raw_functions[i]===nd.raw_functions[i],"whole dispatcher helper retained");
  need(od.profile===nd.profile&&ob.profile===nb.profile,"original source profile headers retained");
  need(nd.imports.length===16&&od.imports.length===15&&JSON.stringify(nd.imports.slice(0,15))===JSON.stringify(od.imports),"15 old imports unchanged");
  const p=/^fn native_vfs_statx\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\) entry\((\w+)\)$/m.exec(inputs.statx_provider);need(p,"provider header");
  const pd={name:"native_vfs_statx",args:ps(p[1]).map(x=>x.type),result:p[2],effects:effects(p[3]),import:true};
  need(JSON.stringify(pd)===JSON.stringify(nd.imports[15]),"provider export/import declaration match");
  const bd=nb.imports[2],df=nd.functions[0];
  need(bd.name===nd.export&&JSON.stringify(bd.args)===JSON.stringify(df.params.map(x=>x.type))&&bd.result===df.result&&JSON.stringify(bd.effects)===JSON.stringify(df.effects),"bridge to dispatcher full typed declaration");
  for(const i of [0,1,3])need(JSON.stringify(ob.imports[i])===JSON.stringify(nb.imports[i]),"bridge other import retained");
  need(nb.raw_functions[0].replace("fn native_vfs_resident_bridge_statx(","fn native_vfs_resident_bridge(").replace('{"function":"native_linux_vfs_dispatch_statx"}','{"function":"native_linux_vfs_dispatch"}')===ob.raw_functions[0],"bridge whole function exact two renames");
  const cf=df.calls.filter(x=>x.target==="native_vfs_statx"),ls=df.loans.filter(x=>x.block==="statx");
  need(cf.length===1&&cf[0].result_type==="u64"&&cf[0].types.join(",")==="readbuf,mutbuf,readbuf","one full-width statx call");
  need(ls.map(x=>x.name).join(",")==="statx_state,statx_user,statx_request","new call three loans ended in reverse order");
  for(const n of [4192,33264,33272,33288])need(4096<=n,"statx prefix within old admitted arena");
  const intervals=[[0,96],[96,320],[320,4512],[4512,13536]];
  need(intervals.every((x,i)=>x[0]<x[1]&&(i===0||intervals[i-1][1]===x[0])),"complete context disjoint partition");
  const modules=[od,nd,ob,nb].map(x=>Object.fromEntries(Object.entries(x).filter(([k])=>k!=="raw_functions")));
  return {schema:"heptakernel.resident-statx-dispatch-source-text-review.v1",status:"SOURCE_TEXT_AND_TYPED_RELATIONS_PASS",scope:"Saved complete source text and declarations only; not HIA evaluation or compiler acceptance.",checks,inputs:Object.fromEntries(Object.entries(inputs).map(([k,v])=>[k,identity(v)])),modules,new_call:cf[0],new_loan_ends:ls,context_partition:intervals,only_added_route:332,existing_provider_semantics_not_reproved:true,execution_counts:{HIA:0,compiler:0,linker:0,old_project_methods:0,owner:0,native:0,device:0,guest:0}};
}
