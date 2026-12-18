function inspectHia(raw){
 const ensure=(x,m)=>{if(!x)throw Error(m);};
 const pars=s=>s? s.split(",").map(x=>{const a=x.split(":");ensure(a.length===2,"param syntax");return a;}):[];
 const words=ts=>ts.reduce((n,t)=>n+(["readbuf","mutbuf"].includes(t)?2:1),0);
 const result={functions:{},imports:{},exports:[],calls:[],borrows:[],edges:[],opcode_counts:{},new_opcode_sites:[]};
 let fn=null,bl=null,env={},root={},literal={},active={},proof={},ended=new Set(),defined=new Set();
 const intTypes=["u8","u32","u64","usize"], extents={config:192,request:160,owner:480,work:1416,stage:480,prefix:96};
 const close=()=>{if(bl){ensure(bl.terminal!==null,"missing block terminal "+fn.name+"."+bl.name);ensure(Object.keys(active).length===0,"active loan at boundary");}};
 const disjoint=(a,b)=>root[a]!==root[b]||(env[a]!=="mutbuf"&&env[b]!=="mutbuf")||(proof[a]&&proof[b]&&proof[a].parent===proof[b].parent&&(proof[a].start===proof[a].end||proof[b].start===proof[b].end||proof[a].end<=proof[b].start||proof[b].end<=proof[a].start));
 for(const [index,line] of raw.split("\n").entries()){
  const n=index+1;let m;if(line===""){ensure(n===raw.split("\n").length,"unexpected blank");continue;}
  if(line.startsWith("hia-asm.")){ensure(line==="hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf","profile");continue;}
  if((m=/^exports\((.*)\)$/.exec(line))){result.exports=m[1].split(",");continue;}
  if((m=/^import (\w+)\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\)$/.exec(line))){ensure(!result.imports[m[1]],"duplicate import");result.imports[m[1]]={parameters:m[2].split(","),result:m[3]};continue;}
  if((m=/^fn (\w+)\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\) entry\((\w+)\)$/.exec(line))){
   ensure(fn===null&&!result.functions[m[1]],"duplicate function");fn={name:m[1],parameters:pars(m[2]),result:m[3],entry:m[5],blocks:{},operations:0,maximum_argument_words:0};result.functions[fn.name]=fn;defined=new Set();continue;
  }
  if((m=/^block (\w+)\(([^)]*)\)$/.exec(line))){
   ensure(fn,"block outside fn");close();ensure(!fn.blocks[m[1]],"duplicate block");bl={name:m[1],parameters:pars(m[2]),operations:[],terminal:null};fn.blocks[bl.name]=bl;
   env={};root={};literal={};active={};proof={};ended=new Set();
   for(const [p,t] of bl.parameters){ensure(!Object.hasOwn(env,p)&&!defined.has(p),"SSA duplicate param");env[p]=t;defined.add(p);if(["readbuf","mutbuf"].includes(t))root[p]=p;}
   ensure(bl.parameters.length<=16,"param limit");if(bl.name===fn.entry)ensure(JSON.stringify(bl.parameters)===JSON.stringify(fn.parameters),"entry signature");continue;
  }
  if(line==="end"){ensure(fn,"end without fn");close();fn.definition_count=defined.size;ensure(defined.size<=2048&&Object.keys(fn.blocks).length<=256,"capacity");fn=bl=null;continue;}
  ensure(fn&&bl&&bl.terminal===null,"instruction outside block at "+n);
  const text=line.trim();
  if(text.startsWith("branch ")||text.startsWith("jump ")||text.startsWith("ret(")){
   ensure(Object.keys(active).length===0,"loan across edge at "+n);let targets=[];
   if((m=/^branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)$/.exec(text))){ensure(env[m[1]]==="bool","branch condition");targets=[[m[2],m[3]],[m[4],m[5]]];}
   else if((m=/^jump (\w+)\(([^)]*)\)$/.exec(text)))targets=[[m[1],m[2]]];
   else if((m=/^ret\((\w+)\)$/.exec(text)))ensure(env[m[1]]===fn.result&&!ended.has(m[1]),"return type");
   else throw Error("terminal syntax "+n);
   for(const [target,argString] of targets){const args=argString?argString.split(","):[];ensure(args.length<=16&&args.every(a=>Object.hasOwn(env,a)&&!ended.has(a)),"edge scoped argument");result.edges.push({function:fn.name,block:bl.name,target,line:n,argument_types:args.map(a=>env[a])});}
   bl.terminal=text;continue;
  }
  m=/^  (?:(\w+):(\w+)|(_)) = ([\w.]+)\(([^)]*)\)(?: (\{.*\}))?$/.exec(line);ensure(m,"operation syntax "+n);
  const [,dest,typ,unit,op,argString,attrString]=m,args=argString?argString.split(","):[];
  ensure(args.length<=16&&args.every(a=>Object.hasOwn(env,a)&&!ended.has(a)),"undefined or ended value "+n);
  const types=args.map(a=>env[a]);let attrs={};
  if(attrString){if(op==="const"){const v=/^\{"value":(true|false|\d+)\}$/.exec(attrString);ensure(v,"literal syntax");attrs={value:v[1]};}else attrs=JSON.parse(attrString);}
  const row={line:n,result:dest??null,type:typ??null,opcode:op,arguments:args,argument_types:types,attributes:attrs};bl.operations.push(row);fn.operations++;result.opcode_counts[op]=(result.opcode_counts[op]??0)+1;fn.maximum_argument_words=Math.max(fn.maximum_argument_words,words(types));
  if(dest){ensure(!defined.has(dest),"SSA duplicate "+n);defined.add(dest);env[dest]=typ;}
  const noAttrs=()=>ensure(Object.keys(attrs).length===0,"attributes not permitted "+n);
  if(op==="const"){ensure(args.length===0,"const args");if(typ==="bool")ensure(["true","false"].includes(attrs.value),"bool literal");else {ensure(intTypes.includes(typ),"integer literal type");const x=BigInt(attrs.value),bits=typ==="u8"?8n:typ==="u32"?32n:64n;ensure(x>=0n&&x<(1n<<bits),"literal range");}literal[dest]=attrs.value;}
  else if(op==="buffer.len"){ensure(args.length===1&&["readbuf","mutbuf"].includes(types[0])&&typ==="usize","buffer len");noAttrs();}
  else if(op.startsWith("compare.")){ensure(["compare.eq","compare.ne","compare.lt","compare.le","compare.gt","compare.ge"].includes(op)&&args.length===2&&types[0]===types[1]&&typ==="bool","compare typing");ensure(intTypes.includes(types[0])||(types[0]==="bool"&&["compare.eq","compare.ne"].includes(op)),"compare type");noAttrs();}
  else if(["bool.not","bool.and","bool.or"].includes(op)){ensure(args.length===(op==="bool.not"?1:2)&&types.every(t=>t==="bool")&&typ==="bool","boolean typing");noAttrs();}
  else if(["int.add.wrap","int.sub.wrap","int.mul.wrap","int.shl.checked","int.shr.checked","bit.or"].includes(op)){ensure(args.length===2&&types.every(t=>t===typ)&&intTypes.includes(typ),"integer typing");noAttrs();}
  else if(op==="int.cast"){ensure(args.length===1&&intTypes.includes(types[0])&&intTypes.includes(typ)&&JSON.stringify(attrs)==='{"mode":"wrap"}',"cast");}
  else if(op==="select"){ensure(args.length===3&&types[0]==="bool"&&types[1]===types[2]&&types[1]===typ&&[...intTypes,"bool"].includes(typ),"select");noAttrs();}
  else if(["borrow.read_range","borrow.mut_range"].includes(op)){
   ensure(args.length===3&&types[1]==="usize"&&types[2]==="usize"&&["readbuf","mutbuf"].includes(types[0]),"borrow types");
   ensure(typ===(op==="borrow.mut_range"?"mutbuf":"readbuf")&&(typ!=="mutbuf"||types[0]==="mutbuf"),"borrow mutability");noAttrs();
   const [parent,off,size]=args;ensure(Object.hasOwn(root,parent)&&!Object.hasOwn(active,parent),"direct root required");ensure(Object.hasOwn(literal,off)&&Object.hasOwn(literal,size),"literal usize proof");
   const a=BigInt(literal[off]),len=BigInt(literal[size]);ensure(a>=0n&&len>=0n&&a+len<=((1n<<64n)-1n),"borrow overflow");ensure(a+len<=BigInt(Number.MAX_SAFE_INTEGER),"review range representability");
   const limit=extents[parent.split("_").at(-1)];ensure(Number(a+len)<=limit,"ordinary root extent");
   root[dest]=root[parent];proof[dest]={parent,start:Number(a),end:Number(a+len)};
   ensure(Object.keys(active).every(other=>disjoint(dest,other)),"sibling conflict");active[dest]=parent;
   result.borrows.push({function:fn.name,block:bl.name,line:n,result:dest,type:typ,parent,offset:Number(a),bytes:Number(len),end:Number(a+len),root_bytes:limit});
  }
  else if(op==="loan.end"){ensure(unit&&args.length===1&&Object.hasOwn(active,args[0]),"loan.end");delete active[args[0]];ended.add(args[0]);noAttrs();}
  else if(op==="call"){
   ensure(dest&&Object.keys(attrs).length===1&&attrs.function,"call syntax");ensure(!args.some(a=>Object.values(active).includes(a)),"parent accessed with children");
   const resources=args.filter(a=>["readbuf","mutbuf"].includes(env[a]));for(let i=0;i<resources.length;i++)for(let j=0;j<i;j++)ensure(disjoint(resources[i],resources[j]),"call alias proof");
   result.calls.push({function:fn.name,block:bl.name,line:n,target:attrs.function,arguments:args,argument_types:types,result_type:typ,result:dest,argument_words:words(types)});
  }
  else if(op==="buffer.load"){ensure(args.length===2&&["readbuf","mutbuf"].includes(types[0])&&types[1]==="usize"&&typ==="u8","load");ensure(!Object.values(active).includes(args[0]),"load active parent");noAttrs();}
  else if(op==="buffer.store"){ensure(unit&&JSON.stringify(types)==='["mutbuf","usize","u8"]',"store");ensure(!Object.values(active).includes(args[0]),"store active parent");noAttrs();}
  else throw Error("unreviewed operation "+op);
  if(["compare.ne","compare.ge","compare.gt","bool.not"].includes(op))result.new_opcode_sites.push({function:fn.name,...row});
 }
 ensure(fn===null,"unterminated function");
 for(const e of result.edges){const target=result.functions[e.function].blocks[e.target];ensure(target&&JSON.stringify(e.argument_types)===JSON.stringify(target.parameters.map(x=>x[1])),"edge signature");}
 for(const c of result.calls){const target=result.imports[c.target]??result.functions[c.target];ensure(target,"call missing");const expected=result.imports[c.target]?target.parameters:target.parameters.map(x=>x[1]);ensure(JSON.stringify(c.argument_types)===JSON.stringify(expected)&&c.result_type===target.result,"call signature");ensure(c.argument_words<=6,"call register words");}
 for(const ex of result.exports)ensure(words(result.functions[ex].parameters.map(x=>x[1]))<=6,"export words");
 const seen=new Set();function visit(name,anc=[]){ensure(!anc.includes(name),"recursive callgraph");seen.add(name);for(const c of result.calls.filter(c=>c.function===name&&result.functions[c.target]))visit(c.target,[...anc,name]);}
 for(const ex of result.exports)visit(ex);ensure(seen.size===Object.keys(result.functions).length,"unreachable function");
 const funcs=Object.values(result.functions);result.function_count=funcs.length;result.block_count=funcs.reduce((n,f)=>n+Object.keys(f.blocks).length,0);result.operation_count=funcs.reduce((n,f)=>n+f.operations,0);result.maximum_values=Math.max(...funcs.map(f=>f.definition_count));result.maximum_call_words=Math.max(...result.calls.map(c=>c.argument_words));result.maximum_block_words=Math.max(...funcs.flatMap(f=>Object.values(f.blocks).map(b=>words(b.parameters.map(x=>x[1])))));
 ensure(result.function_count===18&&result.block_count<=1536&&result.operation_count<=8192&&raw.length<=1048576,"source capacities");
 ensure(result.opcode_counts["loan.end"]===result.borrows.length,"loan total");
 const accesses=[],copies=[],gates=[];
 for(const f of funcs)for(const b of Object.values(f.blocks)){
  const defs=Object.fromEntries(b.operations.filter(x=>x.result).map(x=>[x.result,x])),consts=Object.fromEntries(b.operations.filter(x=>x.opcode==="const").map(x=>[x.result,x.attributes.value]));
  const views=Object.fromEntries(result.borrows.filter(v=>v.function===f.name&&v.block===b.name).map(v=>[v.result,v]));
  for(const c of b.operations.filter(x=>x.opcode==="call")){
   const target=c.attributes.function;
   if(["si_read64","si_read_mut64","si_write64"].includes(target)){const [r,offset]=c.arguments;ensure(Object.hasOwn(consts,offset),"scalar offset literal");const at=BigInt(consts[offset]),extent=extents[r.split("_").at(-1)];ensure(at>=0n&&at+8n<=BigInt(extent),"scalar access range");accesses.push({function:f.name,block:b.name,line:c.line,target,root:r,offset:Number(at),bytes:8,root_bytes:extent});}
   if(target==="si_copy"){const [a,z]=c.arguments.map(x=>views[x]);ensure(a&&z&&a.bytes===z.bytes,"copy exact extents");copies.push({function:f.name,source_offset:a.offset,destination_offset:z.offset,bytes:a.bytes});}
  }
  if(result.exports.includes(f.name)&&["valid","stage"].includes(b.name)){
   const cs=b.operations.filter(x=>x.opcode==="call"&&x.type==="u64");ensure(cs.length===1,"status call count");const c=cs[0],m=/^branch (\w+) (stage|commit)\(([^)]*)\) refused\((\w+)\)$/.exec(b.terminal);ensure(m&&m[4]===c.result,"raw refusal route");const cmp=defs[m[1]];ensure(cmp.opcode==="compare.eq"&&JSON.stringify(cmp.argument_types)==='["u64","u64"]'&&cmp.arguments[0]===c.result&&consts[cmp.arguments[1]]==="0","full u64 gate");ensure(f.blocks.refused.terminal==="ret(refused_status)","raw refusal return");gates.push({function:f.name,block:b.name,target:c.attributes.function,full_u64_zero:true,raw_nonzero_propagated:true});
  }
 }
 for(const [f,expected] of Object.entries({si_publish_init:[[8,8,472],[0,0,8]],si_publish_advance:[[96,96,384],[48,48,32],[80,80,8]]}))ensure(JSON.stringify(copies.filter(x=>x.function===f).map(x=>[x.source_offset,x.destination_offset,x.bytes]))===JSON.stringify(expected),"publication order");
 ensure(JSON.stringify(accesses.filter(x=>x.function==="si_stage_advance"&&x.target==="si_write64").map(x=>x.offset))===JSON.stringify(Array.from({length:20},(_,i)=>480+8*i)),"all request words");
 ensure(JSON.stringify(accesses.filter(x=>x.function==="si_finish_advance"&&x.target==="si_write64").map(x=>x.offset))==="[48,56,64,72,80]","staged header update");
 result.fixed_accesses=accesses;result.copy_sites=copies;result.status_gates=gates;
 result.function_summaries=funcs.map(f=>({name:f.name,blocks:Object.keys(f.blocks).length,operations:f.operations,values:f.definition_count,signature:f.parameters,result:f.result,max_operation_argument_words:f.maximum_argument_words}));
 delete result.functions;
 return result;
}