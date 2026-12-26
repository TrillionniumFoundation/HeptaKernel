(function reviewOwnerCurrentFrameIndependent(T,I){
  const expected={"parent":{"bytes":88614,"sha256":"9fee6753e091718e40d56ce727108f54870287ffa94cb140b5a607c91f465c6c","git_blob":"f7b0e623f1bcf5caca6ec70c18674f7872d6ff70","mode":420},"source":{"bytes":95522,"sha256":"433fe50556c39b5b3b9dccf4d58f77ec9eb6a3a595455f4d047d635eaec9515b","git_blob":"5e4da412533d39d349b772b70f28db3ec411160b","mode":420},"inverse":{"bytes":15022,"sha256":"715d25f5652496e5a7df244b91e3874ead535c1136ef1bd2df93f76f3bf6bc90","git_blob":"5f786325117bddc66739dee8caf7165a20b168d6","mode":420},"abi":{"bytes":8733,"sha256":"8d4eaea8d7c62da18f8e45e8000819b20c109f4b620ed009f7fecee93edf9eb4","git_blob":"83984ea5fa14d57bb9fddf507e10b7c7b40db1e7","mode":420},"cases":{"bytes":481568,"sha256":"804093e6ae8428ca0bfacfdb47783e72a73bb268cdb2fe46b6c7dcd51438e1cd","git_blob":"702a3edbb55ec4675f57b56cf952e9c840c1c013","mode":420},"caller":{"bytes":31355,"sha256":"dcebe398672498a0f0fa3b93ba818ee3ed3bb63365c7a708a5fd61096087a236","git_blob":"d7b9bb5cf42e0fd16cb9f72a6251855d02f0c0d5","mode":420},"isa_reference":{"bytes":136554,"sha256":"48349fd273c68ac49fc41f7794aebbd130824c694b1471a227a308573171206a","git_blob":"28cdc4ef991cc36cd97d71eea100afc6c8dccc6a","mode":420},"syntax_donor":{"bytes":15938,"sha256":"f110085d87277fe0e98dca62187af80f9807db6986da1b1d412d4401a176a7e5","git_blob":"11d80d1b9c8e34ff96eb49cd985dce72193deca9","mode":420},"docs":{"bytes":4157,"sha256":"45eb98837f90f60c1907a2039a4e14292ada35657605f9bd2485200382a56c9a","git_blob":"5b783c25090487c4118892271c79cc78642054ca","mode":420}};
  const read=(function readSelectedMutationSyntax(s){
 const result={functions:{},order:[]},rx=/^fn (f\d+)\([^\n]*\n[\s\S]*?^end(?:\n|$)/gm;let m;
 function params(t){if(!t)return[];return t.split(",").map(x=>{const z=/^(\w+):(u64|u32|bool)$/.exec(x);if(!z)throw Error("parameter "+x);return{name:z[1],type:z[2]};});}
 while((m=rx.exec(s))){
  const raw=m[0],lines=raw.trimEnd().split("\n"),h=/^fn (f\d+)\(([^)]*)\) -> \((u64|u32|bool)\) effects\(([^)]*)\) entry\((\w+)\)$/.exec(lines[0]);
  if(!h||result.functions[h[1]])throw Error("function header");
  const f={name:h[1],raw,offset:m.index,parameters:params(h[2]),returns:h[3],effects:h[4].split(","),entry:h[5],blocks:{},blockOrder:[],calls:[]};let b;
  for(const line of lines.slice(1,-1)){
   if(!line)continue;const a=/^block (\w+)\(([^)]*)\)$/.exec(line);
   if(a){if(f.blocks[a[1]])throw Error("duplicate block");b={name:a[1],parameters:params(a[2]),lines:[],ops:[],edges:[]};f.blocks[b.name]=b;f.blockOrder.push(b.name);}
   else{
    if(!b||!/^  \S/.test(line))throw Error("block instruction");
    const x=line.trim();b.lines.push(x);const z=/^(?:(\w+):(u64|u32|bool)|(_)) = ([\w.]+)\(([^)]*)\)(?: (\{.*\}))?$/.exec(x);
    const args=t=>t?t.split(","):[];
    if(z){const op={lhs:z[1]||"_",type:z[2]||null,op:z[4],args:args(z[5]),attr:z[6]||null};b.ops.push(op);if(op.op==="call"){const c=/^\{"function":"(f\d+)"\}$/.exec(op.attr||"");if(!c)throw Error("call attr");op.function=c[1];f.calls.push({function:c[1],block:b.name,args:op.args});}}
    else{
     if(b.terminal)throw Error("multiple terminators");
     let t;
     if((t=/^branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)$/.exec(x))){b.terminal={kind:"branch",value:t[1]};b.edges=[{target:t[2],args:args(t[3])},{target:t[4],args:args(t[5])}];}
     else if((t=/^jump (\w+)\(([^)]*)\)$/.exec(x))){b.terminal={kind:"jump"};b.edges=[{target:t[1],args:args(t[2])}];}
     else if((t=/^ret\((\w+)\)$/.exec(x)))b.terminal={kind:"ret",value:t[1]};
     else throw Error("unreviewed line "+x);
    }
   }
  }
  f.localIR=f.blockOrder.reduce((n,k)=>n+f.blocks[k].lines.length,0);f.localBlocks=f.blockOrder.length;
  f.maxBlockIR=Math.max(...f.blockOrder.map(k=>f.blocks[k].lines.length));f.maxWords=Math.max(f.parameters.length,...f.blockOrder.map(k=>f.blocks[k].parameters.length));
  result.functions[f.name]=f;result.order.push(f.name);
 }
 return result;
}),typed=(function checkSelectedMutationTypes(parsed,check){
 const F=parsed.functions;
 for(const name of parsed.order){
  const f=F[name];
  check(!!f.blocks[f.entry],"entry exists "+name);
  check(JSON.stringify(f.parameters)===JSON.stringify(f.blocks[f.entry].parameters),"entry signature "+name);
  check(f.maxWords<=16,"physical16 "+name);
  for(const bn of f.blockOrder){
   const b=f.blocks[bn],env=new Map();
   for(const p of b.parameters){check(!env.has(p.name),"parameter uniqueness");env.set(p.name,p.type);}
   const type=n=>{check(env.has(n),"SSA visible "+name+"/"+bn+"/"+n);return env.get(n);};
   check(!!b.terminal&&b.lines.length===b.ops.length+1,"one terminal "+name+"/"+bn);
   check(new RegExp("^"+b.terminal.kind+"(?: |\\()").test(b.lines.at(-1)),"terminal last");
   for(const op of b.ops){
    const ts=op.args.map(type),out=t=>check(op.type===t,"result type "+op.op),numeric=t=>["u32","u64"].includes(t);
    if(op.op==="const"){
     const m=/^\{"value":(0|[1-9][0-9]*)\}$/.exec(op.attr||"");check(!!m&&ts.length===0&&numeric(op.type),"constant shape");
     check(BigInt(m[1])<(1n<<BigInt(op.type==="u64"?64:32)),"full unsigned constant");
    }else if(op.op==="call"){
     const fn=F[op.function];check(!!fn&&ts.length===fn.parameters.length,"call arity");
     ts.forEach((t,i)=>check(t===fn.parameters[i].type,"call argument type"));out(fn.returns);check(fn.effects.every(e=>f.effects.includes(e)),"call effects subset");
    }else{
     check(op.attr===null,"no undeclared intrinsic attributes");
     if(["bit.and","bit.or","int.add.wrap","int.sub.wrap"].includes(op.op)){check(ts.length===2&&numeric(ts[0])&&ts[0]===ts[1],"scalar binary types");out(ts[0]);}
     else if(["bool.and","bool.or"].includes(op.op)){check(ts.length===2&&ts.every(t=>t==="bool"),"boolean inputs");out("bool");}
     else if(/^compare\.(eq|ne|lt|le|gt|ge)$/.test(op.op)){check(ts.length===2&&ts[0]===ts[1],"comparison types");out("bool");}
     else if(op.op==="x86.atomic.cmpxchg64"){check(ts.length===3&&ts.every(t=>t==="u64"),"CAS64 inputs");out("u64");check(["privilege","atomic","read","write"].every(e=>f.effects.includes(e)),"CAS64 effects");}
     else if(op.op==="x86.fence.mfence")check(ts.length===0&&op.lhs==="_"&&op.type===null,"fence shape");
     else if(op.op==="x86.msr.read"){check(ts.length===1&&ts[0]==="u32","MSR index");out("u64");}
     else if(op.op==="x86.mmio.read32"){check(ts.length===1&&ts[0]==="u64","MMIO address");out("u32");}
     else if(op.op==="x86.rflags.read"){check(ts.length===0,"RFLAGS arity");out("u64");}
     else throw Error("Unreviewed static opcode "+op.op);
    }
    if(op.lhs!=="_"){check(!env.has(op.lhs),"single assignment "+name+"/"+bn+"/"+op.lhs);env.set(op.lhs,op.type);}
   }
   if(b.terminal.kind==="branch")check(type(b.terminal.value)==="bool","branch bool");
   if(b.terminal.kind==="ret")check(type(b.terminal.value)===f.returns,"return type");
   for(const edge of b.edges){
    check(!!f.blocks[edge.target],"CFG target");
    const ps=f.blocks[edge.target].parameters;check(ps.length===edge.args.length,"CFG arity");
    edge.args.forEach((v,i)=>check(type(v)===ps[i].type,"CFG argument type"));
   }
  }
 }
 return true;
}),sourceReview=(function inspectCurrentFrameSource(T,I,read,typed,check){
  const parent=read(T.parent),child=read(T.source),inv=JSON.parse(T.inverse),abi=JSON.parse(T.abi),f=child.functions.f27;
  const equal=(a,b)=>I.canonical(a)===I.canonical(b),constOp=(lhs,value)=>lhs+':u64 = const() {"value":'+value+'}',callOp=(lhs,args,callee)=>lhs+':u64 = call('+args+') {"function":"'+callee+'"}';
  check(equal(parent.order,Array.from({length:27},(_,i)=>"f"+i)),"27 parent functions");
  check(equal(child.order,[...parent.order,"f27"]),"one appended function");
  check(T.source.split("\n")[0]===T.parent.split("\n")[0],"profile unchanged");
  check(T.source.split("\n")[0]==="hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf","actual locked profile");
  check(T.source.replace(/^fn f\d+\([^\n]*\n[\s\S]*?^end(?:\n|$)/gm,"").trim()===T.source.split("\n").slice(0,2).join("\n"),"complete source text coverage");
  check(equal(inv.parent,I.identity(T.parent))&&equal(inv.child,I.identity(T.source)),"whole inverse endpoint identities");
  check(inv.parent_block_split_already_applied===true&&inv.edits.length===2,"sole repaired parent");
  check(inv.edits[0].offset===56&&inv.edits[0].before===T.parent.split("\n")[1]&&inv.edits[0].after===T.source.split("\n")[1],"export edit");
  check(inv.edits[0].after===inv.edits[0].before.slice(0,-1)+",f27)","only export appended");
  check(inv.edits[1].offset===T.parent.length&&inv.edits[1].before==="","parent-coordinate EOF insertion");
  const ordered=[...inv.edits].sort((a,b)=>a.offset-b.offset);
  let forward=T.parent;
  for(const e of [...ordered].reverse()){check(forward.slice(e.offset,e.offset+e.before.length)===e.before,"exact original span");forward=forward.slice(0,e.offset)+e.after+forward.slice(e.offset+e.before.length);}
  check(forward===T.source,"whole forward bytes");
  let restored=T.source;
  for(let i=ordered.length-1;i>=0;i--){const e=ordered[i],offset=e.offset+ordered.slice(0,i).reduce((n,x)=>n+x.after.length-x.before.length,0);check(restored.slice(offset,offset+e.after.length)===e.after,"exact child span");restored=restored.slice(0,offset)+e.before+restored.slice(offset+e.after.length);}
  check(restored===T.parent,"whole reverse bytes");
  check(inv.retained_parent_functions.length===27,"complete retained function list");
  const retained=[];
  for(let i=0;i<27;i++){const name=parent.order[i],raw=child.functions[name].raw;check(raw===parent.functions[name].raw,"retained "+name);check(inv.retained_parent_functions[i].name===name&&equal(inv.retained_parent_functions[i].identity,I.identity(raw)),"retained identity "+name);retained.push({name,identity:I.identity(raw)});}
  let typeCount=0;typed(child,(ok,label)=>{check(ok,"typed "+label);typeCount++;});
  let blocks=0,ir=0,maxAssignments=0,maxWords=0;
  for(const name of child.order){const fn=child.functions[name];blocks+=fn.localBlocks;ir+=fn.localIR;maxWords=Math.max(maxWords,fn.maxWords);for(const label of fn.blockOrder){const n=fn.blocks[label].ops.length;maxAssignments=Math.max(maxAssignments,n);check(n<=64,"whole-unit block cap "+name+"/"+label);}}
  check(equal({functions:child.order.length,blocks,ir,maxAssignments,maxWords},{functions:28,blocks:296,ir:2047,maxAssignments:54,maxWords:12}),"whole-unit exact shape");
  check(T.source.split("\n").length===2406&&(T.source.match(/\n/g)||[]).length===2405&&T.source.endsWith("\n")&&I.identity(T.source).bytes===95522&&I.identity(T.source).bytes<=131072,"source bytes and explicit split/LF conventions");
  check(equal(f.parameters,[["current","u64"],["top","u64"],["code_begin","u64"],["code_end","u64"],["task","u64"]].map(([name,type])=>({name,type})))&&f.returns==="u64","five full-width words");
  check(equal(f.effects,["privilege","atomic","read","write","trap"]),"effectful CAS entry");
  const expected={
    start:[constOp("zero",0),constOp("one",1),constOp("limit",1073741824),"task_ok:bool = compare.le(task,one)","begin_ok:bool = compare.gt(code_begin,zero)","ordered:bool = compare.lt(code_begin,code_end)","end_ok:bool = compare.le(code_end,limit)","a:bool = bool.and(task_ok,begin_ok)","b:bool = bool.and(ordered,end_ok)","valid:bool = bool.and(a,b)","branch valid geometry(current,top,code_begin,code_end,task) no()"],
    geometry:[constOp("one",1),callOp("framed","current,top","f9"),"ok:bool = compare.eq(framed,one)","branch ok exact_address(current,top,code_begin,code_end,task) no()"],
    exact_address:[constOp("extent",160),"expected:u64 = int.sub.wrap(top,extent)","exact:bool = compare.eq(current,expected)","branch exact rip(current,top,code_begin,code_end,task) no()"],
    rip:[constOp("offset",120),callOp("value","current,offset","f7"),"lower:bool = compare.ge(value,code_begin)","upper:bool = compare.lt(value,code_end)","ok:bool = bool.and(lower,upper)","branch ok saved_rsp(current,top,task) no()"],
    saved_rsp:[constOp("offset",144),callOp("value","current,offset","f7"),"ok:bool = compare.eq(value,top)","branch ok saved_cs(current,task) no()"],
    saved_cs:[constOp("offset",128),constOp("expected",24),callOp("value","current,offset","f7"),"ok:bool = compare.eq(value,expected)","branch ok saved_ss(current,task) no()"],
    saved_ss:[constOp("offset",152),constOp("expected",16),callOp("value","current,offset","f7"),"ok:bool = compare.eq(value,expected)","branch ok saved_if(current,task) no()"],
    saved_if:[constOp("offset",136),constOp("mask",512),callOp("value","current,offset","f7"),"saved:u64 = bit.and(value,mask)","ok:bool = compare.eq(saved,mask)","branch ok task_base(current,task) no()"],
    task_base:[constOp("zero",0),constOp("base0",1048577),constOp("base1",2097153),"first:bool = compare.eq(task,zero)","branch first gpr0(current,base0) gpr0(current,base1)"],
    yes:[constOp("one",1),"ret(one)"],no:[constOp("zero",0),"ret(zero)"]
  };
  for(let j=0;j<15;j++){expected["gpr"+j]=[constOp("offset",112-8*j),callOp("value","current,offset","f7"),"ok:bool = compare.eq(value,expected)"];if(j<14)expected["gpr"+j].push(constOp("step",273),"next:u64 = int.add.wrap(expected,step)","branch ok gpr"+(j+1)+"(current,next) no()");else expected["gpr"+j].push("branch ok yes() no()");}
  check(Object.keys(expected).length===f.blockOrder.length,"all f27 blocks accounted");
  for(const label of f.blockOrder){check(!!expected[label]&&equal(f.blocks[label].lines,expected[label]),"semantic dataflow "+label);}
  const expectedOrder=["start","geometry","exact_address","rip","saved_rsp","saved_cs","saved_ss","saved_if","task_base",...Array.from({length:15},(_,i)=>"gpr"+i),"yes","no"];
  check(equal(f.blockOrder,expectedOrder),"complete field comparison order");
  check(equal(child.functions.f7.blocks.start.lines,[constOp("zero",0),"address:u64 = int.add.wrap(p,offset)","observed:u64 = x86.atomic.cmpxchg64(address,zero,zero)","ret(observed)"]),"actual f7 CAS64 zero-zero");
  const geometry=child.functions.f9;
  check(geometry.calls.length===0&&geometry.blockOrder.length===3,"pure numeric f9 closure");
  const g=geometry.blocks.start.lines;
  check(equal(g,[
    constOp("z",0),constOp("m7",7),constOp("m15",15),constOp("span",16376),constOp("extent",160),constOp("limit",1073741824),
    "fr:u64 = bit.and(frame,m15)","tr:u64 = bit.and(top,m7)","fa:bool = compare.eq(fr,z)","ta:bool = compare.eq(tr,z)","nz:bool = compare.ne(frame,z)",
    "tl:bool = compare.gt(top,span)","th:bool = compare.le(top,limit)","lo:u64 = int.sub.wrap(top,span)","low:bool = compare.ge(frame,lo)","high:bool = compare.le(frame,top)",
    "room:u64 = int.sub.wrap(top,frame)","fits:bool = compare.ge(room,extent)","a:bool = bool.and(fa,ta)","b:bool = bool.and(nz,tl)","d:bool = bool.and(th,low)",
    "e:bool = bool.and(high,fits)","f:bool = bool.and(a,b)","g:bool = bool.and(d,e)","valid:bool = bool.and(f,g)","branch valid yes() no()"
  ]),"complete f9 unsigned arithmetic and conjunction");
  const parentOps=new Set(parent.order.flatMap(n=>parent.functions[n].blockOrder.flatMap(b=>parent.functions[n].blocks[b].ops.map(o=>o.op))));
  for(const block of f.blockOrder)for(const op of f.blocks[block].ops)check(parentOps.has(op.op),"no new operation "+op.op);
  for(const line of ['span:u64 = const() {"value":16376}','extent:u64 = const() {"value":160}','limit:u64 = const() {"value":1073741824}',"fa:bool = compare.eq(fr,z)","ta:bool = compare.eq(tr,z)","nz:bool = compare.ne(frame,z)","tl:bool = compare.gt(top,span)","th:bool = compare.le(top,limit)","lo:u64 = int.sub.wrap(top,span)","low:bool = compare.ge(frame,lo)","high:bool = compare.le(frame,top)","room:u64 = int.sub.wrap(top,frame)","fits:bool = compare.ge(room,extent)","valid:bool = bool.and(f,g)","branch valid yes() no()"])check(g.includes(line),"f9 numeric predicate "+line);
  check(geometry.blocks.yes.lines.at(-1)==="ret(one)"&&geometry.blocks.no.lines.at(-1)==="ret(zero)","f9 numeric results");
  const readOrder=[120,144,128,152,136,...Array.from({length:15},(_,j)=>112-8*j)];
  check(f.calls.length===21&&f.calls[0].function==="f9"&&f.calls.slice(1).every(c=>c.function==="f7"),"one geometry and20 frame observations");
  const offsets=f.calls.slice(1).map(c=>JSON.parse(f.blocks[c.block].ops.find(x=>x.lhs==="offset").attr).value);
  check(equal(offsets,readOrder)&&new Set(offsets).size===20,"exact complete twenty-word order");
  const vertices=f.blockOrder,predecessors=Object.fromEntries(vertices.map(n=>[n,[]]));
  for(const n of vertices)for(const e of f.blocks[n].edges)predecessors[e.target].push(n);
  const dom={};for(const n of vertices)dom[n]=new Set(n==="start"?["start"]:vertices);
  let changed=true;while(changed){changed=false;for(const n of vertices.filter(n=>n!=="start")){const ps=predecessors[n];check(ps.length>0,"reachable predecessor "+n);const next=new Set(vertices.filter(x=>ps.every(p=>dom[p].has(x))));next.add(n);if(next.size!==dom[n].size||[...next].some(x=>!dom[n].has(x))){dom[n]=next;changed=true;}}}
  for(const call of f.calls.slice(1))for(const n of ["start","geometry","exact_address"])check(dom[call.block].has(n),"numeric dominator "+call.block+"/"+n);
  for(const n of ["start","geometry","exact_address"])check(f.blocks[n].edges[1].target==="no","numeric failure before all f7 "+n);
  const closure=[],active=new Set(),costs={};
  function cost(name){if(costs[name])return costs[name];check(!active.has(name),"call DAG");active.add(name);const fn=child.functions[name],seen=new Set(),visiting=new Set();
    function visit(b){check(!visiting.has(b),"reachable block DAG "+name+"/"+b);if(seen.has(b))return;visiting.add(b);for(const e of fn.blocks[b].edges)visit(e.target);visiting.delete(b);seen.add(b);}
    visit(fn.entry);check(seen.size===fn.blockOrder.length,"closure has no unexamined block "+name);
    const callees=fn.calls.map(c=>cost(c.function));const out={instructions:fn.localIR+callees.reduce((n,x)=>n+x.instructions,0),blocks:fn.localBlocks+callees.reduce((n,x)=>n+x.blocks,0),depth:1+Math.max(0,...callees.map(x=>x.depth))};costs[name]=out;active.delete(name);closure.push(name);return out;
  }
  const bound=cost("f27");
  check(equal([...closure].sort((a,b)=>Number(a.slice(1))-Number(b.slice(1))),["f7","f9","f27"]),"only original numeric and CAS helpers reachable");
  check(equal(bound,{instructions:252,blocks:49,depth:2}),"conservative complete-block bound");
  check(bound.instructions<=65536&&bound.blocks<=8192&&bound.depth<=4,"unchanged execution upper limits");
  check(f.localIR===142&&f.localBlocks===26&&f.maxWords===5,"new-function local shape");
  check(equal(abi.limits.entry_cost,bound)&&abi.limits.entry_max_atomic_RMW===20,"ABI cost identity");
  for(const [k,v]of Object.entries({instruction_fuel:65536,block_fuel:8192,call_frame_limit:4,compiler_parameter_words:16,block_instruction_limit:64,source_bytes_limit:131072,ordinary_VM_compatibility_claimed:false,retained_66_line_exception:false}))check(abi.limits[k]===v,"unchanged ABI limit "+k);
  check(equal(abi.frame.read_order,readOrder)&&abi.frame.bytes===160&&abi.frame.saved_IF_not_full_terminal_mask===true&&abi.memory.read_write_mapping_required===true,"exact memory scope");
  const body=T.caller.slice(T.caller.indexOf("owner_lease_enter_held:"),T.caller.indexOf("capture_checked:"));
  check(body.length>0&&body.includes("movq active_task(%rip),%rax")&&body.includes("testq $1,owner_lease_prior(%rip)"),"caller owns generation-to-task mapping");
  for(let task=0;task<2;task++)for(const part of ["movq 120(%rbp),%rax","cmpq $task"+task+"_loop,%rax\n    jb owner_lease_quarantine","cmpq $task"+task+"_end,%rax\n    jae owner_lease_quarantine","cmpq $task"+task+"_stack_top,144(%rbp)\n    jne owner_lease_quarantine","leaq task"+task+"_stack_top-160(%rip),%rdx\n    cmpq %rdx,%rbp\n    jne owner_lease_quarantine"])check(body.includes(part),"actual caller task/range "+task+"/"+part);
  for(const part of ["cmpq $0x18,128(%rbp)\n    jne owner_lease_quarantine","cmpq $0x10,152(%rbp)\n    jne owner_lease_quarantine","testq $0x200,136(%rbp)\n    jz owner_lease_quarantine"])check(body.includes(part),"actual saved-field predicate "+part);
  const literals=[];
  for(let task=0;task<2;task++){
    const region=body.slice(body.indexOf("capture_task"+task+":")).split("jmp capture_checked")[0];
    const pairs=[...region.matchAll(/cmpq \$([0-9]+),([0-9]+)\(%rbp\)\n    jne owner_lease_quarantine/g)].map(x=>({offset:Number(x[2]),value:x[1]}));
    check(pairs.length===15,"all actual GPR comparisons "+task);
    pairs.forEach((x,j)=>check(x.offset===112-8*j&&BigInt(x.value)===(task===0?1048577n:2097153n)+273n*BigInt(j),"full original GPR value "+task+"/"+j));
    check(BigInt(pairs[14].value)<(1n<<64n),"all fixed GPR increments cannot wrap "+task);literals.push(pairs);
  }
  return {parent,child,literals,readOrder,typeCount,retained,cost:bound,unit:{functions:28,blocks,static_IR:ir,max_assignment_instructions:maxAssignments,max_parameter_words:maxWords,source_bytes:95522},f27:{local_IR:142,local_blocks:26,physical_argument_words:5,closure:["f7","f9","f27"],max_atomic_RMW:20},inverse_coordinate_rule:"Both offsets refer to the immutable parent. Apply spans in descending parent offset; reverse with cumulative preceding length deltas.",original_assembly_region_identity:I.identity(body)};
}),observe=(function independentCurrentFrameBytes(input, changesBeforeRead = []) {
  const MAX=(1n<<64n)-1n,LIMIT=1n<<30n;
  function u64(x){if(typeof x!=="string"||!/^(0|[1-9][0-9]*)$/.test(x)||BigInt(x)>MAX)throw Error("canonical full-u64 input");return BigInt(x);}
  const current=u64(input.current),top=u64(input.stack_top),begin=u64(input.code_begin),end=u64(input.code_end),task=u64(input.task_index);
  if(typeof input.frame_bytes_le_hex!=="string"||!/^[0-9a-f]{320}$/.test(input.frame_bytes_le_hex))throw Error("complete little-endian frame");
  const bytes=Array.from({length:160},(_,i)=>parseInt(input.frame_bytes_le_hex.slice(i*2,i*2+2),16));
  const accesses=[],externalEvents=[];
  const hex=()=>bytes.map(x=>x.toString(16).padStart(2,"0")).join("");
  const done=(code,reason)=>({code:String(code),reason,accesses,same_value_writebacks:accesses.filter(x=>x.matched_zero).length,changed_value_writebacks:0,external_events:externalEvents,final_hex:hex()});
  if(task>1n||begin===0n||begin>=end||end>LIMIT)return done(0,"numeric.code_task");
  if(current===0n||(current&15n)!==0n||(top&7n)!==0n||top<=16376n||top>LIMIT||current<top-16376n||current>top||top-current<160n)return done(0,"numeric.geometry");
  if(current!==top-160n)return done(0,"numeric.exact");
  function word(offset){
    for(const change of changesBeforeRead.filter(c=>c.at===accesses.length)){
      if(!Number.isInteger(change.offset)||change.offset<0||change.offset>152||change.offset%8)throw Error("synthetic word mutation");
      let value=u64(change.value);for(let i=0;i<8;i++){bytes[change.offset+i]=Number(value&255n);value>>=8n;}
      externalEvents.push({before_observation:accesses.length,offset:change.offset,value:change.value});
    }
    let value=0n;for(let i=7;i>=0;i--)value=(value<<8n)|BigInt(bytes[offset+i]);
    const address=current+BigInt(offset);
    if(address>MAX-7n||address+7n>=top)throw Error("independent extent proof");
    accesses.push({offset,address:String(address),observed:String(value),matched_zero:value===0n});
    return value;
  }
  let value=word(120);if(value<begin||value>=end)return done(0,"data.rip");
  if(word(144)!==top)return done(0,"data.rsp");
  if(word(128)!==24n)return done(0,"data.cs");
  if(word(152)!==16n)return done(0,"data.ss");
  if((word(136)&512n)===0n)return done(0,"data.saved_if");
  const base=task===0n?1048577n:2097153n;
  for(let j=0;j<15;j++)if(word(112-8*j)!==base+273n*BigInt(j))return done(0,"data.gpr"+j);
  return done(1,"accepted");
}),conjunction=(function independentAssemblyConjunction(input,literals) {
  const MAX=(1n<<64n)-1n,keys=["current","stack_top","code_begin","code_end","task_index"];
  for(const k of keys)if(typeof input[k]!=="string"||!/^(0|[1-9][0-9]*)$/.test(input[k])||BigInt(input[k])>MAX)throw Error("word-spec u64");
  const current=BigInt(input.current),top=BigInt(input.stack_top),begin=BigInt(input.code_begin),end=BigInt(input.code_end),task=BigInt(input.task_index);
  if(task>1n||begin===0n||end>1073741824n||begin>=end||top<=16376n||top>1073741824n||top%16n!==0n||current!==top-160n)return "0";
  const w=input.frame_words.map(x=>BigInt(x));
  return w[15]>=begin&&w[15]<end&&w[18]===top&&w[16]===24n&&w[19]===16n&&(w[17]&512n)!==0n&&literals[Number(task)].every(x=>w[x.offset/8]===BigInt(x.value))?"1":"0";
}),dataReview=(function inspectCurrentFrameData(T,I,sourceReview,observe,conjunction,check){
  const fixture=JSON.parse(T.cases),abi=JSON.parse(T.abi),historical=JSON.parse(T.isa_reference);
  const eq=(a,b)=>I.canonical(a)===I.canonical(b),MAX=(1n<<64n)-1n;
  check(fixture.cases.length===438&&fixture.summary.each_case_full_160_bytes===true,"438 complete fixed frames");
  check(eq(fixture.original_GPR_literals,sourceReview.literals),"fixture literals equal real assembly");
  check(eq(fixture.isa_address_table,historical.nested_same_stack_capture_arithmetic),"all32 original corrected ISA rows preserved");
  const ids=new Set(),rows=[],byKind={},byReason={};let ones=0,numericZero=0,total=0,zeroWrites=0,maxObservations=0,wordComparisons=0;
  const u64=x=>typeof x==="string"&&/^(0|[1-9][0-9]*)$/.test(x)&&BigInt(x)<=MAX;
  const decode=hex=>Array.from({length:20},(_,j)=>{let x=0n;for(let k=7;k>=0;k--)x=(x<<8n)|BigInt(parseInt(hex.slice((8*j+k)*2,(8*j+k+1)*2),16));return String(x);});
  for(let ordinal=0;ordinal<fixture.cases.length;ordinal++){
    const c=fixture.cases[ordinal],input=c.input;
    check(c.ordinal===ordinal&&!ids.has(c.id),"original ordinal and unique label "+ordinal);ids.add(c.id);
    check(eq(Object.keys(input).sort(),["code_begin","code_end","current","frame_bytes_le_hex","frame_words","stack_top","task_index"]),"complete input fields "+ordinal);
    for(const k of ["current","stack_top","code_begin","code_end","task_index"])check(u64(input[k]),"full-u64 argument "+ordinal+"/"+k);
    check(/^[0-9a-f]{320}$/.test(input.frame_bytes_le_hex)&&input.frame_words.length===20,"complete160bytes "+ordinal);
    const words=decode(input.frame_bytes_le_hex);
    for(let j=0;j<20;j++){check(u64(input.frame_words[j])&&words[j]===input.frame_words[j],"byte/word equality "+ordinal+"/"+j);wordComparisons++;}
    const r=observe(input),wordResult=conjunction(input,sourceReview.literals);
    check(r.code===wordResult,"independent byte and assembly conjunction "+ordinal);
    check(r.final_hex===input.frame_bytes_le_hex&&r.changed_value_writebacks===0&&r.external_events.length===0,"stable data unchanged "+ordinal);
    check(r.accesses.length<=20&&eq(r.accesses.map(a=>a.offset),sourceReview.readOrder.slice(0,r.accesses.length)),"short-circuit exact order "+ordinal);
    check(r.same_value_writebacks===r.accesses.filter(x=>x.observed==="0").length,"CAS match write accounting "+ordinal);
    check((r.accesses.length===0)===r.reason.startsWith("numeric."),"numeric refusal zero access "+ordinal);
    check((r.code==="1")=== (r.reason==="accepted"),"ordinary results distinguished "+ordinal);
    if(r.code==="1")check(r.accesses.length===20,"all words before acceptance "+ordinal);
    for(let j=0;j<r.accesses.length;j++){
      const a=r.accesses[j],address=BigInt(a.address),top=BigInt(input.stack_top);
      check(a.observed===words[a.offset/8],"complete observed u64 "+ordinal+"/"+j);
      check(address===BigInt(input.current)+BigInt(a.offset)&&address%8n===0n,"address and alignment "+ordinal+"/"+j);
      check(address>=BigInt(input.current)&&address<=MAX-7n&&address+7n<top&&top<=1073741824n,"full eight-byte extent no overflow "+ordinal+"/"+j);
      check(a.matched_zero===(a.observed==="0"),"same-value CAS is still a write effect "+ordinal+"/"+j);
    }
    const current=BigInt(input.current),top=BigInt(input.stack_top);
    if(r.accesses.length)check(current===top-160n&&top%16n===0n&&top>16376n,"exact current implies aligned top "+ordinal);
    ones+=r.code==="1";numericZero+=r.accesses.length===0;total+=r.accesses.length;zeroWrites+=r.same_value_writebacks;maxObservations=Math.max(maxObservations,r.accesses.length);
    byKind[c.kind]=(byKind[c.kind]||0)+1;byReason[r.reason]=(byReason[r.reason]||0)+1;
    rows.push({ordinal,id:c.id,kind:c.kind,code:r.code,reason:r.reason,atomic_observations:r.accesses.length,same_value_writebacks:r.same_value_writebacks,complete_trace_sha256:I.identity(I.canonical(r)).sha256});
  }
  const summary={cases:438,ones,zeros:438-ones,numeric_zero_access:numericZero,total_atomic_observations:total,same_value_writebacks:zeroWrites,max_atomic_observations:maxObservations,byte_word_comparisons:wordComparisons};
  check(eq(summary,{cases:438,ones:64,zeros:374,numeric_zero_access:208,total_atomic_observations:2976,same_value_writebacks:42,max_atomic_observations:20,byte_word_comparisons:8760}),"independently derived fixed-corpus summary");
  check(abi.finite_data.cases.git_blob===I.identity(T.cases).git_blob&&abi.finite_data.returns_one===ones&&abi.finite_data.returns_zero===438-ones&&abi.finite_data.preflight_zero_access===numericZero&&abi.finite_data.total_atomic_observations===total&&abi.finite_data.same_value_writebacks===zeroWrites&&abi.finite_data.subject_execution===false,"ABI matches independently derived finite counts");
  check(eq(byKind,{canonical:2,full_word:160,u64_numeric:190,rip_half_open:12,saved_IF_only:16,full_extent:14,code_domain:12,corrected_ISA_current_mismatch:32}),"fixed coverage without new large corpus");
  const isaCases=fixture.cases.filter(c=>c.kind==="corrected_ISA_current_mismatch");
  check(isaCases.length===32,"32 complete corrected-address inputs");
  const isaRows=[];
  fixture.isa_address_table.forEach((r,i)=>{
    const fresh=BigInt(r.required_fresh_frame),intermediate=fresh+8n*BigInt(r.popped_words),nested=(intermediate&~15n)-160n,c=isaCases[i],result=observe(c.input);
    check(r.old_slot===Math.floor(i/16)&&r.popped_words===i%16,"ISA row ordering "+i);
    check(String(intermediate)===r.intermediate_rsp&&String(nested)===r.hypothetical_nested_frame&&nested%16n===0n,"actual align-down16 push arithmetic "+i);
    check(nested<fresh&&fresh-nested>=48n&&fresh-nested<=160n,"all nested addresses differ "+i);
    check(c.input.current===String(nested)&&BigInt(c.input.stack_top)-160n===fresh&&c.input.task_index===String(1-r.old_slot),"full fixed nested tuple "+i);
    check(result.code==="0"&&result.accesses.length===0&&r.rejected_by_exact_address===true,"exact mismatch rejects without CAS "+i);
    isaRows.push({old_slot:r.old_slot,popped_words:r.popped_words,delta:String(nested-fresh),code:result.code,atomic_observations:0});
  });
  const clone=x=>JSON.parse(JSON.stringify(x)),base=clone(fixture.cases.find(c=>c.id==="task0.canonical").input);
  function changedWord(input,index,value){const x=clone(input),w=x.frame_words.map(BigInt);w[index]=BigInt(value);x.frame_words=w.map(String);x.frame_bytes_le_hex=w.map(v=>{let out="";for(let j=0;j<8;j++){out+=Number(v&255n).toString(16).padStart(2,"0");v>>=8n;}return out;}).join("");return x;}
  const widthChecks=[];
  for(const key of ["current","stack_top","code_begin","code_end","task_index"]){
    const x=clone(base);x[key]=String(BigInt(x[key])+(1n<<32n));const r=observe(x);
    check(r.code==="0"&&r.accesses.length===0,"same low32 argument cannot replace full-u64 "+key);widthChecks.push({field:key,result:r.code,observations:r.accesses.length});
  }
  for(const index of [15,18,16,19,14]){
    const x=changedWord(base,index,BigInt(base.frame_words[index])+(1n<<32n)),r=observe(x);
    check(r.code==="0"&&r.accesses.length>0,"high32 frame value must not truncate "+index);widthChecks.push({word:index,result:r.code,observations:r.accesses.length});
  }
  const wideFlags=changedWord(base,17,MAX),wideResult=observe(wideFlags);
  check(wideResult.code==="1"&&wideResult.accesses.length===20,"saved IF is intentionally not full terminal-mask validation");
  const zeroRip=changedWord(base,15,0n),zeroResult=observe(zeroRip);
  check(zeroResult.code==="0"&&zeroResult.accesses.length===1&&zeroResult.same_value_writebacks===1&&zeroResult.final_hex===zeroRip.frame_bytes_le_hex,"same-value CAS write cannot be called readonly");
  const inconsistent=changedWord(base,16,0n);
  const edits=[{at:1,offset:120,value:base.code_end},{at:1,offset:128,value:"24"}],observed=observe(inconsistent,edits);
  const finalInput=clone(inconsistent);finalInput.frame_bytes_le_hex=observed.final_hex;finalInput.frame_words=decode(observed.final_hex);
  const beforeConjunction=conjunction(inconsistent,sourceReview.literals),afterConjunction=conjunction(finalInput,sourceReview.literals);
  check(beforeConjunction==="0"&&afterConjunction==="0"&&observed.code==="1"&&observed.accesses.length===20,"changing writer can defeat atomic-snapshot interpretation");
  check(observed.accesses[0].observed===base.frame_words[15]&&observed.accesses[2].observed==="24","counterexample uses sequential observed values only");
  return {summary,coverage_by_kind:byKind,refusals_by_reason:byReason,rows,corrected_ISA_rows:isaRows,finite_counterexamples:{full_u64_vs_low32:widthChecks,saved_flags_scope:{value:String(MAX),return:wideResult.code,interpretation:"Only saved IF is checked; final terminal-mask and live-state duties stay external."},same_value_write:{return:zeroResult.code,observations:1,matched_zero_writebacks:1,changed_bytes:0},non_atomic_snapshot:{input_identity:I.identity(I.canonical(inconsistent)),changes_before_reads:edits,initial_conjunction:beforeConjunction,final_conjunction:afterConjunction,observed_return:observed.code,complete_trace_identity:I.identity(I.canonical(observed)),physical_execution:false}},numeric_equivalence:"With exact current=top-160, f9 is equivalent to 16376<top<=2^30 and top%16=0. Then current>0, current>=top-16376, current<=top and top-current=160. Every eight-byte access ends below top; no admitted addition or subtraction wraps.",trace_scope:"Independent finite BigInt/byte mathematics. CAS observations and matched-zero writebacks are model events, not measured hardware events."};
});
  let phase="inputs",checks=0;const counts={},check=(ok,label)=>{if(!ok)throw Error("f27 independent "+phase+": "+label);checks++;counts[phase]=(counts[phase]||0)+1;};
  check(I.canonical(Object.keys(T).sort())===I.canonical(Object.keys(expected).sort()),"exact nine complete inputs");
  for(const role of Object.keys(expected)){check(typeof T[role]==="string","complete text "+role);check(I.canonical(I.identity(T[role]))===I.canonical(expected[role]),"complete identity "+role);}
  check(T.syntax_donor.includes("("+read.toString()+")"),"same complete independent text helper");
  check(T.syntax_donor.includes("("+typed.toString()+")"),"same complete independent types helper");
  check(!T.source.includes("\r")&&I.utf8(T.source).length===T.source.length,"ASCII source offsets");
  phase="source_static";const sr=sourceReview(T,I,read,typed,check);
  phase="finite_byte_and_assembly_data";const dr=dataReview(T,I,sr,observe,conjunction,check);
  phase="boundaries";
  const abi=JSON.parse(T.abi);
  check(abi.entry.returns.zero.includes("not a hardware-fault result")&&abi.memory.faults.includes("external"),"faults not fabricated as ordinary zero");
  check(abi.memory.same_value_writes.includes("not a readonly operation")&&abi.memory.stability.includes("not an atomic"),"RW and snapshot restrictions explicit");
  check(abi.external_obligations.some(x=>x.includes("task identity"))&&abi.external_obligations.some(x=>x.includes("No release-to-IRET")),"owner and lifetime duties remain external");
  check(T.docs.includes("old assembly read saved RIP before")&&T.docs.includes("no user CS67/SS59"),"changed refusal ordering and exact selectors explicit");
  check(abi.preservation.default_or_build_hook_added===false&&abi.preservation.new_memory_primitives===0&&abi.preservation.new_opcodes===0,"no new integration or primitive");
  return {
    schema:"heptakernel.owner-current-frame-independent-static-peer.v1",
    status:"PASS_STATIC_AND_FINITE_DATA_ONLY",
    function:"reviewOwnerCurrentFrameIndependent(T,I)",
    input_identities:expected,
    checks:{total:checks,by_phase:counts,type_SSA_checks:sr.typeCount},
    source:{identity:expected.source,parent:expected.parent,whole_inverse:expected.inverse,retained_parent_functions:sr.retained,whole_unit:sr.unit,new_entry:sr.f27,conservative_entry_cost:sr.cost,inverse_coordinate_rule:sr.inverse_coordinate_rule,original_assembly_region_identity:sr.original_assembly_region_identity},
    finite_data:dr,
    proof_scope:{
      methods:["Independent complete-text syntax/SSA/CFG/effect analysis, not the project's parser.","Independent byte decoding and ordered finite CAS mathematics.","Separate stable-word conjunction with constants extracted from the actual assembly.","Full original 27-function preservation and bidirectional two-span inverse."],
      successful_HIA_VM_compiler_native_guest_or_H_process_runs:0,
      author_model_or_author_checker_runs:0,
      raw_consumers_or_old_big_peer_replays:0,
      full_f27_input_domain_claim:"Numeric/source algebra covers full typed u64; the438 listed frame tuples are finite data checks, not exhaustive frame-state execution.",
      old_vs_new:"Value predicate correspondence on the declared stable mapped-RW domain. Invalid-pointer read order intentionally differs; CAS effects differ from plain assembly loads.",
      external:["Actual current pointer, task parity and code/stack labels must come from the real caller.","Mapped read-write frame and stable contents through subsequent use are required.","Sequential atomic observations do not form a cross-address snapshot.","Saved IF is checked here; full terminal flags and live IRQ state remain external.","No physical ownership, completion, release, reclamation, default wiring or backend execution is established."],
      pending:["Actual compiler/lowering and ordinary permitted execution qualification.","Independent review of the later caller that replaces assembly checks and calls f27/f26 separately."]
    },
    peer_construction_diagnostic:{
      kind:"Peer checker assertion convention corrected before freezing; candidate source unchanged.",
      initial_assertion:"source.split('\\n').length - 1 === 2406",
      actual_LF_count:2405,
      actual_split_length_including_final_empty_element:2406,
      replacement:"Require2405 LF,2406 split elements and final LF; retain source95522B.",
      candidate_mutations:0
    }
  };
})
