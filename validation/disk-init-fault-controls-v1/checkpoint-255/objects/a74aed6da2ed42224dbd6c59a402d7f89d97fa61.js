(function reviewDiskInitFaultControlsIndependent(T,I){
 const pins={"parent_boot":{"bytes":22787,"sha256":"06472cc9f1aa376f630af231d3003365ed4ae65abb2fe125ce4b983b56f6f5c8","git_blob":"72a5d0b86fbefcc3e7fe66412f00ffae36666eb2","mode":420},"publisher":{"bytes":7394,"sha256":"b8c099fd510fde33218c5dba184433af61a3a3b4043d53e83a663f4253ab7d79","git_blob":"59039112cbc996d08aa44ee3c02641919c02fa73","mode":420},"helper":{"bytes":2853,"sha256":"952c33c43fbdc99d8f5c613faa352d8e4e7403893442b831f13d37536931a2e8","git_blob":"60e745b538bb21e842550342e038382e6a6e9906","mode":420},"candidate_arch":{"bytes":23124,"sha256":"71a4ee3e3101c829bd54d4ffd3494f5b361561f7e2d4549ef678d84856bd0d07","git_blob":"480bec1667f9e22a69d7ffa0754dfa409397d6f5","mode":420},"inverse":{"bytes":1666,"sha256":"1f28f77660ff17e586d54e3a2e946a52992506b11140fcad825991342d75edf9","git_blob":"0792e2d8926b6c189f9a4588bfa4260778b9ef60","mode":420},"cases":{"bytes":1160957,"sha256":"80d84982a2b93233d6cdac4c8aa9efdad642ee70497532c19ca8d43c08f66f94","git_blob":"4fe67d30722d16d5a345c4da113b7afe421c3032","mode":420},"abi":{"bytes":13374,"sha256":"5b972a12da06329ac909d608681ed0157e294eb22d6508b7a8f6f54d078d0891","git_blob":"901fd22f1579d76d1ec545a3cc5ff1be053d3989","mode":420},"kernel_lowering":{"bytes":74812,"sha256":"0cf0f438bdc5673d1c717333d214cb89ece339b7481f22313bda42cc2e3f2785","git_blob":"b11dd0d02a5b3442d151289a3fd4fda35f7fcbe6","mode":420},"integer_generator":{"bytes":86483,"sha256":"3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0","git_blob":"5a509c2592420c6fcb869be2dc41da2e1630a419","mode":420},"integer_widths":{"bytes":3642,"sha256":"eb3140aed200e975f613b68b9e4d386dd3a8343596439dfa747646e93c40b555","git_blob":"d831a704c6e21eb9d2bcf145d18a229c53916b5d","mode":420},"kernel_lock":{"bytes":1063,"sha256":"a83d1048f5bbb374e7f8b4bcafee60af8b366dbda4a13df8e30150a5e259beba","git_blob":"6006df26ed5fa12b6c6373a0c3aaf6d01dc74710","mode":420},"syntax_donor":{"bytes":15938,"sha256":"f110085d87277fe0e98dca62187af80f9807db6986da1b1d412d4401a176a7e5","git_blob":"11d80d1b9c8e34ff96eb49cd985dce72193deca9","mode":420}},parse=(function readSelectedMutationSyntax(s){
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
}),types=(function inspectFaultControlTypes(parsed,check){
 const f=parsed.functions.f0;
 check(parsed.order.length===1&&parsed.order[0]==="f0","single scalar entry");
 check(f.parameters.length===3&&f.parameters.every(x=>x.type==="u64")&&f.returns==="u64","full-width ABI");
 check(JSON.stringify(f.parameters)===JSON.stringify(f.blocks.b0.parameters),"entry signature exact");
 check(JSON.stringify(f.effects)===JSON.stringify(["privilege","write","trap"]),"declared effects exact");
 for(const label of f.blockOrder){
  const b=f.blocks[label],env=new Map();for(const p of b.parameters){check(!env.has(p.name),"unique block parameter");env.set(p.name,p.type);}
  const type=x=>{check(env.has(x),"SSA visible "+label+"/"+x);return env.get(x);};
  check(b.lines.length===b.ops.length+1&&!!b.terminal,"one terminal");check(b.ops.length<=64&&b.parameters.length<=16,"unchanged block/parameter caps");
  for(const op of b.ops){
   const inputs=op.args.map(type);
   if(op.op==="const"){
    const m=/^\{"value":(0|[1-9][0-9]*)\}$/.exec(op.attr||"");check(!!m&&inputs.length===0&&["u64","u32"].includes(op.type),"exact decimal constant lexeme");
    check(BigInt(m[1])<(1n<<BigInt(op.type==="u64"?64:32)),"full constant range");
   }else if(op.op==="int.cast")check(inputs.length===1&&inputs[0]==="u64"&&op.type==="u32"&&op.attr==='{"mode":"wrap"}',"low32 cast");
   else{
    check(op.attr===null,"no unreviewed attributes");
    if(["bit.or","bit.and","int.add.wrap","int.sub.wrap","int.shr.checked"].includes(op.op))check(inputs.length===2&&inputs.every(x=>x==="u64")&&op.type==="u64","unsigned binary types");
    else if(/^compare\.(eq|gt|le|ge|lt)$/.test(op.op))check(inputs.length===2&&inputs.every(x=>x==="u64")&&op.type==="bool","full-width comparison");
    else if(op.op==="bool.and")check(inputs.length===2&&inputs.every(x=>x==="bool")&&op.type==="bool","boolean conjunction");
    else if(/^x86\.cr[0234]\.read$/.test(op.op))check(inputs.length===0&&op.type==="u64"&&f.effects.includes("privilege"),"privileged full-width control read");
    else if(op.op==="x86.mmio.write32")check(JSON.stringify(inputs)==='["u64","u32"]'&&op.lhs==="_"&&op.type===null&&f.effects.includes("privilege")&&f.effects.includes("write"),"ordinary target-address/write32 types");
    else throw Error("Unreviewed fault-control opcode "+op.op);
   }
   if(op.lhs!=="_"){check(!env.has(op.lhs),"single assignment "+op.lhs);env.set(op.lhs,op.type);}
  }
  if(b.terminal.kind==="branch")check(type(b.terminal.value)==="bool","boolean branch");
  if(b.terminal.kind==="ret")check(type(b.terminal.value)==="u64","full-width return");
  check(new RegExp("^"+b.terminal.kind+"(?: |\\()").test(b.lines.at(-1)),"terminal last");
  for(const e of b.edges){const target=f.blocks[e.target];check(!!target&&target.parameters.length===e.args.length,"CFG target arity");e.args.forEach((v,j)=>check(type(v)===target.parameters[j].type,"CFG edge type"));}
 }
 check(f.calls.length===0&&f.localIR===81&&f.localBlocks===3&&f.maxWords===3,"single-frame whole bound");
 return true;
}),inspect=(function inspectFaultControlsSource(T,I,parse,types,check){
 const eq=(a,b)=>I.canonical(a)===I.canonical(b),inv=JSON.parse(T.inverse),p=T.parent_boot,a=T.candidate_arch,f=parse(T.helper).functions.f0;
 check(inv.edits.length===1&&eq(inv.parent,I.identity(p))&&eq(inv.child,I.identity(a)),"complete inverse endpoints");
 const e=inv.edits[0];check(e.offset===13898&&p.slice(e.offset,e.offset+e.before.length)===e.before,"exact parent span");
 check(p.slice(0,e.offset)+e.after+p.slice(e.offset+e.before.length)===a,"whole forward");
 check(a.slice(e.offset,e.offset+e.after.length)===e.after&&a.slice(0,e.offset)+e.before+a.slice(e.offset+e.after.length)===p,"whole reverse");
 const oldReads=[...e.before.matchAll(/movq %cr([0234]),%rax\n    pushq %rax/g)].map(x=>"cr"+x[1]);check(eq(oldReads,["cr4","cr0","cr3","cr2"]),"old read-push order");
 const prefix=p.slice(p.indexOf("fatal_trap:\n"),e.offset),suffix=p.slice(p.indexOf("fault_publish_arguments_site:\n"));
 check(prefix===a.slice(a.indexOf("fatal_trap:\n"),e.offset)&&suffix===a.slice(a.indexOf("fault_publish_arguments_site:\n")),"all outside-frame prefix and publisher/data/BSS suffix");
 check(eq([...prefix.matchAll(/^\s+pushq %(\w+)$/gm)].map(x=>x[1]),["rax","rbx","rcx","rdx","rsi","rdi","rbp","r8","r9","r10","r11","r12","r13","r14","r15"]),"complete15 GPR pushes");
 const seam=e.after.replace(/\/\*[\s\S]*?\*\//g,"").split("\n").map(s=>s.trim()).filter(Boolean);
 check(eq(seam,["fault_controls_arguments_site:","subq $32,%rsp","movq %rsp,%rdi","leaq fault_stack(%rip),%rsi","leaq fault_top(%rip),%rdx","fault_controls_call_site:","call native_disk_init_fault_controls","fault_controls_call_return:","testq %rax,%rax","jz fault_publish_arguments_site","fault_controls_refused:","addq $32,%rsp","jmp fatal_status"]),"exact three-argument call and refusal seam");
 for(const s of ["movl $208,%esi","movl $256,%ecx","movl $512,%r9d","fault_publish_call_return:\n    addq $32,%rsp\nfault_publish_restore_return:\nfatal_status:\n    cli","movq %rax,%r8","fault_stack: .skip 16384\nfault_top:"])check(suffix.includes(s),"unchanged real suffix "+s);
 check((a.match(/call native_disk_init_fault_controls/g)||[]).length===1,"one new call no retry");
 const parsed=parse(T.helper);let typedCount=0;types(parsed,(ok,k)=>{check(ok,"SSA "+k);typedCount++;});
 check(T.helper.startsWith("hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0)\n"),"same privileged profile");
 check(T.helper.replace(/^fn f\d+\([^\n]*\n[\s\S]*?^end(?:\n|$)/gm,"").trim()===T.helper.split("\n").slice(0,2).join("\n"),"whole helper parsed as text");
 const b=f.blocks.b0,w=f.blocks.b1,r=f.blocks.b2,tree={v0:"cap",v1:"low",v2:"top"};
 const names={"bit.or":"or","bit.and":"and","int.add.wrap":"add","int.sub.wrap":"sub","bool.and":"all"};
 for(const op of b.ops){if(op.op==="const"){tree[op.lhs]=/^\{"value":([0-9]+)\}$/.exec(op.attr)[1];}else tree[op.lhs]={op:names[op.op]||op.op.replace("compare.",""),args:op.args.map(x=>tree[x])};}
 const print=t=>typeof t==="string"?t:t.op+"("+t.args.map(print).join(",")+")",atoms=t=>t&&t.op==="all"?t.args.flatMap(atoms):[print(t)];
 check(eq(atoms(tree[b.terminal.value]),["eq(and(or(or(cap,low),top),15),0)","gt(low,0)","le(top,1073741824)","gt(top,low)","eq(sub(top,low),16384)","eq(cap,sub(top,208))","ge(cap,low)","eq(add(cap,208),top)","gt(add(cap,208),cap)","gt(add(cap,32),cap)","lt(add(cap,32),top)","eq(sub(top,add(cap,32)),176)"]),"all12 guard predicates complete");
 check(eq(b.edges,[{target:"b1",args:["v0"]},{target:"b2",args:[]}])&&eq(w.parameters,[{name:"v41",type:"u64"}]),"all effects behind accepted guard");
 check(!b.ops.some(x=>x.op.startsWith("x86."))&&!r.ops.some(x=>x.op.startsWith("x86.")),"refusal body no CR/output effects");
 check(r.lines[0]==='v73:u64 = const() {"value":18446744073709551594}'&&r.lines[1]==="ret(v73)","refusal exact decimal lexical form");
 const lexical=/^\{"value":([0-9]+)\}$/.exec(r.ops[0].attr)[1];check(BigInt(lexical)===(1n<<64n)-22n&&BigInt(Number(lexical))!==BigInt(lexical),"BigInt minus22, reject rounded Number");
 check(w.ops[0].attr==='{"value":32}'&&w.ops[1].attr==='{"value":4}',"fixed shift32 and half4");
 const groups=[["cr4",24],["cr0",16],["cr3",8],["cr2",0]],storeOffsets=[];
 for(let i=0;i<4;i++){
  const [reg,off]=groups[i],[read,lo,shift,hi,offset,address,addressHi,storeLo,storeHi]=w.ops.slice(2+9*i,11+9*i);
  check(read.op==="x86."+reg+".read"&&read.args.length===0&&read.type==="u64","full sample "+reg);
  check(lo.op==="int.cast"&&lo.attr==='{"mode":"wrap"}'&&eq(lo.args,[read.lhs])&&lo.type==="u32","low32 "+reg);
  check(shift.op==="int.shr.checked"&&eq(shift.args,[read.lhs,w.ops[0].lhs])&&shift.type==="u64","unsigned high32 "+reg);
  check(hi.op==="int.cast"&&hi.attr==='{"mode":"wrap"}'&&eq(hi.args,[shift.lhs])&&hi.type==="u32","high32 cast "+reg);
  check(offset.op==="const"&&offset.attr==='{"value":'+off+'}'&&address.op==="int.add.wrap"&&eq(address.args,["v41",offset.lhs])&&addressHi.op==="int.add.wrap"&&eq(addressHi.args,[address.lhs,w.ops[1].lhs]),"original slot address "+reg);
  check(storeLo.op==="x86.mmio.write32"&&eq(storeLo.args,[address.lhs,lo.lhs])&&storeHi.op==="x86.mmio.write32"&&eq(storeHi.args,[addressHi.lhs,hi.lhs]),"low/high order before next CR "+reg);
  storeOffsets.push(off,off+4);
 }
 check(w.ops.length===39&&w.ops[38].attr==='{"value":0}'&&w.terminal.kind==="ret"&&w.terminal.value===w.ops[38].lhs,"only return0 after complete writes");
 check(eq([b.lines.length,w.lines.length,r.lines.length],[39,40,2])&&f.calls.length===0,"complete CFG cost");
 for(const s of ['capture_wanted:usize = const() {"value":208}','record_wanted:usize = const() {"value":256}','runtime_wanted:usize = const() {"value":512}','copy_bytes:usize = const() {"value":176}','source_offset:usize = const() {"value":32}','target_offset:usize = const() {"value":176}','phase:u64 = const() {"value":15}','vector_offset:usize = const() {"value":120}','error_offset:usize = const() {"value":128}','diagnostic:u64 = bit.or(shifted_vector,error)'])check(T.publisher.includes(s),"old full publisher "+s);
 return{type_SSA_checks:typedCount,source_shape:{functions:1,blocks:3,complete_block_IR:81,success_path_IR:79,refusal_path_IR:41,max_assignments:39,physical_words:3,HIA_frames:1},guard_predicates:atoms(tree[b.terminal.value]),control_read_order:oldReads,write32_offsets:storeOffsets,original176_frame_prefix_identity:I.identity(prefix),entire_preserved_suffix_identity:I.identity(suffix),whole_inverse_spans:1,refusal_lexeme:lexical};
}),inspectEffects=(function inspectFaultControlLowering(T,I,check){
 const lower=T.kernel_lowering,gen=T.integer_generator,width=T.integer_widths,lock=JSON.parse(T.kernel_lock),abi=JSON.parse(T.abi);
 for(const s of ['if token == @privilege@ or token == @atomic@:',"flag = 16 << (token - @privilege@)","flag = 2 << (token - @read@)",'if op == @x86.mmio.write32@:\n        return 28',"if op >= @x86.tlb.invlpg@ and op <= @x86.io.out32@:\n        return 16"])check(lower.includes(s),"locked effect declaration "+s);
 check(gen.includes('"read", "write", "trap"'),"base effect token order");
 check(gen.includes("require_effects(w, instruction_effects(op))"),"actual per-instruction required-effect gate");
 check((16|4|8)===28&&(28&16)===16,"privilege/write/trap mask covers all5 privileged operations");
 for(const s of ["if op >= @x86.cr0.read@ and op <= @x86.rflags.read@:","n != 0 or t != 1 or get(w, 288) != 1 or get(w, 256) != 0","12591119 + (524288 * ((17184 >> (4 * (op - @x86.cr0.read@))) & 15))","if get(w, 200) != 1 or at != 1:","if n != 2 or bt != 3 or t != 0 or get(w, 288) != 0:","load_var(o, w, 2, a, 0)","emit_bytes(o, w, 3112727954572022, 7)","emit_bytes(o, w, 649, 2)"])check(lower.includes(s),"full locked type/emission clause "+s);
 check(gen.includes('TYPES = {"u64": 1, "usize": 2, "u32": 3'),"actual scalar type numbers");
 check(width.includes("if t == 3 or t == 13:\n        width = 32")&&width.includes("width = 64"),"actual64/32 widths");
 for(const s of ["expect(s, w, @wrap@)","if n != 1 or integer_type(at) != 1 or integer_type(t) != 1:","cast_integer(o, w, t, x, at)","if t == 3:\n        emit(o, w, 137)\n        emit(o, w, 192)","width = integer_width(t)","emit(o, w, 249)","emit(o, w, width)","if signed_type(t) == 1:","emit(o, w, 232)"])check(gen.includes(s),"actual wrap/right-shift implementation "+s);
 const le=(n,k)=>Array.from({length:k},(_,i)=>Number((n>>BigInt(8*i))&255n).toString(16).padStart(2,"0")).join("");
 const crs=[0,2,3,4].map((reg,i)=>({register:"cr"+reg,packed_register:Number((17184n>>BigInt(4*i))&15n),opcode:le(12591119n+524288n*BigInt(reg),3)}));
 check(JSON.stringify(crs.map(x=>x.packed_register))==="[0,2,3,4]","packed actual CR register mapping");
 check(JSON.stringify(crs.map(x=>x.opcode))==='["0f20c0","0f20d0","0f20d8","0f20e0"]',"arithmetic decoding of existing MOV CR constants");
 check(le(649n,2)==="8902"&&le(3112727954572022n,7)==="f6c20374020f0b","existing dword store/alignment-guard literal bytes");
 check(lock.profile==="hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf"&&lock.repository==="TrillionniumFoundation/Hepta"&&lock.commit===abi.compiler_sources.commit,"locked privileged profile and original repository");
 check(abi.entry.alias_applied_or_linked===false&&abi.entry.required_future_symbol_alias.f0==="native_disk_init_fault_controls","link alias remains unqualified");
 check(abi.capture.atomic64_replacement_claimed===false&&abi.capture.atomic_CR_snapshot_claimed===false&&abi.capture.exclusive_no_concurrent_observer_required===true,"split-store and snapshot exclusions");
 return{declared_mask:28,CR_read_required_mask:16,write32_required_mask:28,actual_primitive_types:{CR_read:"()->u64",write32:"(u64,u32)->void"},source_literal_bytes:crs,dword_store:"8902",alignment_guard:"f6c20374020f0b",source_read_scope:"Read immutable implementation text only. No generator, lowering, compiler, assembler or machine code was executed.",kernel_lowering_GET_repository:"TrillionniumFoundation/Hepta",prior_HeptaKernel_GET:"Real404 NOT_FOUND preserved separately; no successful response fabricated."};
}),model=(function independentFaultControlsData(input){
 const MAX=(1n<<64n)-1n,M32=(1n<<32n)-1n,u=x=>{if(typeof x!=="string"||!/^(0|[1-9][0-9]*)$/.test(x)||BigInt(x)>MAX)throw Error("full decimal u64");return BigInt(x);};
 const bytes=(h,n)=>{if(typeof h!=="string"||!new RegExp("^[0-9a-f]{"+n*2+"}$").test(h))throw Error("complete bytes");return Array.from({length:n},(_,i)=>parseInt(h.slice(2*i,2*i+2),16));},hex=b=>b.map(x=>x.toString(16).padStart(2,"0")).join("");
 if(!Array.isArray(input.arguments)||input.arguments.length!==3)throw Error("three arguments");
 const [cap,low,top]=input.arguments.map(u),wrap=x=>x&MAX;
 const predicates=[((cap|low|top)&15n)===0n,low>0n,top<=1073741824n,top>low,wrap(top-low)===16384n,cap===wrap(top-208n),cap>=low,wrap(cap+208n)===top,wrap(cap+208n)>cap,wrap(cap+32n)>cap,wrap(cap+32n)<top,wrap(top-wrap(cap+32n))===176n],admitted=predicates.every(Boolean);
 const prefix=bytes(input.prefix_before_hex,32),frame=bytes(input.frame176_hex,176),record=bytes(input.record256_before_hex,256),runtime=bytes(input.runtime512_before_hex,512);
 const regs=Object.fromEntries(["cr0","cr2","cr3","cr4"].map(k=>[k,u(input.registers[k])])),crReads=[],writes32=[],events=[];
 if(admitted)for(const [reg,off]of [["cr4",24],["cr0",16],["cr3",8],["cr2",0]]){
  const value=regs[reg];crReads.push({register:reg,value:String(value)});events.push(["read_control",reg,String(value)]);
  for(const [delta,part]of [[0,value&M32],[4,value>>32n]]){
   const at=off+delta,address=cap+BigInt(at),four=[];let t=part;
   for(let b=0;b<4;b++){const byte=Number(t&255n);four.push(byte);prefix[at+b]=byte;t>>=8n;}
   writes32.push({offset:at,address:String(address),value:String(part),bytes:four,prefix_after_hex:hex(prefix)});events.push(["write32",String(address),String(part)]);
  }
 }
 const helperReturn=admitted?"0":String(MAX-21n);let finalStatus=helperReturn,publisherCalls=0;
 if(admitted){
  publisherCalls=1;for(let i=0;i<176;i++)record[i]=frame[i];for(let i=0;i<32;i++)record[176+i]=prefix[i];for(let i=0;i<8;i++)runtime[16+i]=i===0?15:0;
  const word=o=>{let v=0n;for(let k=7;k>=0;k--)v=(v<<8n)|BigInt(record[o+k]);return v;};finalStatus=String(((word(120)<<32n)&MAX)|word(128));
 }
 return{admitted,predicates,helper_return:helperReturn,final_fatal_status:finalStatus,control_reads:crReads,write32_events:writes32,events,publisher_calls:publisherCalls,prefix_after_hex:hex(prefix),frame176_after_hex:hex(frame),record256_after_hex:hex(record),runtime512_after_hex:hex(runtime),helper_control_byte_writes:admitted?32:0,publisher_logical_byte_writes:admitted?216:0,compiler_private_stack_writes_not_counted:true};
}),direct=(function independentOriginalReadPushLayout(input){
 const U=x=>BigInt(x),cap=U(input.arguments[0]),low=U(input.arguments[1]),top=U(input.arguments[2]),admitted=low>0n&&low%16n===0n&&top===low+16384n&&top<=1073741824n&&cap===top-208n;
 const encode8=v=>{let s="";for(let k=0;k<8;k++){s+=Number(v&255n).toString(16).padStart(2,"0");v>>=8n;}return s;};
 const controlHex=["cr2","cr3","cr0","cr4"].map(k=>encode8(U(input.registers[k]))).join(""),prefix=admitted?controlHex:input.prefix_before_hex;
 const record=admitted?input.frame176_hex+prefix+input.record256_before_hex.slice(416):input.record256_before_hex,runtime=admitted?input.runtime512_before_hex.slice(0,32)+encode8(15n)+input.runtime512_before_hex.slice(48):input.runtime512_before_hex;
 const word=o=>BigInt("0x"+input.frame176_hex.slice(o*2,(o+8)*2).match(/../g).reverse().join("")),status=admitted?String(BigInt.asUintN(64,word(120)*4294967296n)|word(128)):"18446744073709551594";
 return{admitted,prefix_after_hex:prefix,frame176_after_hex:input.frame176_hex,record256_after_hex:record,runtime512_after_hex:runtime,final_fatal_status:status};
}),inspectData=(function inspectFaultControlsData(T,I,model,direct,check){
 const fixture=JSON.parse(T.cases),abi=JSON.parse(T.abi),same=(a,b)=>I.canonical(a)===I.canonical(b),MAX=(1n<<64n)-1n,u64=x=>typeof x==="string"&&/^(0|[1-9][0-9]*)$/.test(x)&&BigInt(x)<=MAX;
 check(fixture.cases.length===457&&fixture.conditional_reference_stack.actual_linked_addresses_claimed===false,"457 full conditional input tuples");
 const rows=[],seen=new Set(),bits=new Set(),diagnostics=new Set(),kinds={};let accepted=0,refused=0,reads=0,writes=0;
 const enc32=n=>Array.from({length:4},(_,i)=>Number((n>>BigInt(i*8))&255n).toString(16).padStart(2,"0")).join("");
 const word=(hex,o)=>BigInt("0x"+hex.slice(o*2,(o+8)*2).match(/../g).reverse().join(""));
 for(let ordinal=0;ordinal<fixture.cases.length;ordinal++){
  const c=fixture.cases[ordinal],x=c.input;
  check(c.ordinal===ordinal&&c.id===x.id&&!seen.has(c.id),"original ordinal/id "+ordinal);seen.add(c.id);kinds[c.kind]=(kinds[c.kind]||0)+1;
  check(same(Object.keys(x).sort(),["arguments","frame176_hex","id","prefix_before_hex","record256_before_hex","registers","runtime512_before_hex"]),"complete actual input fields "+ordinal);
  check(x.arguments.length===3&&x.arguments.every(u64),"full-u64 three arguments "+ordinal);
  check(same(Object.keys(x.registers).sort(),["cr0","cr2","cr3","cr4"])&&Object.values(x.registers).every(u64),"all four full-u64 register samples "+ordinal);
  for(const [k,n]of [["frame176_hex",176],["prefix_before_hex",32],["record256_before_hex",256],["runtime512_before_hex",512]])check(new RegExp("^[0-9a-f]{"+2*n+"}$").test(x[k]),"complete byte image "+ordinal+"/"+k);
  const r=model(x),d=direct(x);for(const k of Object.keys(d))check(r[k]===d[k],"independent old push/publisher bytes "+ordinal+"/"+k);
  check(r.frame176_after_hex===x.frame176_hex,"original176B untouched "+ordinal);
  check(r.record256_after_hex.slice(416)===x.record256_before_hex.slice(416),"record tail48B unchanged "+ordinal);
  check(r.runtime512_after_hex.slice(0,32)===x.runtime512_before_hex.slice(0,32)&&r.runtime512_after_hex.slice(48)===x.runtime512_before_hex.slice(48),"runtime outside phase unchanged "+ordinal);
  if(r.admitted){
   accepted++;check(r.helper_return==="0"&&r.publisher_calls===1&&r.control_reads.length===4&&r.write32_events.length===8,"complete success counts "+ordinal);
   check(same(r.control_reads.map(v=>v.register),["cr4","cr0","cr3","cr2"]),"actual CR order "+ordinal);
   check(same(r.events.map(v=>v[0]),Array.from({length:4},()=>["read_control","write32","write32"]).flat()),"per-register write/read sequencing "+ordinal);
   const cap=BigInt(x.arguments[0]),top=BigInt(x.arguments[2]),low=BigInt(x.arguments[1]);check(cap===top-208n&&top-low===16384n&&cap+32n===top-176n,"full transport arithmetic "+ordinal);
   let prior=x.prefix_before_hex;
   r.control_reads.forEach(z=>check(z.value===x.registers[z.register],"same full sample "+ordinal+"/"+z.register));
   r.write32_events.forEach((event,j)=>{
    const address=BigInt(event.address),v=BigInt(event.value),reg=["cr4","cr0","cr3","cr2"][Math.floor(j/2)],full=BigInt(x.registers[reg]);
    check(event.offset===[24,28,16,20,8,12,0,4][j]&&address===cap+BigInt(event.offset)&&address%4n===0n,"exact dword address "+ordinal+"/"+j);
    check(v===(j%2===0?full&((1n<<32n)-1n):full>>32n)&&v<(1n<<32n),"full low/high split "+ordinal+"/"+j);
    check(address>=cap&&address+3n<cap+32n&&cap+32n<top&&top<=1073741824n,"entire write no overflow and no frame overlap "+ordinal+"/"+j);
    const after=prior.slice(0,event.offset*2)+enc32(v)+prior.slice((event.offset+4)*2);
    check(after===event.prefix_after_hex,"complete intermediate32B image "+ordinal+"/"+j);
    check(event.bytes.map(b=>b.toString(16).padStart(2,"0")).join("")===enc32(v),"exact four little-endian bytes "+ordinal+"/"+j);prior=after;
   });
   check(prior===r.prefix_after_hex&&r.helper_control_byte_writes===32&&r.publisher_logical_byte_writes===216,"complete body/publication counts "+ordinal);
  }else{
   refused++;check(r.helper_return==="18446744073709551594"&&r.control_reads.length===0&&r.write32_events.length===0&&r.events.length===0&&r.publisher_calls===0,"ordinary body refusal before effect "+ordinal);
   check(r.prefix_after_hex===x.prefix_before_hex&&r.record256_after_hex===x.record256_before_hex&&r.runtime512_after_hex===x.runtime512_before_hex,"refusal outputs unchanged "+ordinal);
  }
  check(r.compiler_private_stack_writes_not_counted===true,"zero-body effects do not mean zero machine stack writes "+ordinal);
  if(c.kind==="all64_control_bits"){const m=/^(cr[0234]):single-bit:([0-9]+)$/.exec(c.id);check(!!m&&Number(m[2])<64&&BigInt(x.registers[m[1]])===(1n<<BigInt(m[2]))&&r.admitted,"all64 bit witness "+ordinal);bits.add(m[1]+":"+m[2]);}
  if(c.kind==="full_u64_vector_error"){const m=/^diagnostic:([0-9]+):([0-9]+)$/.exec(c.id);check(!!m&&word(x.frame176_hex,120)===BigInt(m[1])&&word(x.frame176_hex,128)===BigInt(m[2]),"full lexical vector/error pair "+ordinal);check(r.final_fatal_status===String(BigInt.asUintN(64,BigInt(m[1])<<32n)|BigInt(m[2])),"full-u64 diagnostic without error truncation "+ordinal);diagnostics.add(m[1]+":"+m[2]);}
  reads+=r.control_reads.length;writes+=r.write32_events.length;
  rows.push({ordinal,id:c.id,kind:c.kind,helper_return:r.helper_return,final_fatal_status:r.final_fatal_status,CR_reads:r.control_reads.length,write32_count:r.write32_events.length,final_prefix_hex:r.prefix_after_hex,complete_model_trace_sha256:I.identity(I.canonical(r)).sha256});
 }
 check(accepted===332&&refused===125&&reads===1328&&writes===2656&&bits.size===256&&diagnostics.size===42,"independent complete data counts");
 check(same(kinds,{canonical:1,valid_extent:5,u64_argument_boundary:120,joint_arithmetic_boundary:5,all64_control_bits:256,full_u64_control_pattern:28,full_u64_vector_error:42}),"original cohort census");
 check(abi.finite_data.count===457&&abi.finite_data.accepted===accepted&&abi.finite_data.ordinary_refusals===refused&&abi.finite_data.all64_CR_bits===bits.size&&abi.finite_data.full_u64_vector_error_pairs===diagnostics.size,"ABI data fields checked independently");
 const canonical=fixture.cases[0].input,example=model(canonical),first=example.write32_events[0].prefix_after_hex;
 check(first!==example.prefix_after_hex&&first.slice(0,48)===canonical.prefix_before_hex.slice(0,48)&&first.slice(56)===canonical.prefix_before_hex.slice(56),"half-written prefix concrete counterexample");
 check(word(first,24)!==BigInt(canonical.registers.cr4)&&word(example.prefix_after_hex,24)===BigInt(canonical.registers.cr4),"non-atomic64 intermediate word");
 return{summary:{cases:457,accepted,ordinary_refusals:refused,CR_reads:reads,write32_events:writes,helper_logical_bytes:writes*4,publisher_calls:accepted,original_frame_bytes:176,control_bits_checked:bits.size,full_u64_vector_error_pairs:diagnostics.size},coverage:kinds,rows,partial_write_counterexample:{case_id:fixture.cases[0].id,prefix_before:canonical.prefix_before_hex,after_first_low32:first,after_all_eight_writes:example.prefix_after_hex,observed_CR4_word_after_first:String(word(first,24)),wanted_CR4_word:canonical.registers.cr4,hardware_fault_simulated:false,ordinary_return_after_partial_write_claimed:false,required:"Exclusive no-observer prefix and fault-free writes; a hardware fault can retain a partial prefix and is not ordinary -22."},numeric_proof:"The12 guards are equivalent to low>0, low%16=0, top=low+16384<=2^30 and cap=top-208. Every accepted store covers four bytes in[cap,cap+32), while the original176B begins atcap+32. No accepted arithmetic wraps.",scope:"Finite pure data only. Register bit patterns are serializer inputs, not claims that actual hardware can realize every pattern. Wrapper/prologue/private-stack events and native faults are not counted."};
});
 let phase="inputs",total=0;const counts={},check=(ok,k)=>{if(!ok)throw Error("fault-controls independent "+phase+": "+k);total++;counts[phase]=(counts[phase]||0)+1;};
 check(I.canonical(Object.keys(T).sort())===I.canonical(Object.keys(pins).sort()),"exact twelve complete inputs");
 for(const role of Object.keys(pins)){check(typeof T[role]==="string","full text "+role);check(I.canonical(I.identity(T[role]))===I.canonical(pins[role]),"complete identity "+role);}
 check(T.syntax_donor.includes("("+parse.toString()+")"),"retained complete independent text parser");
 phase="source_types_CFG_inverse";const source=inspect(T,I,parse,types,check);
 phase="locked_primitive_requirements";const effects=inspectEffects(T,I,check);
 phase="independent_byte_data";const data=inspectData(T,I,model,direct,check);
 phase="qualification_boundaries";const abi=JSON.parse(T.abi),eq=(a,b)=>I.canonical(a)===I.canonical(b);
 for(const [field,role]of [["default_boot_parent","parent_boot"],["assembly","candidate_arch"],["helper","helper"],["original_publisher","publisher"],["whole_parent_inverse","inverse"]])check(eq(abi.source[field],pins[role]),"ABI source "+field);
 for(const [field,role]of [["kernel_tlb_admission_and_lowering","kernel_lowering"],["integer_generator","integer_generator"],["integer_widths","integer_widths"],["kernel_lock","kernel_lock"]])check(eq(abi.compiler_sources[field],pins[role]),"ABI implementation "+field);
 check(eq(abi.finite_data.cases,pins.cases),"ABI full457 fixture identity");
 check(abi.source_shape.static_IR===81&&abi.source_shape.blocks===3&&abi.source_shape.HIA_depth===1&&eq(abi.source_shape.per_block_IR,[39,40,2])&&abi.source_shape.maximum_block_IR===40,"ABI exact source count");
 check(abi.source_shape.limit_HIA_frames===4&&abi.source_shape.limit_parameter_words===16&&abi.source_shape.limit_per_block_IR===64&&abi.source_shape.source_byte_limit===131072,"limits unchanged");
 check(abi.numeric_preflight.private_stack_boundary.includes("necessarily reads and writes")&&abi.numeric_preflight.private_stack_boundary.includes("does not mean zero machine memory accesses"),"refusal scope excludes private machine stack");
 check(abi.capture.partial_store_fault.includes("No rollback")&&abi.capture.partial_store_fault.includes("nested-fault"),"partial/fault qualifications not fabricated");
 check(abi.integration.default_BOOT_changed===false&&abi.integration.default_builder_changed===false&&abi.integration.Makefile_or_CI_changed===false&&abi.entry.alias_applied_or_linked===false,"isolated unlinked candidate");
 check(abi.stack_budget.new_object_prefix_or_two_loaded_images_qualified===false&&abi.stack_budget.source_formula_only===true,"machine qualification still pending");
 return{
  schema:"heptakernel.disk-init-fault-controls-independent-static-peer.v1",
  status:"PASS_STATIC_AND_FINITE_DATA_ONLY_DEFAULT_INTEGRATION_HOLD",
  input_identities:pins,entry:"reviewDiskInitFaultControlsIndependent(T,I)",
  checks:{total,by_phase:counts,type_SSA_checks:source.type_SSA_checks},
  source,primitive_effect_and_type_basis:effects,finite_data:data,
  scope:{
   author_model_or_author_checker_runs:0,HIA_VM_compiler_assembler_native_guest_H_or_producer_runs:0,main_or_default_mutations:0,
   primitive_sources_read_as_text_only:true,whole_default_build_or_machine_stack_proof_repeated:false,
   independent_machine_stack_work:"Separate kernel_runtime source analysis; not claimed as this peer's independent machine qualification.",
   no_machine_zero_write_claim:"Numeric refusal has no explicit helper CR reads or output stores. Wrapper/prologue/epilogue and CALL/RET use the machine stack.",
   no_atomic_or_recovery_claim:"Two dword stores are not an atomic qword; CR observations are sequential. Completed writes may survive a hardware fault. Hardware faults are not ordinary -22.",
   memory_checkpoint:"Byte models end after the helper and, on success, the original publisher, immediately before the unchanged fatal_status/stop reporter. Later stop-reporter writes and compiler/private-stack memory events are not modeled.",
   current_default_path:"Only the isolated candidate assembly differs by the preserved single span. No symbol alias, compiler object, loaded-image checker, default BOOT/build/CI or execution hook was applied.",
   external_obligations:["Actual mapped writable exclusive fault stack and exact first non-reentrant IST/error-code shape.","Stable code/roots/private stack and no nested exception or concurrent observer during prefix formation.","Actual f0 symbol alias, generated object and full machine/loaded-image qualification remain pending.","No hardware-memory-type, MMIO/DMA ordering, IRQ-origin, nested-fault safety or physical ownership proof."],
   source_arithmetic_domain:"Full typed-u64 predicate reasoning, with457 finite complete byte tuples. Synthetic control bit patterns are serialization values, not physical-register feasibility claims."
  }
 };
})
