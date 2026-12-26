(function reviewOwnerCurrentFrame(T,I){
 "use strict";
 const checks=[],ck=(name,ok,detail=null)=>{checks.push({name,ok:!!ok,...(detail===null?{}:{detail})});if(!ok)throw Error(name);};
 const J=role=>JSON.parse(T[role]),same=(a,b)=>I.canonical(a)===I.canonical(b);
 const pins={parent:"f7b0e623f1bcf5caca6ec70c18674f7872d6ff70",legacy_parent:"5fd48d0d22791820616d90bac2c79e0609dba785",source:"5e4da412533d39d349b772b70f28db3ec411160b",caller_parent:"d7b9bb5cf42e0fd16cb9f72a6251855d02f0c0d5",deferred_result:"28cdc4ef991cc36cd97d71eea100afc6c8dccc6a",shape_parent:"42a013ca4f9ff33af1fe14a01aa5bb961f88b9c9"};
 for(const [r,g]of Object.entries(pins))ck("fixed."+r,I.identity(T[r]).git_blob===g);
 function applyOriginal(parent,p){let out=parent;for(const e of [...p.edits].sort((a,b)=>b.offset-a.offset)){ck("source.forward.span."+e.offset,out.slice(e.offset,e.offset+e.before.length)===e.before);out=out.slice(0,e.offset)+e.after+out.slice(e.offset+e.before.length);}return out;}
 function reverseOriginal(child,p){let shift=0;const e=p.edits.map(x=>{const y={...x,at:x.offset+shift};shift+=x.after.length-x.before.length;return y;});let out=child;for(const x of e.reverse()){ck("source.reverse.span."+x.at,out.slice(x.at,x.at+x.after.length)===x.after);out=out.slice(0,x.at)+x.before+out.slice(x.at+x.after.length);}return out;}
 const inv=J("inverse");ck("source.two.spans",inv.edits.length===2);ck("source.parent.identity",same(inv.parent,I.identity(T.parent)));ck("source.child.identity",same(inv.child,I.identity(T.source)));ck("source.full.forward",applyOriginal(T.parent,inv)===T.source);ck("source.full.inverse",reverseOriginal(T.source,inv)===T.parent);
 const split=J("parent_split_inverse"),se=split.edits[0];ck("split.single",split.edits.length===1&&se.before==="");ck("split.full.forward",T.legacy_parent.slice(0,se.offset_bytes)+se.after+T.legacy_parent.slice(se.offset_bytes)===T.parent);ck("split.full.inverse",T.parent.slice(0,se.offset_bytes)+T.parent.slice(se.offset_bytes+se.after.length)===T.legacy_parent);
 const authored=eval(T.author)(T.parent,I);ck("author.complete.source",authored.source===T.source);ck("author.complete.inverse",same(authored.inverse,inv));
 const SI=J("shape_inverse");let sf=T.shape_parent;for(const [j,e]of SI.edits.entries()){ck("shape.forward.span."+j,sf.slice(e.offset,e.offset+e.before.length)===e.before);sf=sf.slice(0,e.offset)+e.after+sf.slice(e.offset+e.before.length);}ck("shape.forward.full",sf===T.shape_checker);
 let sr=sf;for(const [j,e]of [...SI.edits].reverse().entries()){ck("shape.inverse.span."+j,sr.slice(e.offset,e.offset+e.after.length)===e.after);sr=sr.slice(0,e.offset)+e.before+sr.slice(e.offset+e.after.length);}ck("shape.inverse.full",sr===T.shape_parent);
 const shape=eval(T.shape_checker)(T.source,T.parent,I);ck("shape.complete.result",I.canonical(shape)===T.shape_result);ck("shape.strict64",shape.summary.all_blocks_within_64&&shape.summary.retained_parent_block_exception===null&&shape.summary.max_block_instructions===54);ck("shape.exact.new.closure",same(shape.summary.new_entry_function_closure,["f7","f9","f27"]));ck("shape.budget",same(shape.summary.conservative_expanded_cost.f27,{instructions:252,blocks:49,depth:2}));
 const fns=s=>Object.fromEntries([...s.matchAll(/^fn (f\d+)\([^]*?^end\n/gm)].map(m=>[m[1],m[0]]));
 const pf=fns(T.parent),cf=fns(T.source);ck("functions.27.to28",Object.keys(pf).length===27&&Object.keys(cf).length===28);for(const n of Object.keys(pf))ck("retained.body."+n,cf[n]===pf[n]);
 const f=cf.f27,blocks=Object.fromEntries([...f.matchAll(/^block (\w+)\([^]*?(?=^block |^end$)/gm)].map(m=>[m[1],m[0]]));
 ck("f27.signature",f.startsWith("fn f27(current:u64,top:u64,code_begin:u64,code_end:u64,task:u64) -> (u64)"));
 ck("f27.numeric.blocks.no.memory",["start","geometry","exact_address"].every(n=>!blocks[n].includes('"function":"f7"')&&!blocks[n].includes("x86.")));
 ck("f27.geometry.only.f9",blocks.geometry.includes('call(current,top) {"function":"f9"}'));
 ck("f27.exact.precedes.rip",blocks.exact_address.includes("branch exact rip(current,top,code_begin,code_end,task) no()"));
 ck("f27.task.strict.full",blocks.start.includes("compare.le(task,one)")&&!f.includes("u32"));
 ck("f27.read.count",([...f.matchAll(/call\(current,offset\) \{"function":"f7"\}/g)]).length===20);
 ck("f27.no.owner.call",!f.includes('"function":"f26"')&&!f.includes('"function":"f25"'));
 ck("f7.real.CAS",pf.f7.includes('x86.atomic.cmpxchg64(address,zero,zero)'));

 const C=J("cases"),R=J("case_results"),A=J("abi"),D=J("deferred_result");
 ck("cases.builder.complete",I.canonical(eval(T.case_builder)(T.caller_parent,T.deferred_result,I))===T.cases);
 ck("cases.count",C.cases.length===438&&R.rows.length===438);
 const spec=eval(T.specification),model=eval(T.reference),order=[120,144,128,152,136,...Array.from({length:15},(_,j)=>112-8*j)];
 const le=ws=>ws.map(v=>BigInt(v).toString(16).padStart(16,"0").match(/../g).reverse().join("")).join("");
 let passed=0,preflight=0,totalCAS=0,zeroWrites=0;
 for(const row of C.cases){
  const x=row.input,m=model(x),s=spec(x),rr=R.rows[row.ordinal],key="case."+row.ordinal;
  ck(key+".ordinal",rr.ordinal===row.ordinal&&rr.id===row.id);
  ck(key+".full160",x.frame_words.length===20&&x.frame_bytes_le_hex.length===320&&x.frame_bytes_le_hex===le(x.frame_words));
  ck(key+".model.exact",same(rr.result,m));ck(key+".specification.exact",same(rr.specification,s));ck(key+".independent.return",m.return_value===s.return_value&&m.numeric_domain_admitted===s.numeric_domain_admitted);
  ck(key+".stable.words",same(m.stable_words_before,x.frame_words)&&same(m.stable_words_after,x.frame_words));
  ck(key+".u64.complete",Object.values(x).filter(v=>typeof v==="string"&&/^[0-9]+$/.test(v)).every(v=>BigInt(v)<=((1n<<64n)-1n)));
  ck(key+".read.prefix",same(m.cas_observations.map(e=>e.offset),order.slice(0,m.cas_observations.length)));
  ck(key+".numeric.refusal.no.access",m.numeric_domain_admitted||m.cas_observations.length===0);
  ck(key+".success.exact20",m.return_value!=="1"||m.cas_observations.length===20);
  const base=BigInt(x.current),top=BigInt(x.stack_top);
  for(const [j,e]of m.cas_observations.entries()){
   ck(key+".read."+j+".address",BigInt(e.address)===base+BigInt(e.offset)&&BigInt(e.address)%8n===0n&&BigInt(e.address)+7n<top);
   ck(key+".read."+j+".wholeword",e.observed===x.frame_words[e.offset/8]);
   ck(key+".read."+j+".CAS",e.expected==="0"&&e.replacement==="0"&&e.expected_zero_matched===(e.observed==="0"));
  }
  passed+=m.return_value==="1"?1:0;preflight+=m.numeric_domain_admitted?0:1;totalCAS+=m.cas_observations.length;zeroWrites+=m.same_value_writebacks;
 }
 ck("cases.census",passed===64&&preflight===208&&totalCAS===2976&&zeroWrites===42);
 ck("cases.result.summary",same(R.summary,{cases:438,returns_one:64,returns_zero:374,preflight_zero_access:208,max_atomic_observations:20,total_atomic_observations:2976,same_value_writebacks:42,subject_execution:false}));
 ck("ISA.original32.full",same(C.isa_address_table,D.nested_same_stack_capture_arithmetic)&&C.isa_address_table.length===32);
 for(const [j,x]of C.isa_address_table.entries()){
  const F=BigInt(x.required_fresh_frame),rsp=F+8n*BigInt(x.popped_words),actual=(rsp&~15n)-160n;
  ck("ISA."+j+".aligned",String(rsp)===x.intermediate_rsp&&String(actual)===x.hypothetical_nested_frame);
  ck("ISA."+j+".strictly.before",actual<F&&actual-F===16n*BigInt(Math.floor(x.popped_words/2))-160n);
  const row=C.cases.find(c=>c.id==="isa.old"+x.old_slot+".pop"+x.popped_words),out=model(row.input);
  ck("ISA."+j+".predicate.no.access",out.return_value==="0"&&out.cas_observations.length===0);
 }
 ck("original.GPR.constants",C.original_GPR_literals.every((a,t)=>a.every((e,j)=>e.offset===112-8*j&&e.value===String((t===0?1048577:2097153)+273*j))));
 ck("source.GPR.bases",blocks.task_base.includes('{"value":1048577}')&&blocks.task_base.includes('{"value":2097153}')&&blocks.task_base.includes("branch first gpr0(current,base0) gpr0(current,base1)"));
 for(let j=0;j<15;j++){
  const b=blocks["gpr"+j];ck("source.GPR."+j+".offset",b.includes('offset:u64 = const() {"value":'+(112-8*j)+'}'));
  ck("source.GPR."+j+".condition",b.includes("compare.eq(value,expected)"));
  ck("source.GPR."+j+".shortcircuit",b.includes(j===14?"branch ok yes() no()":"branch ok gpr"+(j+1)+"(current,next) no()"));
  if(j<14)ck("source.GPR."+j+".increment",b.includes('step:u64 = const() {"value":273}')&&b.includes("int.add.wrap(expected,step)"));
 }
 for(const [name,off,expected,next]of [["saved_rsp",144,null,"saved_cs"],["saved_cs",128,24,"saved_ss"],["saved_ss",152,16,"saved_if"],["saved_if",136,512,"task_base"]]){
  const b=blocks[name];ck("source.field."+name+".offset",b.includes('offset:u64 = const() {"value":'+off+'}'));ck("source.field."+name+".next",b.includes("branch ok "+next+"(")&&b.includes(" no()"));
  if(expected!==null)ck("source.field."+name+".expected",b.includes('{"value":'+expected+'}'));
 }
 ck("source.savedIF.only",blocks.saved_if.includes("bit.and(value,mask)")&&blocks.saved_if.includes("compare.eq(saved,mask)"));
 ck("source.RIP.halfopen",blocks.rip.includes("compare.ge(value,code_begin)")&&blocks.rip.includes("compare.lt(value,code_end)"));
 ck("ABI.source",same(A.source.identity,I.identity(T.source)));ck("ABI.five.words",A.entry.physical_argument_words===5&&same(A.entry.sysv_argument_registers,["RDI","RSI","RDX","RCX","R8"]));
 ck("ABI.memory.RW",A.memory.read_write_mapping_required===true&&A.entry.effects.includes("write"));
 ck("ABI.no.old.exception",A.limits.retained_66_line_exception===false&&A.limits.ordinary_VM_compatibility_claimed===false);
 ck("ABI.limits.exact",A.limits.instruction_fuel===65536&&A.limits.block_fuel===8192&&A.limits.call_frame_limit===4&&A.limits.compiler_parameter_words===16&&A.limits.source_bytes_limit===131072&&A.limits.block_instruction_limit===64);
 ck("ABI.read.order",same(A.frame.read_order,order));ck("ABI.cost",same(A.limits.entry_cost,shape.summary.conservative_expanded_cost.f27));
 ck("ABI.no.kernel-user.confusion",A.frame.user_CS67_SS59_not_used&&A.frame.saved_IF_not_full_terminal_mask);
 const man=J("manifest");ck("manifest.seven",man.files.length===7);let bytes=0;
 for(const f of man.files){ck("manifest."+f.role+".full",same(f.identity,I.identity(T[f.role])));bytes+=f.identity.bytes;}
 ck("manifest.total",man.total_bytes===bytes);ck("manifest.no.hook",man.execution_hooks_added===false&&man.existing_canonical_paths_modified===false);
 return {schema:"heptakernel.owner-current-frame-static-review.v1",status:"STATIC_SOURCE_AND_FINITE_MATHEMATICS_ONLY",inputs:Object.fromEntries(Object.keys(T).sort().map(r=>[r,I.identity(T[r])])),checks,summary:{checks:checks.length,shape_checks:shape.checks.length,functions:28,retained_parent_functions:27,source_bytes:I.identity(T.source).bytes,entry_bound:shape.summary.conservative_expanded_cost.f27,finite_cases:438,mathematical_returns_one:passed,mathematical_returns_zero:438-passed,numeric_zero_access:preflight,full_original_ISA_rows:32,subject_executed:false},limits_and_obligations:{read_write_memory_required:true,same_value_CAS_writes_possible:true,physical_provenance_and_stability_external:true,ordinary_VM_qualification:false,default_integration:false}};
})
