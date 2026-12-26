(function reviewCurrentFrameCallerIndependent(T,I){
"use strict";
const PINS={
  "abi": {
    "bytes": 21685,
    "git_blob": "ccedc6a2cbbdbf32fba8255727774af30bd15a17",
    "mode": 420,
    "sha256": "48a7e149f49515cc836132e88b9bbb37b8e3d245fceb8047da074ed99b31afc2"
  },
  "abi_inverse": {
    "bytes": 44104,
    "git_blob": "67cc17cc901a8a0df287c86b0a7408f7b1ac6ecf",
    "mode": 420,
    "sha256": "e399926f89d876975c31923d5abfd7fe1505a19b53fd7e46b51cd4821cc73ea8"
  },
  "author": {
    "bytes": 3304,
    "git_blob": "f5fdc00a0ec3918490c30326a7707dda5c898b4a",
    "mode": 420,
    "sha256": "5eee6657d282ffa99cacc41e72ef27a99e695528bfc54ad917570f38967cb51e"
  },
  "author_index": {
    "bytes": 7369,
    "git_blob": "3db2098c8dcff13f25fd97fad5ee9064b73220c1",
    "mode": 420,
    "sha256": "24c51c6d0b7ab42baba99b75bb1a2e19db8b979fceaf150ff5967ce366c728de"
  },
  "auxiliary_inverses": {
    "bytes": 19086,
    "git_blob": "01ee8aeaf4f485b9b130f174d077ee7b6386d3fa",
    "mode": 420,
    "sha256": "c4034aea2769da7d1869d2fd03354dbe9df1dd50fa8bfb0b03a858db1d71704d"
  },
  "case_builder": {
    "bytes": 3407,
    "git_blob": "1b78c661bc2e22b61ed91670caf0a18a070156ba",
    "mode": 420,
    "sha256": "3e0fad8acfbd9a2dbb8f9afc3b761935be3431b7c4d758a3e9aa0e605cd1889f"
  },
  "case_results": {
    "bytes": 2368977,
    "git_blob": "d3acb5ef1ee1c4c153ed88eff944f335f31b2da9",
    "mode": 420,
    "sha256": "4dce78244d61b1dcaff3974ae8553cfee3d3207c60bf40051b4c84f43764b0c7"
  },
  "cases": {
    "bytes": 607731,
    "git_blob": "66b01e32edd52303f5d6318040c9e3bba3cdbf02",
    "mode": 420,
    "sha256": "a038c5fca9124c93fc90f7409706a368894e65f2fadbf33d9fd10c5bc1899634"
  },
  "deferred_result": {
    "bytes": 136554,
    "git_blob": "28cdc4ef991cc36cd97d71eea100afc6c8dccc6a",
    "mode": 420,
    "sha256": "48349fd273c68ac49fc41f7794aebbd130824c694b1471a227a308573171206a"
  },
  "docs": {
    "bytes": 4672,
    "git_blob": "a7a805749e94c60fc73bbce2ceeff97e6626c6fb",
    "mode": 420,
    "sha256": "74fa4ff5614247b2ee479b47842ae7020ae1a6f19c81875e16b6f15cd0e5dc1f"
  },
  "independent_f26_model": {
    "bytes": 8352,
    "git_blob": "5cb12075fc2710cfa8e27edc6e3fdeb250b4589f",
    "mode": 420,
    "sha256": "238fb732b21120d434dc56761b7a71c26e1c41cf81b758545df6f92ce9545e12"
  },
  "independent_prior_suffix_model": {
    "bytes": 2085,
    "git_blob": "03e3c17c66451c261ab5f3542b05f9c97c0b9929",
    "mode": 420,
    "sha256": "89e577b0e9a915d8316584a85d45a784b6269a837d8b399f7295f1498ee8198b"
  },
  "inverse": {
    "bytes": 5978,
    "git_blob": "8531a3a79b37717756486dc446d970b78f7ac386",
    "mode": 420,
    "sha256": "212d779d5f5c3d81ead8e814e12e49cbb2a5807f2c7f648d910aefc935a44945"
  },
  "link": {
    "bytes": 6919,
    "git_blob": "bdfc249d3c654dffe4b65da3a51166f7d379cc75",
    "mode": 420,
    "sha256": "57f846b8830e1d91296693258b96e241e899dac2e9fb864d1a77afa180b662ac"
  },
  "link_inverse": {
    "bytes": 15175,
    "git_blob": "cdb5c5c56079a19f61a534240132f25468ae8ab5",
    "mode": 420,
    "sha256": "16e5578bc8c90c58454d24d2842befe44c1648295632440533380757cf43a83a"
  },
  "manifest": {
    "bytes": 2535,
    "git_blob": "961d0b9b8c08c06b2e73e17094e67fb4b9fb6f5f",
    "mode": 420,
    "sha256": "611cc6f209d5d46b8164596545a48a125bafaaa41b25a3e6d642daea89ca39bc"
  },
  "parent": {
    "bytes": 31355,
    "git_blob": "d7b9bb5cf42e0fd16cb9f72a6251855d02f0c0d5",
    "mode": 420,
    "sha256": "dcebe398672498a0f0fa3b93ba818ee3ed3bb63365c7a708a5fd61096087a236"
  },
  "parent_abi": {
    "bytes": 18604,
    "git_blob": "7d51ee7a17e9e3d51101ca0e3a87a0b5871d5560",
    "mode": 420,
    "sha256": "6ab0f7a8272849018e622e244b713400f6a86e6625131a3ced1c612979472700"
  },
  "parent_cases": {
    "bytes": 155084,
    "git_blob": "b9aa53e471868bbbdec19dd9786004621bb5b6db",
    "mode": 420,
    "sha256": "1d6a155fcb5b7144cc5c801561d5b7976935bda502edd247024e8e33a5c77614"
  },
  "parent_docs": {
    "bytes": 6767,
    "git_blob": "eb5a8eefa4c90fb1411b27468c40e4e088f4a38c",
    "mode": 420,
    "sha256": "7c06a92e69def5d78259330b6853626d78b8ffdcd195ac676141bdfdac5bea58"
  },
  "parent_link": {
    "bytes": 6361,
    "git_blob": "09766aebf7ba01e32d12ecd50d228b459b1329e6",
    "mode": 420,
    "sha256": "31fee1704db13ee582057fde3f7c0661edcb452a605c5f6d1e7a3fc944b62128"
  },
  "parent_reference": {
    "bytes": 3511,
    "git_blob": "808188facdc10c97edd5a89010c5c412c1f35131",
    "mode": 420,
    "sha256": "9aa933b7e17e0116ca6b15f9ce7e4dc04463ce2b060e15765cc8a3def121ba8c"
  },
  "parent_results": {
    "bytes": 760451,
    "git_blob": "17035872e3b36987e0447b77d8dc1ef6aa55c1d5",
    "mode": 420,
    "sha256": "d55f2f2cf08aea1e80a2710b8007e720ff7c4b1fb1207c502bf050e3287fe0c0"
  },
  "predicate_abi": {
    "bytes": 8733,
    "git_blob": "83984ea5fa14d57bb9fddf507e10b7c7b40db1e7",
    "mode": 420,
    "sha256": "8d4eaea8d7c62da18f8e45e8000819b20c109f4b620ed009f7fecee93edf9eb4"
  },
  "predicate_cases": {
    "bytes": 481568,
    "git_blob": "702a3edbb55ec4675f57b56cf952e9c840c1c013",
    "mode": 420,
    "sha256": "804093e6ae8428ca0bfacfdb47783e72a73bb268cdb2fe46b6c7dcd51438e1cd"
  },
  "predicate_reference": {
    "bytes": 1885,
    "git_blob": "76e1ff80941668543ac933a08d05bef8d21b751a",
    "mode": 420,
    "sha256": "6be2a8a71a9c3b7820f4651a50658abb0636930171dca5b964135879607f608e"
  },
  "predicate_source": {
    "bytes": 95522,
    "git_blob": "5e4da412533d39d349b772b70f28db3ec411160b",
    "mode": 420,
    "sha256": "433fe50556c39b5b3b9dccf4d58f77ec9eb6a3a595455f4d047d635eaec9515b"
  },
  "predicate_specification": {
    "bytes": 1100,
    "git_blob": "8c4b65a4898e1d0ed99810b6c080a1f71b9096af",
    "mode": 420,
    "sha256": "4c2e603856d053adc8b789330e70083cc4731f15bd9c3364930c327b3bbc884b"
  },
  "prior_protocol": {
    "bytes": 88614,
    "git_blob": "f7b0e623f1bcf5caca6ec70c18674f7872d6ff70",
    "mode": 420,
    "sha256": "9fee6753e091718e40d56ce727108f54870287ffa94cb140b5a607c91f465c6c"
  },
  "protocol": {
    "bytes": 95522,
    "git_blob": "5e4da412533d39d349b772b70f28db3ec411160b",
    "mode": 420,
    "sha256": "433fe50556c39b5b3b9dccf4d58f77ec9eb6a3a595455f4d047d635eaec9515b"
  },
  "protocol_abi": {
    "bytes": 8733,
    "git_blob": "83984ea5fa14d57bb9fddf507e10b7c7b40db1e7",
    "mode": 420,
    "sha256": "8d4eaea8d7c62da18f8e45e8000819b20c109f4b620ed009f7fecee93edf9eb4"
  },
  "protocol_cases": {
    "bytes": 481568,
    "git_blob": "702a3edbb55ec4675f57b56cf952e9c840c1c013",
    "mode": 420,
    "sha256": "804093e6ae8428ca0bfacfdb47783e72a73bb268cdb2fe46b6c7dcd51438e1cd"
  },
  "reference": {
    "bytes": 2518,
    "git_blob": "f3b18af8ad0d3641ead8cb14d647f243efe36287",
    "mode": 420,
    "sha256": "761145f2a952fe21d20460f558ad731eeacc7e937fb166def4e01350e0f0d555"
  },
  "selection_model": {
    "bytes": 8444,
    "git_blob": "86efa62ad9278026c57abd3a8299cbc00ab39778",
    "mode": 420,
    "sha256": "1390bdfd4980e47e185fc56fb3c34c09adacced339e347ac39227813a616915c"
  },
  "source": {
    "bytes": 29065,
    "git_blob": "6006d30647990fdb1d5ecb131253daa6872e2bc8",
    "mode": 420,
    "sha256": "372c02b756f1343fc33c905d24b66b9883e60570fbdf3f92cc958830c3b3f587"
  }
};
const checks=[];function check(ok,label){checks.push({ok:!!ok,label});if(!ok)throw Error(label);}
for(const [role,pin] of Object.entries(PINS)){check(typeof T[role]==='string','complete input '+role);const id=I.identity(T[role]);check(id.bytes===pin.bytes&&id.sha256===pin.sha256&&id.git_blob===pin.git_blob&&id.mode===pin.mode,'complete UTF8 SHA256 Git identity '+role);}

function layoutBss(source){
 let offset=0;const spans=[],symbols={},unsupported=[];
 for(let l of source.slice(source.indexOf(".section .bss")).split("\n")){
  l=l.replace(/\/\*.*?\*\//g,"").trim();
  if(!l||l.startsWith("/*")||l.startsWith("*")||l.startsWith(".section"))continue;
  let m;if((m=l.match(/^\.balign (\d+)$/))){offset=Math.ceil(offset/Number(m[1]))*Number(m[1]);}
  else if((m=l.match(/^(\w+):(?: \.skip (\d+))?$/))){symbols[m[1]]=offset;if(m[2]){spans.push({name:m[1],offset,bytes:Number(m[2])});offset+=Number(m[2]);}}
  else unsupported.push(l);
 }
 return {bytes:offset,spans,symbols,unsupported};
}

function inspectCurrentFrameCaller(T,I,check){
 const S=T.source,P=T.parent,inv=JSON.parse(T.inverse),L=JSON.parse(T.link),oldLink=JSON.parse(T.parent_link),same=(a,b)=>I.canonical(a)===I.canonical(b),clean=s=>s.replace(/\/\*[\s\S]*?\*\//g,"").split("\n").map(x=>x.trim()).filter(Boolean),region=(s,a,b)=>s.slice(s.indexOf(a),s.indexOf(b,s.indexOf(a)+a.length));
 check(inv.edits.length===3&&same(I.identity(S),inv.child)&&same(I.identity(P),inv.parent),"complete source identities and3 spans");

 let cursor=0,delta=0,x="",mapped=[];
 for(const [k,e] of inv.edits.entries()){
  check(Number.isInteger(e.offset)&&e.offset>=cursor&&P.slice(e.offset,e.offset+e.before.length)===e.before,"exact parent-coordinate source span "+k);
  x+=P.slice(cursor,e.offset)+e.after;mapped.push({...e,child_offset:e.offset+delta});delta+=e.after.length-e.before.length;cursor=e.offset+e.before.length;
 }
 x+=P.slice(cursor);check(x===S,"whole new source reconstructed");cursor=0;x="";
 for(const [k,e] of mapped.entries()){check(S.slice(e.child_offset,e.child_offset+e.after.length)===e.after,"exact mapped child span "+k);x+=S.slice(cursor,e.child_offset)+e.before;cursor=e.child_offset+e.after.length;}x+=S.slice(cursor);check(x===P,"whole parent restored");

 for(let k=0;k<2;k++)check(clean(inv.edits[k].before).length===0&&clean(inv.edits[k].after).length===0,"nonsemantic comments only "+k);
 check(I.utf8(inv.edits[2].before).length===2906,"all2906B old frame checks genuinely removed");
 const expected=["testq $1,owner_lease_prior(%rip)","jnz current_frame_task1","leaq task0_stack_top(%rip),%rsi","leaq task0_loop(%rip),%rdx","leaq task0_end(%rip),%rcx","xorq %r8,%r8","jmp current_frame_check","current_frame_task1:","leaq task1_stack_top(%rip),%rsi","leaq task1_loop(%rip),%rdx","leaq task1_end(%rip),%rcx","movq $1,%r8","current_frame_check:","movq %rbp,%rdi","call hia_owner_current_frame","cmpq $1,%rax","jne owner_lease_quarantine"];
 check(same(clean(inv.edits[2].after),expected),"entire fiveargument f27 replacement exact");
 const cb=region(S,"irq_dispatch:\n","frame_ud_handler:\n"),oldcb=region(P,"irq_dispatch:\n","frame_ud_handler:\n");
 check(clean(region(cb,"irq_dispatch:\n","owner_lease_enter_held:\n")).join("\n")===clean(region(oldcb,"irq_dispatch:\n","owner_lease_enter_held:\n")).join("\n"),"complete authentic IRQ/acquire/deferred prefix unchanged");
 check(region(S,"capture_checked:\n","frame_ud_handler:\n")===region(P,"capture_checked:\n","frame_ud_handler:\n"),"complete original f26/postcheck/EOI/RET/quarantine suffix unchanged");
 check(S.slice(S.indexOf(".section .bss"))===P.slice(P.indexOf(".section .bss")),"no BSS byte changed");
 const layout=layoutBss(S);check(same(layout,layoutBss(P))&&layout.unsupported.length===0&&layout.bytes===66280,"independent unchanged BSS66280");
 for(const name of ["check_task1","checked_frame","capture_task0","capture_task1"])check(!S.includes("\n"+name+":")&&!clean(cb).some(l=>l.endsWith(" "+name)),"old label and branches absent "+name);
 check(!/\d+\(%rbp\)/.test(clean(cb).join("\n")),"no residual assembly raw-frame field load/compare");
 for(let task=0;task<2;task++)check(region(S,"task"+task+"_loop:\n","task"+task+"_end:\n")===region(P,"task"+task+"_loop:\n","task"+task+"_end:\n"),"complete fixed-RSP/GPR task loop unchanged "+task);
 const V=JSON.parse(T.link_inverse);check(same(I.identity(T.parent_link),V.parent)&&same(I.identity(T.link),V.child)&&V.edits.length===1,"whole link inverse identities");
 let text=T.parent_link;for(const e of V.edits){check(text.slice(e.offset,e.offset+e.before.length)===e.before,"whole link before");text=text.slice(0,e.offset)+e.after+text.slice(e.offset+e.before.length);}check(text===T.link,"whole link child");
 for(const e of V.edits.slice().reverse()){check(text.slice(e.offset,e.offset+e.after.length)===e.after,"whole link after");text=text.slice(0,e.offset)+e.before+text.slice(e.offset+e.after.length);}check(text===T.parent_link,"whole link parent restored");

 const ren=L.owner_protocol.symbol_renames,pr=oldLink.owner_protocol.symbol_renames;
 check(Object.keys(ren).length===28&&new Set(Object.values(ren)).size===28&&ren.f27==="hia_owner_current_frame","28 unique aliases including f27");
 for(const [f,n] of Object.entries(pr))check(ren[f]===n,"retained original alias "+f);
 check(same(L.owner_protocol.source,I.identity(T.protocol))&&same(L.source,I.identity(S))&&same(L.source_parent,I.identity(P)),"complete link source/parent/protocol identities");
 check(L.bare_f4_still_timer_EOI===true&&L.default_hook_added===false&&L.build_workflow_added===false&&L.executable_harness_added===false,"static fixture and original EOI boundaries");
 const parse=s=>Object.fromEntries(Array.from(s.matchAll(/^fn (f\d+)\([^\n]*\n[\s\S]*?^end(?=\n|$)/gm)).map(m=>[m[1],m[0]])),fn=parse(T.protocol),pf=parse(T.prior_protocol);
 check(Object.keys(fn).length===28&&Object.keys(pf).length===27,"corrected parent27 and child28 functions");
 for(const [f,b] of Object.entries(pf))check(fn[f]===b,"entire corrected parent function unchanged "+f);
 check(fn.f27.startsWith("fn f27(current:u64,top:u64,code_begin:u64,code_end:u64,task:u64) -> (u64) effects(privilege,atomic,read,write,trap)"),"actual five-word/effects signature");
 check(fn.f7.includes("address:u64 = int.add.wrap(p,offset)\n  observed:u64 = x86.atomic.cmpxchg64(address,zero,zero)"),"actual RW CAS0-to0 observation; not plain read");
 for(const [fragment,name] of [
 ["task_ok:bool = compare.le(task,one)","task0/1 domain"],
 ["ordered:bool = compare.lt(code_begin,code_end)","half-open code ordering"],
 ["end_ok:bool = compare.le(code_end,limit)","code upper domain"],
 ["framed:u64 = call(current,top) {\"function\":\"f9\"}","full160B geometry before any access"],
 ["expected:u64 = int.sub.wrap(top,extent)\n  exact:bool = compare.eq(current,expected)","top-minus160 exact address"],
 ["branch exact rip(current,top,code_begin,code_end,task) no()","frame observations follow complete preflight"],
 ["block yes()\n  one:u64 = const() {\"value\":1}\n  ret(one)","canonical one success"],
 ["block no()\n  zero:u64 = const() {\"value\":0}\n  ret(zero)","canonical zero failure"]])check(fn.f27.includes(fragment),name);
 const obs=Array.from(fn.f27.matchAll(/offset:u64 = const\(\) \{"value":(\d+)\}/g)).map(m=>Number(m[1]));
 check(same(obs,[120,144,128,152,136,...Array.from({length:15},(_,k)=>112-8*k)]),"all20 ordered HIA observation offsets");
 for(let k=0;k<15;k++){
  const body=region(fn.f27,"block gpr"+k+"(","block "+(k===14?"yes":"gpr"+(k+1))+"(");
  check(body.includes('call(current,offset) {"function":"f7"}')&&body.includes("compare.eq(value,expected)")&&body.includes(k===14?"branch ok yes() no()":"branch ok gpr"+(k+1)+"(current,next) no()"),"exact GPR fullword and first-failure edge "+k);
 }
 check(fn.f27.includes('expected:u64 = const() {"value":24}')&&fn.f27.includes('expected:u64 = const() {"value":16}')&&fn.f27.includes('mask:u64 = const() {"value":512}'),"CS24 SS16 and savedIF only");
 const walk=(f,stack=[],seen=new Set())=>{if(stack.includes(f)||!fn[f])throw Error("bad static closure");seen.add(f);let depth=1;for(const m of fn[f].matchAll(/call\([^)]*\) \{"function":"(f\d+)"\}/g))depth=Math.max(depth,1+walk(m[1],stack.concat(f),seen).depth);return {depth,seen};};
 const current=walk("f27"),selection=walk("f26");check(current.depth===2&&same([...current.seen].sort(),["f27","f7","f9"]),"f27 separate2frames closure");
 check(selection.depth===4&&!selection.seen.has("f27")&&!selection.seen.has("f25")&&!selection.seen.has("f2"),"f26 still4frames separate from f27 and old f2");
 check(!fn.f27.includes('"function":"f26"')&&!fn.f27.includes('"function":"f25"'),"no nested selected transaction in frame predicate");
 const ls=clean(cb),labels={},ins=[];for(const l of ls){if(/^\w+:$/.test(l))labels[l.slice(0,-1)]=ins.length;else ins.push(l);}
 const edges=ins.map((l,k)=>{if(l==="ret")return [];const m=l.match(/^(j\w+) (\w+)$/);if(m){check(m[2] in labels,"resolved callback edge "+k);return m[1]==="jmp"?[labels[m[2]]]:[labels[m[2]],k+1];}return k+1<ins.length?[k+1]:[];});
 const reach=(start,cut=[])=>{const deny=new Set(cut),seen=new Set(),todo=[start];while(todo.length){const k=todo.pop();if(seen.has(k)||deny.has(k))continue;seen.add(k);for(const n of edges[k]||[])todo.push(n);}return seen;};
 const start=labels.owner_lease_observe_next_irq,ret=ins.indexOf("ret"),acquire=ins.indexOf("call hia_owner_lease_step"),cf=ins.indexOf("call hia_owner_current_frame"),select=ins.indexOf("call hia_owner_lease_select_mutate"),eoi=ins.indexOf("call f4");
 check(ins.length===140&&Object.keys(labels).length===11,"actual callback140 instructions11 labels");
 check(reach(start).has(ret)&&!reach(start).has(acquire),"observer path never reacquires");
 for(const k of [labels.owner_lease_enter_held,cf,cf+1,cf+2,labels.capture_checked,select,ins.indexOf("movq %rax,%r13"),ins.indexOf("movq $3,owner_lease_phase(%rip)"),eoi,ins.lastIndexOf("cmpq %rax,owner_epoch(%rip)"),ins.indexOf("movq %r13,%rax")])check(k>=0&&!reach(start,[k]).has(ret),"required point dominates callback RET "+k);
 check(ins[cf+1]==="cmpq $1,%rax"&&ins[cf+2]==="jne owner_lease_quarantine"&&cf+3===labels.capture_checked,"exact1 only before capture increment/f26");
 check(!reach(start,[cf]).has(select),"f27 dominates f26");
 check(!Array.from(reach(labels.owner_lease_quarantine)).some(k=>ins[k]==="ret"||ins[k].startsWith("call ")),"every refusal quarantines without call/RET");
 check(same(ins.filter(l=>/^(pushq|popq) /.test(l)),["pushq %rbp","pushq %r12","pushq %r13","popq %r13","popq %r12","popq %rbp"]),"callback stack and callee-saved register convention unchanged");
 check(!ins.some(l=>/,\s*%rsp$/.test(l)||/^(sti|popfq|iretq)\b/.test(l)),"callback no RSP reassignment or early IF enable");
 check(ins[cf-1]==="movq %rbp,%rdi"&&ins.filter(l=>l==="call hia_owner_current_frame").length===1,"actual current frame in first argument at one callsite");
 check(same(S.match(/^\s*call hia_owner_[a-z_]+$/gm).map(l=>l.trim()),["call hia_owner_lease_initialize","call hia_owner_lease_step","call hia_owner_current_frame","call hia_owner_lease_select_mutate"]),"exact four owner callsites");
 const before=ins.slice(labels.owner_lease_enter_held,cf),writes=before.filter(l=>/owner_lease_(last_result|selected_cell|selected_frame)|eoi_status/.test(l));
 check(writes.length===0&&before.includes("incq interrupt_count(%rip)")&&before.includes("movq %rax,owner_lease_prior(%rip)"),"f27 refusal keeps diagnostics but retains prefix writes");
 return {callback_instructions:ins.length,callback_labels:Object.keys(labels).length,layout,source_spans:3,link_spans:1,removed_assembly_span_bytes:2906,unchanged_parent_functions:27,f27_closure:[...current.seen].sort(),f27_frames:current.depth,f26_frames:selection.depth,canonical_return_only:true,source_execution:false,frame_CAS_requires_RW:true,physical_origin_and_terminal_completion_proved:false};
}

function independentCurrentFrameData(q){
 const MAX=(1n<<64n)-1n,LIMIT=1n<<30n,u=x=>{const n=BigInt(x);if(n<0n||n>MAX)throw Error("input outside u64");return n;};
 const current=u(q.current),top=u(q.stack_top),begin=u(q.code_begin),end=u(q.code_end),task=u(q.task_index);
 const words=q.frame_words.map(u);if(words.length!==20)throw Error("exact20 words required");
 const out={returned_u64:"0",accepted:false,preflight_failure:null,first_failed_field:null,observations:[],same_value_writebacks:0,changed_value_writes:0,used_changes:[],unreached_changes:[],physical_frame_proved:false,atomic_snapshot_proved:false,IRET_completion_proved:false};
 const changes=(q.changes||[]).map((e,k)=>{if(!Number.isInteger(e.before_read)||e.before_read<0||e.before_read>19||!Number.isInteger(e.offset)||e.offset<0||e.offset>152||e.offset%8)throw Error("bounded data schedule");return {...e,id:e.id||"change"+k,value:String(u(e.value))};});
 const finish=()=>{out.unreached_changes=changes.filter(e=>!out.used_changes.includes(e.id)).map(e=>e.id);return out;};
 const no=why=>{out.preflight_failure=why;return finish();};
 if(task>1n||begin===0n||begin>=end||end>LIMIT)return no("task_or_code_domain");
 if(current===0n||(current&15n)!==0n||(top&7n)!==0n||top<=16376n||top>LIMIT||current<top-16376n||current>top||top-current<160n)return no("complete_stack_extent");
 if(current!==top-160n)return no("exact_top_minus160");
 const base=task===0n?1048577n:2097153n;
 const fields=[
  {offset:120,name:"rip",ok:x=>x>=begin&&x<end},
  {offset:144,name:"rsp",ok:x=>x===top},
  {offset:128,name:"cs",ok:x=>x===24n},
  {offset:152,name:"ss",ok:x=>x===16n},
  {offset:136,name:"IF",ok:x=>(x&512n)===512n},
  ...Array.from({length:15},(_,k)=>({offset:112-8*k,name:"gpr"+k,ok:x=>x===base+273n*BigInt(k)}))
 ];
 for(let k=0;k<fields.length;k++){
  for(const e of changes.filter(e=>e.before_read===k)){words[e.offset/8]=u(e.value);out.used_changes.push(e.id);}
  const f=fields[k],v=words[f.offset/8],matched=v===0n,passes=f.ok(v);
  out.observations.push({ordinal:k,offset:f.offset,address:String(current+BigInt(f.offset)),observed_u64:String(v),compare_operand_u64:"0",replacement_u64:"0",matched,writeback_u64:matched?"0":null,passes,field:f.name});
  if(matched){words[f.offset/8]=0n;out.same_value_writebacks++;}
  if(!passes){out.first_failed_field=f.name;return finish();}
 }
 out.accepted=true;out.returned_u64="1";return finish();
}

function independentSelectedSuffix(q){
 const U=(1n<<64n)-1n,u=x=>{const v=BigInt(x);if(v<0n||v>U)throw Error("u64");return v;},str=x=>String(u(x)),prior=u(q.prior),ret=u(q.f26_return),held=u(q.held),oldEOI=str(q.old_eoi_status),cell=str(q.slot_cells[Number((prior&1n)^1n)]);
 const r={phase:"2",failure_phase:null,last_result:String(ret),selected_frame:String(ret),selected_cell:cell,f26_arguments:[str(q.registration),String(prior),String(held),str(q.current_frame)],f26_calls:1,eoi_called:false,eoi_status_written:false,eoi_status:oldEOI,returned_frame:"0",returns:false,quarantine:false,reason:"",counter_delta:{captured_frames:1,actual_switches:0,native_owner_publications:0},suffix_protocol_writes:0,release_calls:0,acquire_calls:0,generation_rollbacks:0,after_call_state:JSON.parse(JSON.stringify(q.after_call_state)),trace:["derive_diagnostic_cell","f26_opaque_call","write_last_result","write_selected_frame"],physical_ownership_proved:false,IRET_completion_proved:false};
 const fail=reason=>{r.failure_phase=r.phase;r.phase="4";r.quarantine=true;r.reason=reason;r.trace.push("permanent_cli_hlt");return r;};
 if(ret===0n)return fail("f26_zero");
 const guards=[0x31415926n,0x27182818n,0x16180339n,0x14142135n];
 for(let k=0;k<4;k++){r.trace.push("guard"+k);if(u(q.guards_after_f26[k])!==guards[k])return fail("guard"+k);}
 r.trace.push("post_f26_epoch");if(u(q.epoch_after_f26)!==u(q.held_latch_after_f26))return fail("post_f26_epoch");
 r.counter_delta.actual_switches=1;r.counter_delta.native_owner_publications=1;r.phase="3";r.trace.push("pending_before_EOI");r.eoi_called=true;r.eoi_status_written=true;r.eoi_status=str(q.eoi_return);r.trace.push("EOI_write_separate_status");
 if(u(q.eoi_return)!==0n)return fail("EOI_status");
 r.trace.push("post_EOI_ISR");if((u(q.isr_after_eoi)&0x20000n)!==0n)return fail("EOI_ISR");
 r.trace.push("post_EOI_epoch");if(u(q.epoch_after_eoi)!==u(q.held_latch_after_eoi))return fail("EOI_epoch");
 r.returns=true;r.returned_frame=String(ret);r.reason="retaining_held_pending_handoff";r.trace.push("RET_original_f26_frame");return r;
}

function independentCurrentFrameCaller(q,peerF26){
 const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b),s=q.suffix,a=s.selection_input.arguments,task=Number(BigInt(a[1])&1n);
 const frameInput={current:a[3],stack_top:q.boot_layout.stack_tops[task],code_begin:q.boot_layout.code_ranges[task][0],code_end:q.boot_layout.code_ranges[task][1],task_index:String(task),frame_words:q.frame_words.slice()};
 const frame=independentCurrentFrameData(frameInput),r={id:q.id,prior:a[1],held:a[2],phase:"2",failure_phase:null,last_result:s.last_result,selected_cell:q.previous_selected_cell,selected_frame:q.previous_selected_frame,eoi_status:s.previous_eoi_status,eoi_status_written:false,callback_returned_frame:null,triad:s.selection_input.triad_words.slice(),epoch:s.selection_input.epoch_value,captured_frames_increment:0,f26_called:false,lease_release_events:0,retry_events:0,f27_input:frameInput,f27_result:frame,f26_result:null,suffix_result:null,applied_suffix_changes:[],prefix_effects:{phase_written:"2",interrupt_count_increment:1,prior_written:a[1]},physical_ownership_proved:false,terminal_completion_proved:false};
 if(frame.returned_u64!=="1"){r.phase="4";r.failure_phase="2";return r;}
 r.f26_called=true;r.captured_frames_increment=1;
 const f=peerF26(s.selection_input);r.f26_result=f;
 const guards=s.guard_words.slice();let epoch=f.epoch_value;
 const apply=stage=>{for(const c of s.external_changes){if(c.stage!==stage)continue;if(c.region==="guard"){if(!Number.isInteger(c.index)||c.index<0||c.index>=4)throw Error("guard index");guards[c.index]=c.value;}else if(c.region==="epoch")epoch=c.value;else throw Error("bounded suffix region");r.applied_suffix_changes.push(c);}};
 if(f.returned_frame_u64!=="0")apply("after_f26");
 const suffixInput={prior:a[1],held:a[2],registration:a[0],current_frame:a[3],slot_cells:s.actual_slot_cells.slice(),f26_return:f.returned_frame_u64,old_eoi_status:s.previous_eoi_status,after_call_state:{epoch:f.epoch_value,triad:f.triad_words.slice(),registration_words:f.registration_words.slice()},guards_after_f26:guards.slice(),epoch_after_f26:epoch,held_latch_after_f26:a[2],eoi_return:s.eoi_status,isr_after_eoi:s.isr_after_eoi,epoch_after_eoi:epoch,held_latch_after_eoi:a[2]};
 const eoi=f.returned_frame_u64!=="0"&&same(guards,["826366246","655894552","370672441","336863541"])&&epoch===a[2];
 if(eoi&&s.eoi_status==="0"&&(BigInt(s.isr_after_eoi)&131072n)===0n)apply("after_eoi");
 suffixInput.epoch_after_eoi=epoch;const end=independentSelectedSuffix(suffixInput);r.suffix_result=end;r.suffix_input=suffixInput;
 Object.assign(r,{phase:end.phase,failure_phase:end.failure_phase,last_result:end.last_result,selected_cell:end.selected_cell,selected_frame:end.selected_frame,eoi_status:end.eoi_status,eoi_status_written:end.eoi_status_written,callback_returned_frame:end.returns?end.returned_frame:null,triad:f.triad_words.slice(),epoch});
 return r;
}

function inspectCurrentFrameData(T,I,check,peerF26){
 const same=(a,b)=>I.canonical(a)===I.canonical(b),clone=x=>JSON.parse(JSON.stringify(x)),MAX=(1n<<64n)-1n,protocolCases=JSON.parse(T.protocol_cases),callerCases=JSON.parse(T.cases),expected=JSON.parse(T.case_results),old=JSON.parse(T.inverse).edits[2].before;
 const constants=[0,1].map(task=>{const start=old.indexOf("capture_task"+task+":\n"),end=old.indexOf("    jmp capture_checked",start);return Array.from(old.slice(start,end).matchAll(/cmpq \$(\d+),(\d+)\(%rbp\)/g)).map(m=>({value:m[1],offset:Number(m[2])}));});
 for(let t=0;t<2;t++){check(constants[t].length===15,"all15 real parent GPR literals task"+t);for(let k=0;k<15;k++)check(constants[t][k].offset===112-8*k&&BigInt(constants[t][k].value)===(t?2097153n:1048577n)+273n*BigInt(k),"actual old literal and physical offset "+t+"/"+k);}
 const stable=x=>{const t=BigInt(x.task_index),p=BigInt(x.current),top=BigInt(x.stack_top),begin=BigInt(x.code_begin),end=BigInt(x.code_end),w=x.frame_words.map(BigInt),domain=t<=1n&&begin>0n&&begin<end&&end<=1073741824n&&p>0n&&p%16n===0n&&top%8n===0n&&top>16376n&&top<=1073741824n&&p>=top-16376n&&p<=top&&top-p>=160n;
  if(!domain||p!==top-160n)return false;
  return w[15]>=begin&&w[15]<end&&w[18]===top&&w[16]===24n&&w[19]===16n&&(w[17]&512n)!==0n&&constants[Number(t)].every(c=>w[c.offset/8]===BigInt(c.value));
 };
 const wordBytes=words=>words.map(s=>{let v=BigInt(s);if(v<0n||v>MAX)throw Error("u64");let hex="";for(let k=0;k<8;k++){hex+=Number(v&255n).toString(16).padStart(2,"0");v>>=8n;}return hex;}).join("");
 check(protocolCases.cases.length===438&&new Set(protocolCases.cases.map(c=>c.id)).size===438,"all438 unique frame cases");const frameRows=[];
 for(const c of protocolCases.cases){
  const q=c.input,r=independentCurrentFrameData(q);
  check(q.frame_words.length===20&&/^[0-9a-f]{320}$/.test(q.frame_bytes_le_hex)&&wordBytes(q.frame_words)===q.frame_bytes_le_hex,"all160 bytes versus full words "+c.id);
  check(r.accepted===stable(q)&&r.returned_u64===(r.accepted?"1":"0"),"independent old-value conjunction in admitted numeric domain "+c.id);
  check(r.observations.length<=20&&r.changed_value_writes===0,"bounded CAS observations and no changed-value writes "+c.id);
  if(r.preflight_failure)check(r.observations.length===0&&r.same_value_writebacks===0,"preflight refuses before any frame access "+c.id);
  for(const o of r.observations)check(BigInt(o.address)>=BigInt(q.current)&&BigInt(o.address)+8n<=BigInt(q.stack_top)&&o.matched===(o.observed_u64==="0")&&o.writeback_u64===(o.matched?"0":null),"complete word extent and CAS effect "+c.id+"/"+o.ordinal);
  frameRows.push({id:c.id,kind:c.kind,input_identity:I.identity(I.canonical(q)),result:r});
 }
 const frameSummary={cases:frameRows.length,accepted:frameRows.filter(c=>c.result.accepted).length,refused:frameRows.filter(c=>!c.result.accepted).length,zero_access:frameRows.filter(c=>!c.result.observations.length).length,atomic_observations:frameRows.reduce((n,c)=>n+c.result.observations.length,0),same_value_writebacks:frameRows.reduce((n,c)=>n+c.result.same_value_writebacks,0)};
 check(same(frameSummary,{cases:438,accepted:64,refused:374,zero_access:208,atomic_observations:2976,same_value_writebacks:42}),"complete438 ordered-frame summary");
 const byId=new Map(expected.rows.map(r=>[r.id,r.result])),parent=JSON.parse(T.parent_cases),parentMap=new Map(parent.cases.map(c=>[c.input.id,c.input])),rows=[];
 check(callerCases.cases.length===209&&expected.rows.length===209&&byId.size===209,"all209 caller cases and expected rows");
 const fields=["callback_returned_frame","captured_frames_increment","eoi_status","eoi_status_written","epoch","f26_called","failure_phase","held","id","last_result","lease_release_events","phase","prior","retry_events","selected_cell","selected_frame","triad"];
 const fFields=["returned_frame_u64","selected_frame_observed","internal_cause_u64","publication_by_call","parked_by_call","taken_by_call","park_undone_by_call","registration_words","epoch_value","triad_words","source_slot","target_slot","changed_value_CAS","own_writes_outside_observed_held"];
 for(const c of callerCases.cases){
  const q=c.input,r=independentCurrentFrameCaller(q,peerF26),e=byId.get(c.id);check(!!e,"expected caller id "+c.id);
  check(same(q.boot_layout,callerCases.conditional_layout),"actual conditional label tuple "+c.id);
  for(const k of fields)check(same(r[k],e[k]),"complete caller functional field "+c.id+"/"+k);
  check(same(r.f27_input,e.f27_input),"all5 actual f27 arguments and words "+c.id);
  const f=r.f27_result,ef=e.f27_data_result;
  check(f.returned_u64===ef.return_value&&f.observations.length===ef.atomic_read_modify_write_attempts&&f.same_value_writebacks===ef.same_value_writebacks,"independent f27 ordered effect totals "+c.id);
  const observations=f.observations.map(o=>({address:o.address,expected:"0",expected_zero_matched:o.matched,observed:o.observed_u64,offset:o.offset,replacement:"0"}));
  check(same(observations,ef.cas_observations)&&same(ef.stable_words_before,q.frame_words)&&same(ef.stable_words_after,q.frame_words),"every original f27 observation/full stable frame "+c.id);
  check(r.f27_input.task_index===String(BigInt(r.prior)&1n)&&r.f27_input.current===q.suffix.selection_input.arguments[3],"full old generation kept; only parity for labels "+c.id);
  if(!r.f26_called){
   check(f.returned_u64==="0"&&r.phase==="4"&&r.failure_phase==="2"&&r.captured_frames_increment===0&&!r.eoi_status_written&&r.suffix_result===null,"refusal does not enter captured/f26/EOI suffix "+c.id);
   check(r.last_result===q.suffix.last_result&&r.selected_cell===q.previous_selected_cell&&r.selected_frame===q.previous_selected_frame&&r.epoch===q.suffix.selection_input.epoch_value&&same(r.triad,q.suffix.selection_input.triad_words),"refusal retains original diagnostics/owner state "+c.id);
  }else{
   const f26=r.f26_result,ef26=e.f26_suffix_result.f26_result;
   for(const k of fFields)check(same(f26[k],ef26[k]),"independent f26 functional field "+c.id+"/"+k);
   check(same(f26.used_perturbations,ef26.perturbations_used)&&same(f26.unreached_perturbations,ef26.perturbations_not_reached),"complete f26 perturbation reachability "+c.id);
   check(r.last_result===f26.returned_frame_u64&&r.selected_frame===f26.returned_frame_u64,"actual public f26 result stored verbatim "+c.id);
   if(f26.returned_frame_u64==="0")check(r.phase==="4"&&r.failure_phase==="2"&&!r.eoi_status_written&&r.callback_returned_frame===null,"zero including own-publication failure quarantines "+c.id);
   if(r.callback_returned_frame!==null)check(r.phase==="3"&&r.callback_returned_frame===f26.returned_frame_u64&&r.held===q.suffix.selection_input.arguments[2],"RET exact selected frame and held token "+c.id);
  }
  check(r.prefix_effects.phase_written==="2"&&r.prefix_effects.interrupt_count_increment===1&&r.prefix_effects.prior_written===r.prior,"prefix writes not erased by refusal "+c.id);
  check(r.lease_release_events===0&&r.retry_events===0&&!r.terminal_completion_proved&&!r.physical_ownership_proved,"no release/retry or physical/IRET inference "+c.id);
  if(c.kind==="parent_suffix"){
   check(same(q.suffix,parentMap.get(c.origin.parent_case_id)),"entire original65 suffix input preserved "+c.id);
   const projection=Object.fromEntries(Object.keys(c.origin.original_conditional_expected).map(k=>[k,r[k]]));
   check(same(projection,c.origin.original_conditional_expected),"original65 suffix conditional expectations unchanged "+c.id);
  }
  rows.push({id:c.id,kind:c.kind,input_identity:I.identity(I.canonical(q)),result:r});
 }
 const summary={cases:rows.length,f27_refused:rows.filter(r=>!r.result.f26_called).length,f26_calls:rows.filter(r=>r.result.f26_called).length,f26_zero:rows.filter(r=>r.result.f26_result?.returned_frame_u64==="0").length,callback_returns:rows.filter(r=>r.result.callback_returned_frame!==null).length,eoi_calls:rows.filter(r=>r.result.eoi_status_written).length,published_then_zero:rows.filter(r=>r.result.f26_result?.publication_by_call&&r.result.f26_result?.returned_frame_u64==="0").length};
 check(same(summary,{cases:209,f27_refused:132,f26_calls:77,f26_zero:43,callback_returns:23,eoi_calls:28,published_then_zero:6}),"all209 complete independent outcome totals");

 const table=protocolCases.isa_address_table,actualTable=JSON.parse(T.deferred_result).nested_same_stack_capture_arithmetic;
 check(Array.isArray(actualTable)&&same(table,actualTable),"all32 corrected original ISA rows retained");
 const isaRows=[];
 for(const row of table){const top=BigInt(protocolCases.conditional_layout.stack_tops[1-row.old_slot]),fresh=top-160n,rsp=fresh+8n*BigInt(row.popped_words),nested=(rsp&~15n)-160n;
  check(row.old_slot===0||row.old_slot===1,"ISA task index");
  check(Number.isInteger(row.popped_words)&&row.popped_words>=0&&row.popped_words<=15,"ISA completed POP bounds");
  check(String(fresh)===row.required_fresh_frame&&String(rsp)===row.intermediate_rsp&&String(nested)===row.hypothetical_nested_frame&&nested!==fresh,"aligned nested frame never exact task top-minus160 "+row.old_slot+"/"+row.popped_words);
  isaRows.push({...row,independent_nested_address:String(nested)});
 }
 const canonical=clone(protocolCases.cases.find(c=>c.id==="task0.canonical").input),gap=clone(canonical);gap.frame_words[18]="0";gap.changes=[{id:"rip_lost",before_read:1,offset:120,value:"0"},{id:"rsp_repaired",before_read:1,offset:144,value:canonical.stack_top}];
 const gapResult=independentCurrentFrameData(gap);let words=gap.frame_words.slice(),allStatesInvalid=!stable({...gap,frame_words:words});for(const c of gap.changes){words[c.offset/8]=c.value;allStatesInvalid=allStatesInvalid&&!stable({...gap,frame_words:words});}
 check(gapResult.accepted&&allStatesInvalid&&gapResult.used_changes.length===2,"explicit finite accepted sequential reads without a simultaneously valid frame");
 const zero=clone(canonical);zero.frame_words[15]="0";const zeroResult=independentCurrentFrameData(zero);
 check(!zeroResult.accepted&&zeroResult.observations.length===1&&zeroResult.same_value_writebacks===1&&zeroResult.changed_value_writes===0,"matched-zero RMW is a write despite unchanged value and refusal");
 const invalid=clone(canonical);invalid.current="0";const invalidResult=independentCurrentFrameData(invalid);
 check(!invalidResult.accepted&&invalidResult.observations.length===0&&old.indexOf("movq 120(%rbp),%rax")<old.indexOf("cmpq %rdx,%rbp"),"invalid-pointer order changed; no fault equivalence inferred");
 const gateWords=["0","1","2","3","6","9","11","13","14","4294967297","18446744073709551614","18446744073709551615"],gate=gateWords.map(s=>({return_RAX:s,passes_exact_u64_one:BigInt(s)===1n,f26_may_be_called:BigInt(s)===1n,out_of_contract_injection:s!=="0"&&s!=="1"}));
 check(gate.filter(x=>x.passes_exact_u64_one).length===1&&gate.find(x=>x.return_RAX==="4294967297").passes_exact_u64_one===false,"full64-bit exact1 gate excludes internal statuses and high-half alias");
 const abi=JSON.parse(T.abi),manifest=JSON.parse(T.manifest),inv=JSON.parse(T.abi_inverse);
 check(same(inv.parent,I.identity(T.parent_abi))&&same(inv.child,I.identity(T.abi))&&inv.edits.length===1,"whole ABI inverse pins");
 let ab=T.parent_abi;for(const e of inv.edits){check(ab.slice(e.offset,e.offset+e.before.length)===e.before,"ABI complete original span");ab=ab.slice(0,e.offset)+e.after+ab.slice(e.offset+e.before.length);}check(ab===T.abi,"entire candidate ABI reconstructed");
 for(const e of inv.edits.slice().reverse()){check(ab.slice(e.offset,e.offset+e.after.length)===e.after,"ABI inverse complete candidate span");ab=ab.slice(0,e.offset)+e.before+ab.slice(e.offset+e.after.length);}check(ab===T.parent_abi,"entire parent ABI restored");
 for(const e of JSON.parse(T.auxiliary_inverses).edits){const parentRole=e.role==="docs"?"parent_docs":"parent_reference";check(e.offset===0&&e.before===T[parentRole]&&e.after===T[e.role]&&same(e.parent,I.identity(e.before))&&same(e.child,I.identity(e.after)),"complete auxiliary inverse "+e.role);}
 check(manifest.files.length===7&&manifest.default_or_build_hook_added===false&&manifest.existing_source_modified===false,"seven isolated new files only");
 for(const f of manifest.files)check(same(f.identity,I.identity(T[f.role])),"canonical file exact identity "+f.role);
 check(manifest.total_bytes===manifest.files.reduce((n,f)=>n+f.identity.bytes,0),"all canonical bytes accounted");
 for(const [k,v] of Object.entries(abi.actions))check(v===0||v===false,"documented nonexecution action "+k);
 check(abi.HIA_current_frame_call.argument_words===5&&abi.HIA_current_frame_call.HIA_frames===2&&abi.HIA_current_frame_call.separate_calls===true,"ABI actual separate5word f27 seam");
 check(abi.source_geometry.original_bss_bytes===66280&&abi.source_geometry.added_bytes===0,"ABI no added BSS");
 return {frame_summary:frameSummary,frame_results:frameRows,caller_summary:summary,caller_results:rows,corrected_ISA_rows:isaRows,full_u64_exact_one_gate:gate,counterexamples:{sequential_non_snapshot:{input:gap,result:gapResult,every_complete_intermediate_frame_invalid:allStatesInvalid,physical_actor_or_IRQ_proved:false},same_value_write:{input:zero,result:zeroResult},invalid_pointer_order:{input:invalid,result:invalidResult,old_source_first_access:"movq 120(%rbp),%rax occurs before exact-address check",fault_equivalence_claimed:false}},author_semantic_models_called:0,author_checkers_called:0,source_or_guest_executions:0};
}

const peerF26=eval(T.independent_f26_model);
const staticResult=inspectCurrentFrameCaller(T,I,check),data=inspectCurrentFrameData(T,I,check,peerF26);
return {schema:'heptakernel.current-frame-caller-independent-result.v1',status:'FINITE_STATIC_AND_DATA_CHECKS_PASSED',input_identities:PINS,checks,summary:{checks:checks.length,static_checks:178,frame:data.frame_summary,caller:data.caller_summary},static_result:staticResult,data,limitations:{author_semantic_models_called:0,author_checkers_called:0,H:0,HIA:0,VM:0,compiler:0,native:0,guest:0,producer:0,main:0,physical_frame_origin_proved:false,IRQ_authenticity_proved:false,atomic_cross_address_snapshot_proved:false,post_RET_IRET_or_release_completion_proved:false,matched_zero_CAS_is_still_write:true,sequential_f27_frames:2,separate_f26_frames:4}};
})
