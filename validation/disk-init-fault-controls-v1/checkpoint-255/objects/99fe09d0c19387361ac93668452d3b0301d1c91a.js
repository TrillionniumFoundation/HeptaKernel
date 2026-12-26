(function reviewFaultControlsStackSource(T,I) {
"use strict";
const PINS = {"helper_source":{"bytes":2853,"sha256":"952c33c43fbdc99d8f5c613faa352d8e4e7403893442b831f13d37536931a2e8","git_blob":"60e745b538bb21e842550342e038382e6a6e9906","mode":420},"candidate_arch":{"bytes":23124,"sha256":"71a4ee3e3101c829bd54d4ffd3494f5b361561f7e2d4549ef678d84856bd0d07","git_blob":"480bec1667f9e22a69d7ffa0754dfa409397d6f5","mode":420},"arch_inverse":{"bytes":1666,"sha256":"1f28f77660ff17e586d54e3a2e946a52992506b11140fcad825991342d75edf9","git_blob":"0792e2d8926b6c189f9a4588bfa4260778b9ef60","mode":420},"boot_parent":{"bytes":22787,"sha256":"06472cc9f1aa376f630af231d3003365ed4ae65abb2fe125ce4b983b56f6f5c8","git_blob":"72a5d0b86fbefcc3e7fe66412f00ffae36666eb2","mode":420},"linker":{"bytes":1116,"sha256":"3e985812a4df4983706843a5b4f21566025ba3ca3b77e3aa392eb26bb2aeccaf","git_blob":"8a90a4e4c3e85fb276b1ceeadb2f83df8425ab60","mode":420},"builder":{"bytes":206483,"sha256":"18ea8b8e8d25dc1995c7384ca0905bd8a5bc93b3a0f819f02e80a4409bc483e4","git_blob":"60ff73f3ea22f460d091731444e77a304bc76c57","mode":420},"publisher":{"bytes":7394,"sha256":"b8c099fd510fde33218c5dba184433af61a3a3b4043d53e83a663f4253ab7d79","git_blob":"59039112cbc996d08aa44ee3c02641919c02fa73","mode":420},"stop_start":{"bytes":5094,"sha256":"4739d39e0e54bb90c9179f19180eaf910c423f3b4d0a7cc49a308391ed5311fe","git_blob":"a58b323c9e8a687b9923ff333d02a1472aa619ce","mode":420},"stop_report":{"bytes":4091,"sha256":"a4f1ab68ee152ccc259927acec70e159a05ea4f470f0e42299a781d24a0e83e4","git_blob":"12bcb7232d4e6ce3e8ddaf21d479b201e14ed75b","mode":420},"kernel_toolchain_lock":{"bytes":1063,"sha256":"a83d1048f5bbb374e7f8b4bcafee60af8b366dbda4a13df8e30150a5e259beba","git_blob":"6006df26ed5fa12b6c6373a0c3aaf6d01dc74710","mode":420},"disjoint_toolchain_lock":{"bytes":4436,"sha256":"c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04","git_blob":"a4b8a2a59ba99c11187cd93c8b0ca402088cd28f","mode":420},"bootcall_lock":{"bytes":223183,"sha256":"107a106d9f117b52875fde8e2aa8920f1622d4d70ebe044e247b4c8750753c81","git_blob":"3a920ff6067de3ac52a24c06a0d4165122a4dcb5","mode":420},"stack_checker":{"bytes":39261,"sha256":"6e6f45c1cf3c1a643f0299e9a17e887c2d5b4b36b33c1ef58a29d72e1ce7952c","git_blob":"35a6d93c82849bda95475a760e74c7bb0641c4b5","mode":420},"boot_stack_checker":{"bytes":33004,"sha256":"5a91d2da50399ad05544a6dc4bb3982d6e9255ecf958be374f3b9f6fe840b0bb","git_blob":"3e004de7f26ae8065127308f2f819b9c1e48f209","mode":420},"fault_policy":{"bytes":4900,"sha256":"0b8f04d57dfdc176ebddcfac5b4c19b7fe95cb2c9028026a905b9a3772367a70","git_blob":"b1f02f353109e1036d33ddf9321c6deac6ba0570","mode":420},"compiler_generator":{"bytes":86483,"sha256":"3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0","git_blob":"5a509c2592420c6fcb869be2dc41da2e1630a419","mode":420},"compiler_names":{"bytes":45863,"sha256":"09f5f8c2f2ef8220622be4daf9d921a8ca8d6264bb7e3de62e4dc5697a96efb7","git_blob":"94c556243893e7e2aac74e5452bdd2ebe2324a18","mode":420},"compiler_exports":{"bytes":6932,"sha256":"d429d405c30cdfda9c9ed8141591c9803cf2a5670459d7eecf34e85230537382","git_blob":"59d0e454e7c562d962b821b5417b03de64dfaa0b","mode":420},"compiler_signed":{"bytes":3642,"sha256":"eb3140aed200e975f613b68b9e4d386dd3a8343596439dfa747646e93c40b555","git_blob":"d831a704c6e21eb9d2bcf145d18a229c53916b5d","mode":420},"compiler_results":{"bytes":21747,"sha256":"59163d4a11bc7fdf21ce4cee3bda75ffce5c0de371ac58d1e65fa7f87673274f","git_blob":"1dac7fb2fb0985076288e9ca6a8fd62a8bc081dc","mode":420},"kernel_qualification_source":{"bytes":74812,"sha256":"0cf0f438bdc5673d1c717333d214cb89ece339b7481f22313bda42cc2e3f2785","git_blob":"b11dd0d02a5b3442d151289a3fd4fda35f7fcbe6","mode":420},"kernel_extension_msr":{"bytes":5984,"sha256":"e8abe505949aea0e13bbe44771397845778ad60c11872828dff40e7bb6d7d75e","git_blob":"fb5b548a1b45426aae870041b91dc2b273e434f8","mode":420},"kernel_extension_idtr":{"bytes":4832,"sha256":"6d4742604b192d79d88e9dd813f85b1082def530fa24d87b16a491288951dc57","git_blob":"07f31ce79ee0844eb812015b3c6e449c5efad3df","mode":420},"kernel_extension_iretq":{"bytes":8907,"sha256":"69e6b1e6070d64d3d0ca61a135c8a4c741e367918238b08632e42ed168adaff8","git_blob":"10c8da1ff55e13f876016e495578b918baf1e2f3","mode":420},"kernel_extension_tr":{"bytes":5399,"sha256":"b300798e5a4e5f9d8745e6e6c1e429e9c5510969b2a596ff118ea5322e80ff41","git_blob":"b853d5563b923107fc26e471a2c0974501ee4378","mode":420},"kernel_extension_kernel_frame":{"bytes":7250,"sha256":"7a504a2099c37b7cd0c6a5a63f6d170a005db36e5069a9037a4b97a8ce3daff5","git_blob":"1c877753070d215408c7f58d588f58abe39e5a45","mode":420},"kernel_extension_kernel_irq":{"bytes":6686,"sha256":"505a55cf5a6dcc5241cb8b9bb1f95669a662b21dbd17eafe474413c176ae0b19","git_blob":"10e9cff18b718ac3fd6a2ecb053b66b9694d6fbe","mode":420},"kernel_extension_irq_stack":{"bytes":16248,"sha256":"ea8a743855afc205fed05761ef7b107551c8066887dc3ef5acfc799e5baa0c9d","git_blob":"ee8bfad1b1626def40a4f18ca3cc472dd702d755","mode":420},"views_overlay":{"bytes":13305,"sha256":"81c918aacd884d8a064f718414a0cb1651dca22219468b37418ed0189c60af9b","git_blob":"3b0ec64518bfa5b52eeb11fd8fafe14bad0728db","mode":420},"scalar_overlay":{"bytes":17992,"sha256":"6a5e45b7f48e996af74efe7989fca97ec49b8c03ba51fa560e1646f350d33872","git_blob":"6fff5b8c428dc19e03d46b1f9bcfbc885e651275","mode":420},"subviews_overlay":{"bytes":7422,"sha256":"28a6e06f7edbc12dfcdfa7ba8b0377d5e14058452c59b3b387eb375d457248f2","git_blob":"3410d72ab0ab5e41f813cf7e7cd10bc497673308","mode":420},"disjoint_overlay":{"bytes":9775,"sha256":"9d657c072b5b8181a20fe39378a21582dcca568cbd6073e1e6804307c91407a4","git_blob":"53524b17d126dce551c69d81f4610210a2629d6a","mode":420},"vm_views_overlay":{"bytes":9417,"sha256":"8845d538ab3c07436f87cf90352f35de85b9518ff0e0d153b6ee140621dac86f","git_blob":"2e070db2beb39ae3cb7757adc8e79e5ca92041ad","mode":420},"bootcall_overlay":{"bytes":3610,"sha256":"8dbfbdfc38f53c89a02ca6deebad9f4219dc59b9bff88e235c4b04d373b33e2d","git_blob":"2acbd4a5fce0e9d2cc57273c47a0ebddca51c102","mode":420},"fault_publish_support":{"bytes":14562,"sha256":"d80299566ec97085a762d9ad99da9754cabdbc67b174479541f963b452cd2d6d","git_blob":"7f19fd42b6055ca0e4ff027462cc1cceca51c95a","mode":420},"stop_start_support":{"bytes":23420,"sha256":"7ef114ed84794872bc1c75faab335a4ad13dc6fe8ad117bf345e8fe4872f2f61","git_blob":"c361114d237c13b81613f6b8e21b7b6723a34591","mode":420},"bootstrap_link_disjoint":{"bytes":9066,"sha256":"97df19ed108c05c8c265b339f2b818577e0eeda7f9c92641ad088bb3bcfdf8c5","git_blob":"c35730ec8a805ae615cd7b1976f11d5c464548e2","mode":420},"bootstrap_bootcall":{"bytes":23518,"sha256":"77bfd7cc6486112c69b18a98d58803c2f59f5a66ce8b426109c5eb512af1fb56","git_blob":"1d6a57d005b6a1dc7921633589d6f127a90d0945","mode":420}};
const checks=[];
function check(name,condition,detail=null){checks.push({name,pass:Boolean(condition),detail});if(!condition)throw Error(name);}
function same(a,b){return I.canonical(a)===I.canonical(b);}
function has(role,name,text){check(name,T[role].includes(text));}
for(const role of Object.keys(PINS)){check("complete input identity "+role,typeof T[role]==="string"&&same(I.identity(T[role]),PINS[role]));}
const policy=JSON.parse(T.fault_policy);
check("policy fixed first-entry 16KiB",policy.scope==="first non-reentrant nonrecovering exception on already activated IST1"&&policy.fault_stack_bytes===16384&&policy.initial_stack_bytes===176&&policy.stack_alignment===16);
check("policy fixed margin",policy.minimum_capacity_multiple===3&&policy.additional_reserve_bytes===4096);
for(const key of ["nested_entry_qualified","nmi_or_machine_check_qualified","fred_or_shadow_stack_qualified","irq_stack_qualified","preactivation_entry_qualified","runtime_qualified"])
 check("preserved policy exclusion "+key,policy[key]===false);
has("linker","linker retains fault extent","fault_top - fault_stack == 16384");
has("builder","default BOOT remains original path","BOOT=ROOT/'arch/x86_64/disk_init_callback_dispatch_boot.S'");
check("builder has no new helper binding",!T.builder.includes("native_disk_init_fault_controls"));
const inverse=JSON.parse(T.arch_inverse);
check("one full assembly replacement",inverse.edits.length===1&&same(inverse.parent,I.identity(T.boot_parent))&&same(inverse.child,I.identity(T.candidate_arch)));
const e=inverse.edits[0];
check("inverse exact original span",T.boot_parent.slice(e.offset,e.offset+e.before.length)===e.before);
check("inverse forward full bytes",T.boot_parent.slice(0,e.offset)+e.after+T.boot_parent.slice(e.offset+e.before.length)===T.candidate_arch);
check("inverse reverse full bytes",T.candidate_arch.slice(0,e.offset)+e.before+T.candidate_arch.slice(e.offset+e.after.length)===T.boot_parent);
const suffix="fault_publish_arguments_site:\n";
check("publisher and stop suffix unchanged",T.candidate_arch.slice(T.candidate_arch.indexOf(suffix))===T.boot_parent.slice(T.boot_parent.indexOf(suffix)));
check("original trap pushes unchanged",T.candidate_arch.slice(T.candidate_arch.indexOf("fatal_trap:\n"),e.offset)===T.boot_parent.slice(T.boot_parent.indexOf("fatal_trap:\n"),e.offset));
has("candidate_arch","actual three-register argument binding","    subq $32,%rsp\n    movq %rsp,%rdi\n    leaq fault_stack(%rip),%rsi\n    leaq fault_top(%rip),%rdx\nfault_controls_call_site:\n    call native_disk_init_fault_controls\n");
has("candidate_arch","zero only publishes; refusal restores32","fault_controls_call_return:\n    testq %rax,%rax\n    jz fault_publish_arguments_site\nfault_controls_refused:\n    addq $32,%rsp\n    jmp fatal_status\n");
has("candidate_arch","success restores original32","fault_publish_call_return:\n    addq $32,%rsp\nfault_publish_restore_return:\nfatal_status:\n");
has("candidate_arch","unchanged stop alignment and native call","    pushq %r12\n    movq %rsp,%r12\n    andq $-16,%rsp\n");
has("candidate_arch","unchanged stop return restoration","stop_report_call_return:\n    movq %r12,%rsp\n    popq %r12\nstop_report_restore_return:\nhalt_forever:\n    cli\n    hlt\n    jmp halt_forever");
has("compiler_generator","actual private frame formula","def frame(w:mutbuf) -> u64:\n    return (get(w, FBASE + get(w, 72) * FSTRIDE + 40) + 2) * 16 + 576");
has("compiler_generator","max index not IR counter","    if get(w, 48) == 0:\n        if v > get(w, fb + 40):\n            put(w, fb + 40, v)");
has("compiler_names","unique first-use SSA index","            index = get(w, 480)\n            if index >= 2048:");
has("compiler_names","SSA index increments exactly once","            put(w, base + 16, index)\n            put(w, 480, index + 1)");
has("compiler_generator","SSA table resets each function","    put(w, 480, 0)");
has("compiler_generator","internal prologue pushes RBP","    emit(o, w, 85)\n    emit(o, w, 72)\n    emit(o, w, 137)\n    emit(o, w, 229)\n    remain = frame(w)");
has("compiler_generator","allocation probes do not accumulate extra reservations","        remain = remain - amount");
has("compiler_generator","fixed caller scratch and direct internal call","                    mem(o, w, 141, 7, 5, 0 - frame(w))\n                    mem(o, w, 141, 6, 5, 0 - frame(w) + 512)\n                    emit(o, w, 232)\n                    relocation(o, w, 1, x)");
has("compiler_exports","scalar wrapper counts logical params","    count = get(w, fb + 24)\n    frame_size = (count + 4) * 16");
has("views_overlay","view wrapper counts logical params","    count = get(w, fb + 24)\n    frame_size = (count + 4) * 16");
has("compiler_exports","scalar wrapper prologue bytes","    emit_bytes(o, w, 3850979413, 4)\n    emit_bytes(o, w, 15499592, 3)\n    emit4(o, w, frame_size)");
has("views_overlay","view wrapper prologue bytes","    emit_bytes(o, w, 3850979413, 4)\n    emit_bytes(o, w, 15499592, 3)\n    emit4(o, w, frame_size)");
has("compiler_exports","scalar wrapper internal CALL","    emit(o, w, 232)\n    relocation(o, w, 1, f)");
has("views_overlay","view wrapper internal CALL","    emit(o, w, 232)\n    relocation(o, w, 1, f)");
has("views_overlay","external call uses register values and one CALL","        emit(o, w, 232)\n        relocation(o, w, 5, index)");
has("compiler_results","internal return restores frame","        emit(o, w, 201)\n        emit(o, w, 195)");
has("compiler_exports","export return restores frame","    emit_bytes(o, w, 50121, 2)");
has("kernel_qualification_source","ordinary kernel profile uses mode1","            put(w, 200, 1)");
has("kernel_extension_kernel_irq","raw kernel wrapper requires special mode3","    if get(w, 200) == 3:\n        return kernel_irq_export(o, w, record)");
has("kernel_extension_irq_stack","stack handoff wrapper requires other modes","    if get(w, 200) >= 4 and get(w, 200) <= 8:\n        return irq_stack_export(o, w, record)");
for(const role of ["kernel_extension_msr","kernel_extension_idtr","kernel_extension_iretq","kernel_extension_tr","kernel_extension_kernel_frame","kernel_extension_kernel_irq","kernel_extension_irq_stack"])
 check("no generic private-frame override "+role,!/def frame\(|def function_start\(|FSTRIDE \+ 40|def normalize\(/.test(T[role]));
for(const role of ["views_overlay","scalar_overlay","subviews_overlay","disjoint_overlay","vm_views_overlay","bootcall_overlay"])
 check("profile overlay keeps generic private frame "+role,!/def frame\(|def function_start\(/.test(T[role]));
has("bootcall_overlay","stop reporter exact import arity2","'native_disk_init_stop_report': (1, 1)");
has("vm_views_overlay","bootcall derives disjoint source","text, words, mapping, rows = disjoint.source(gen, byte_author)");
has("disjoint_overlay","disjoint derives subviews source","text, words, mapping, rows = subviews.source(gen, byte_author)");
has("subviews_overlay","subviews derive views source","text, words, mapping, rows = views.source(gen, byte_author)");
has("views_overlay","views derive scalar source","text, words, mapping, rows = scalar.source(gen, byte_author)");
has("stop_start_support","actual stop report complete source binding","'a4f1ab68ee152ccc259927acec70e159a05ea4f470f0e42299a781d24a0e83e4'");
has("fault_publish_support","original publisher source binding","SOURCE_SHA256='b8c099fd510fde33218c5dba184433af61a3a3b4043d53e83a663f4253ab7d79'");
has("bootstrap_link_disjoint","exact upstream source lock source","lock[\"core_authoring_source_sha256\"]");
has("bootstrap_bootcall","bootcall validation exact native compiler","sha(raw) == lock['compiler_sha256']");
has("kernel_qualification_source","CR reads write only RAX with MOV","emit_bytes(o, w, 12591119 + (524288 * ((17184 >> (4 * (op - @x86.cr0.read@))) & 15)), 3)");
has("kernel_qualification_source","rflags transient is explicit","emit_bytes(o, w, 22684, 2)");
has("kernel_qualification_source","dword store no stack change","            load_var(o, w, 0, b, 0)\n            emit_bytes(o, w, 649, 2)");
has("compiler_generator","wrap cast routes normalize","    normalize(o, w, t)\n    return 0\n'''\nSOURCE += effect_source");
has("compiler_generator","u32 normalize writes EAX","    if t == 3:\n        emit(o, w, 137)\n        emit(o, w, 192)");
has("compiler_generator","checked unsigned shift uses SHR","                                    else:\n                                        emit(o, w, 232)");
has("compiler_signed","u64 width defaults64","def integer_width(t:u64) -> u64:\n    width = 64");
function functions(text) {
 const rows=[];
 for(const m of text.matchAll(/^fn ([A-Za-z0-9_]+)\(([^\n]*)\)[^\n]*\n([\s\S]*?)^end$/gm)){
  const typed=[...m[0].matchAll(/\b([A-Za-z_][A-Za-z0-9_]*):(u64|usize|u32|u8|bool|readbuf|mutbuf|buffer|chain|u16|i64|isize|i32|i8|i16|unit)\b/g)];
  const names=[...new Set(typed.map(x=>x[1]))],paramText=m[2].slice(0,m[2].indexOf(")")<0?m[2].length:m[2].indexOf(")"));
  const params=[...paramText.matchAll(/\b([A-Za-z_][A-Za-z0-9_]*):(u64|usize|u32|u8|bool|readbuf|mutbuf|buffer|chain|u16|i64|isize|i32|i8|i16|unit)\b/g)].map(x=>({name:x[1],type:x[2]}));
  const calls=[...m[0].matchAll(/"function":"([^"]+)"/g)].map(x=>x[1]);
  const primitives=[...new Set([...m[0].matchAll(/\b(x86\.[A-Za-z0-9_.]+)\(/g)].map(x=>x[1]))];
  rows.push({name:m[1],params,names,maximum_ssa_name_index:names.length-1,local_reservation:(names.length+1)*16+576,calls,primitives});
 }
 return rows;
}
const rows={helper:functions(T.helper_source),publisher:functions(T.publisher),stop_start:functions(T.stop_start),stop_report:functions(T.stop_report)};
check("helper exactly one function",rows.helper.length===1);
const h=rows.helper[0];
check("helper exact signature and register count",h.name==="f0"&&same(h.params,[{name:"v0",type:"u64"},{name:"v1",type:"u64"},{name:"v2",type:"u64"}]));
check("helper 74 unique contiguous names",h.names.length===74&&h.names.every((x,i)=>x==="v"+i));
check("helper maximum SSA index73",h.maximum_ssa_name_index===73);
check("helper local allocation1776",h.local_reservation===1776);
check("helper leaf",h.calls.length===0);
check("helper no stack-changing raw terminal or rflags primitive",same(h.primitives,["x86.cr4.read","x86.mmio.write32","x86.cr0.read","x86.cr3.read","x86.cr2.read"]));
check("helper no import and exact scalar export",!/^import /m.test(T.helper_source)&&T.helper_source.startsWith("hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0)\n"));
check("helper bounded blocks",same(T.helper_source.split(/^block /m).slice(1).map(x=>x.split("\n").filter(y=>y.startsWith("  ")).length),[39,40,2]));
check("helper first privileged read after validation",T.helper_source.indexOf("branch v40 b1(v0) b2()")<T.helper_source.indexOf("x86.cr4.read()"));
check("helper refusal has no access","block b2()\n  v73:u64 = const() {\"value\":18446744073709551594}\n  ret(v73)\nend\n"===T.helper_source.slice(T.helper_source.indexOf("block b2()")));
const expectedSlots={helper:[74],publisher:[30,19,19,25,24],stop_start:[29,25,24],stop_report:[48,31]};
for(const role of Object.keys(rows)){
 check("exact function SSA allocations "+role,same(rows[role].map(x=>x.names.length),expectedSlots[role]));
 for(const f of rows[role])check("aligned reservation "+role+"/"+f.name,f.local_reservation%16===0);
}
const timeline=[];
function internalPeak(role,name,external={}) {
 const active=new Set();
 function rec(n) {
  if(Object.prototype.hasOwnProperty.call(external,n))return external[n];
  check("acyclic path "+role+"/"+n,!active.has(n));active.add(n);
  const f=rows[role].find(x=>x.name===n);check("complete callee "+role+"/"+n,!!f);
  const local=8+f.local_reservation;
  const transient=f.primitives.includes("x86.rflags.read")?8:0;
  const children=f.calls.map(c=>({callee:c,return_address:8,bytes:rec(c)}));
  const peak=local+Math.max(transient,0,...children.map(c=>c.return_address+c.bytes));
  active.delete(n);timeline.push({role,name:n,local_reservation:f.local_reservation,saved_rbp:8,local_debt:local,transient_stack_bytes:transient,callees:children,peak});return peak;
 }
 return rec(name);
}
function exportPeak(logicalParameters,internal){return 8+16*(logicalParameters+4)+8+internal;}
const H=exportPeak(3,internalPeak("helper","f0"));
const R=exportPeak(2,internalPeak("stop_report","f0"));
const P=exportPeak(3,internalPeak("publisher","native_disk_init_fault_publish"));
const S=exportPeak(3,internalPeak("stop_start","native_disk_init_stop_start",{native_disk_init_stop_report:R}));
check("all helper public and internal costs",H===1912&&H+8===1920);
check("preserved reporter transitive bound",R===2584);
check("publisher transitive bound",P===2216);
check("stop-start transitive bound",S===3784);
const peaks={helper:176+32+8+H,publisher:176+32+8+P,stop:176+16+8+S};
check("new helper whole peak2128",peaks.helper===2128);
check("publisher whole peak2432",peaks.publisher===2432);
check("stop whole peak3984",peaks.stop===3984);
const maximum=Math.max(176+32,...Object.values(peaks)),required=maximum*3+4096;
check("sequence takes maximum, not sum",maximum===3984);
check("original margin holds conditionally",required===16048&&required<=policy.fault_stack_bytes);
check("policy slack336; raw capacity slack12400",policy.fault_stack_bytes-required===336&&policy.fault_stack_bytes-maximum===12400);
check("helper margin condition independently",""+(Math.floor((4096-944)/16))==="197"&&74<=197);
check("entry caller aligned",176%16===0&&(176+32)%16===0&&(176+16)%16===0);
for(const x of [H,P,S,R])check("native entry peak is 8mod16 when deepest callee normal",x%16===8);
has("stack_checker","old checker binds native prefix","def native_fatal_prefix(symbols):");
check("old checker has no new control helper",!T.stack_checker.includes("native_disk_init_fault_controls"));
has("stack_checker","old proof requires complete machine inventory","spans, names, bound_native = bind_native(images, native_rows, symbols)");
has("stack_checker","old proof measures actual stop suffix","instructions = boot_stack.decode(suffix, start, objdump)");
has("stack_checker","old proof publisher formula","publication_maximum = INITIAL_BYTES + CONTROL_BYTES + 8 + publisher['bytes']");
has("stack_checker","old proof compares sequential peaks","maximum = max(INITIAL_BYTES + root['bytes'], publication_maximum)");
has("stack_checker","old proof keeps margin","required = maximum * policy['minimum_capacity_multiple'] + policy['additional_reserve_bytes']");
has("boot_stack_checker","actual Analyzer return-address accounting","bound = debt + 8 + child['bytes']");
has("boot_stack_checker","actual Analyzer rejects recursion","key not in self.active");
has("boot_stack_checker","actual Analyzer balanced return","instruction.raw == b'\\xc3' and mode != 'boot' and debt == 0 and bp is None");
const kernelLock=JSON.parse(T.kernel_toolchain_lock),viewLock=JSON.parse(T.disjoint_toolchain_lock),bootLock=JSON.parse(T.bootcall_lock);
check("locked kernel source and compiler identifiers",kernelLock.compiler_source==="candidate.hepta"&&kernelLock.compiler_source_sha256==="9f4133795f113033bd5fd2ad7ed331989c2aafb7be7ff7fefb0ec53850e3baa6"&&kernelLock.compiler_sha256==="b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78");
check("independent profiles retain compiler provenance obligations",viewLock.formal_compiler_or_object_provenance_proof===false&&kernelLock.full_compiler_correctness_proof===false&&bootLock.guest_executions===0);
return {
 schema:"heptakernel.disk-init-fault-controls-source-stack-review.v1",
 status:"STATIC_SOURCE_LAYOUT_PASS_MACHINE_PROOF_PENDING",
 check_count:checks.length,checks,
 input_identities:PINS,
 helper:{ssa_slots:74,maximum_ssa_name_index:73,logical_and_physical_arguments:3,internal_functions:1,internal_call_depth:1,public_wrapper_plus_body_frames:2,
  private_reservation:1776,wrapper_reservation:112,wrapper_saved_rbp:8,internal_saved_rbp:8,external_call_return_address:8,internal_call_return_address:8,
  public_export_transitive_bytes:H,with_external_return_address:H+8,whole_fault_stack_peak:peaks.helper},
 source_layout_rules:{frame:"16*(maxSSASlotIndex+2)+576",slot_count_form:"16*K+592",export:"16*(logicalParameterCount+4)",saved_rbp_bytes:8,call_return_bytes:8,internal_argument_and_result_scratch:"already included in576B reserve; no extra push area",rflags_read_transient_bytes:8,CR_reads_transient_bytes:0},
 retained_functions:rows,transitive_accounting:timeline,
 conditional_source_peaks:peaks,maximum_stack_bytes:maximum,required_stack_bytes:required,stack_bytes:16384,margin_slack_bytes:336,capacity_slack_bytes:12400,
 assembly_contract:{entry_debt:176,control_prefix:32,helper_success:"0 -> unchanged publisher -> add32 -> fatal_status",helper_refusal:"nonzero -> add32 -> unchanged fatal_status",stop_caller_debt:16,publisher_and_stop_suffix_unchanged:true,default_BOOT_unchanged:true,
  planned_symbol_mapping:"f0 -> native_disk_init_fault_controls",actual_symbol_linking:"PENDING"},
 boundary:{source_layout_conditional:true,old_82_byte_prefix_machine_PASS_inherited:false,generated_kernel_candidate_source_direct_GET:"404_NOT_FOUND_preserved",new_helper_object:false,new_loaded_images:false,
  exact_machine_stack_proof:"PENDING",physical_fault_source_and_mapping_proved:false,nested_fault_credit:false,default_adoption:false,
  no_checker_compiler_HIA_VM_Python_guest_H_or_native_execution:true},
 remaining_machine_evidence:[
  "Actual new helper ELF object and exact compiler binary/source custody; bind f0 alias to native_disk_init_fault_controls.",
  "Actual isolated caller object, relocation, complete linked native-object inventory and ELF64 plus ELF32 PT_LOAD bytes/symbols.",
  "New-prefix-specific byte checker for helper call and both32B restoration paths; old82-byte-prefix PASS is not applicable.",
  "Decode actual prologues, stack probes, complete call graph, return addresses, temporaries and epilogues; retain16384/3x+4096.",
  "Preserve admitted first-entry IST1, mapped exclusive roots and no nested/NMI/SMI/SMP/fault premises; source arithmetic does not establish them."
 ]
};
})