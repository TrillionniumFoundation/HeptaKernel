(function authorDiskInitFaultControls(parent,I){
 if(I.gitBlob(parent)!=="72a5d0b86fbefcc3e7fe66412f00ffae36666eb2")throw Error("exact default boot parent");
 let next=3,pre=[],writes=[],slots=[];
 const emit=(out,type,op,args,attrs)=>{const v="v"+next++;out.push("  "+v+":"+type+" = "+op+"("+args.join(",")+")"+(attrs?" "+JSON.stringify(attrs):""));slots.push({name:v,type,op});return v;};
 const cn=(out,value)=>emit(out,"u64","const",[],{value});
 const z=cn(pre,0),m=cn(pre,15),span=cn(pre,16384),size=cn(pre,208),prefix=cn(pre,32),tail=cn(pre,176),limit=cn(pre,1073741824);
 const a=emit(pre,"u64","bit.or",["v0","v1"]),b=emit(pre,"u64","bit.or",[a,"v2"]),residue=emit(pre,"u64","bit.and",[b,m]);
 const tests=[
  emit(pre,"bool","compare.eq",[residue,z]),
  emit(pre,"bool","compare.gt",["v1",z]),
  emit(pre,"bool","compare.le",["v2",limit]),
  emit(pre,"bool","compare.gt",["v2","v1"])
 ];
 const extent=emit(pre,"u64","int.sub.wrap",["v2","v1"]);tests.push(emit(pre,"bool","compare.eq",[extent,span]));
 const exact=emit(pre,"u64","int.sub.wrap",["v2",size]);tests.push(emit(pre,"bool","compare.eq",["v0",exact]));
 tests.push(emit(pre,"bool","compare.ge",["v0","v1"]));
 const end=emit(pre,"u64","int.add.wrap",["v0",size]);tests.push(emit(pre,"bool","compare.eq",[end,"v2"]),emit(pre,"bool","compare.gt",[end,"v0"]));
 const transport=emit(pre,"u64","int.add.wrap",["v0",prefix]);tests.push(emit(pre,"bool","compare.gt",[transport,"v0"]),emit(pre,"bool","compare.lt",[transport,"v2"]));
 const remaining=emit(pre,"u64","int.sub.wrap",["v2",transport]);tests.push(emit(pre,"bool","compare.eq",[remaining,tail]));
 let valid=tests[0];for(let k=1;k<tests.length;k++)valid=emit(pre,"bool","bool.and",[valid,tests[k]]);
 const cap="v"+next++;slots.push({name:cap,type:"u64",op:"block_parameter"});
 const shift=cn(writes,32),four=cn(writes,4),order=[["cr4",24],["cr0",16],["cr3",8],["cr2",0]],stores=[];
 for(const [reg,off] of order){
  const value=emit(writes,"u64","x86."+reg+".read",[]),low=emit(writes,"u32","int.cast",[value],{mode:"wrap"}),upper=emit(writes,"u64","int.shr.checked",[value,shift]),high=emit(writes,"u32","int.cast",[upper],{mode:"wrap"}),offset=cn(writes,off),loAddr=emit(writes,"u64","int.add.wrap",[cap,offset]),hiAddr=emit(writes,"u64","int.add.wrap",[loAddr,four]);
  writes.push("  _ = x86.mmio.write32("+loAddr+","+low+")","  _ = x86.mmio.write32("+hiAddr+","+high+")");
  stores.push({register:reg,offset:off,low_address:loAddr,high_address:hiAddr,low_value:low,high_value:high});
 }
 const ok=cn(writes,0);writes.push("  ret("+ok+")");
 const refusal="v"+next++;
 const helper="hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0)\nfn f0(v0:u64,v1:u64,v2:u64) -> (u64) effects(privilege,write,trap) entry(b0)\nblock b0(v0:u64,v1:u64,v2:u64)\n"+pre.join("\n")+"\n  branch "+valid+" b1(v0) b2()\nblock b1("+cap+":u64)\n"+writes.join("\n")+"\nblock b2()\n  "+refusal+':u64 = const() {"value":18446744073709551594}\n  ret('+refusal+")\nend\n";
 const before="    /* The original saved frame remains intact. Four temporary words extend\n     * its readonly capture with CR2, CR3, CR0 and CR4 for the HIA publisher. */\n    movq %cr4,%rax\n    pushq %rax\n    movq %cr0,%rax\n    pushq %rax\n    movq %cr3,%rax\n    pushq %rax\n    movq %cr2,%rax\n    pushq %rax\n";
 const after="    /* Isolated source candidate: reserve the original 32-byte control\n     * prefix, then let HIA validate and populate it before publication.\n     * The HIA call has a separate bounded private stack below this prefix.\n     * No failure prefix is passed to the unchanged publisher. */\nfault_controls_arguments_site:\n    subq $32,%rsp\n    movq %rsp,%rdi\n    leaq fault_stack(%rip),%rsi\n    leaq fault_top(%rip),%rdx\nfault_controls_call_site:\n    call native_disk_init_fault_controls\nfault_controls_call_return:\n    testq %rax,%rax\n    jz fault_publish_arguments_site\nfault_controls_refused:\n    addq $32,%rsp\n    jmp fatal_status\n";
 const offset=parent.indexOf(before);if(offset<0||parent.indexOf(before,offset+1)>=0)throw Error("unique original controls span");
 const assembly=parent.slice(0,offset)+after+parent.slice(offset+before.length);
 if(assembly.slice(offset,offset+after.length)!==after||assembly.slice(0,offset)+before+assembly.slice(offset+after.length)!==parent)throw Error("whole inverse");
 return {helper,assembly,inverse:{schema:"heptakernel.disk-init-fault-controls-whole-assembly-inverse.v1",parent:I.identity(parent),child:I.identity(assembly),edits:[{offset,before,after}],scope:"Exactly one original comments+8CRread/push span changes. All publisher/restore/fatal_status, bootstrap, data and BSS bytes remain exact."},source_structure:{functions:1,blocks:3,preflight_instructions:pre.length+1,write_instructions:writes.length,refusal_instructions:2,maximum_variable_index:next-1,parameter_words:3,HIA_call_depth:1,stores,physical_execution:false}};
})