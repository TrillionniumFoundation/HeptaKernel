(function buildOwnerCurrentFrameCaller(parent,I){
 "use strict";
 if(I.identity(parent).git_blob!=="d7b9bb5cf42e0fd16cb9f72a6251855d02f0c0d5")throw Error("fixed caller parent");
 const changes=[];
 const oldHead=parent.slice(0,parent.indexOf("#if defined("));
 const newHead=`/* ISOLATED SOURCE CANDIDATE: HIA current-frame check and owner handoff.
 * Complete caller parent: d7b9bb5cf42e0fd16cb9f72a6251855d02f0c0d5.
 * HIA f27 checks numeric geometry before its CAS-based frame observations.
 * HIA f26 alone owns actual slot selection/read and owner mutation.
 * The two HIA entries are called separately; f26 retains its four-frame bound.
 * This current-frame predicate is not physical ownership or IRQ provenance.
 * Exact held3 remains owned through callback RET/IRET and later real IRQs.
 * No release, default path, execution hook or subject execution is added. */
`;
 changes.push({offset:0,before:oldHead,after:newHead});
 const oldComment="    /* Existing current-task checks below still precede the f26 call.\n     * Phase2 is not a stored IRET-completion or physical-ownership proof. */";
 const newComment="    /* The separate f27 data predicate below still precedes the f26 call.\n     * Phase2 is not a stored IRET-completion or physical-ownership proof. */";
 changes.push({offset:parent.indexOf(oldComment),before:oldComment,after:newComment});
 const from=parent.indexOf("    /* Verify the actual interrupted RIP and old RSP belong to active task. */"),to=parent.indexOf("capture_checked:\n",from);
 if(from<0||to<from)throw Error("exact current-check span");
 const after=`    /* Pass actual boot-owned label addresses and the full current pointer.
     * f27 requires RW mapping for its same-value CAS observations. */
    testq $1,owner_lease_prior(%rip)
    jnz current_frame_task1
    leaq task0_stack_top(%rip),%rsi
    leaq task0_loop(%rip),%rdx
    leaq task0_end(%rip),%rcx
    xorq %r8,%r8
    jmp current_frame_check
current_frame_task1:
    leaq task1_stack_top(%rip),%rsi
    leaq task1_loop(%rip),%rdx
    leaq task1_end(%rip),%rcx
    movq $1,%r8
current_frame_check:
    movq %rbp,%rdi
    call hia_owner_current_frame
    cmpq $1,%rax
    jne owner_lease_quarantine
`;
 changes.push({offset:from,before:parent.slice(from,to),after});
 if(changes.some(x=>x.offset<0))throw Error("missing exact source span");
 let source=parent;for(const e of [...changes].reverse()){if(source.slice(e.offset,e.offset+e.before.length)!==e.before)throw Error("forward");source=source.slice(0,e.offset)+e.after+source.slice(e.offset+e.before.length);}
 let shift=0;const mapped=changes.map(e=>{const r={...e,child_offset:e.offset+shift};shift+=e.after.length-e.before.length;return r;});
 let restored=source;for(const e of mapped.reverse()){if(restored.slice(e.child_offset,e.child_offset+e.after.length)!==e.after)throw Error("reverse");restored=restored.slice(0,e.child_offset)+e.before+restored.slice(e.child_offset+e.after.length);}
 if(restored!==parent)throw Error("complete caller inverse");
 return {source,inverse:{schema:"heptakernel.owner-current-frame-caller-full-inverse.v1",parent:I.identity(parent),child:I.identity(source),edits:changes,scope:"Only header, one explanatory comment and the complete current-frame assembly-check span change; no source is executed."}};
})
