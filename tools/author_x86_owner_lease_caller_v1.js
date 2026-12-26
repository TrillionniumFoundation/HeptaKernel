(function buildOwnerLeaseCaller(parent,I){
"use strict";
const parentGit="e0186c31a62bdd4698a7b7db7b11160d94a7f8d4";
if(I.identity(parent).git_blob!==parentGit)throw Error("exact caller parent");
const edits=[];let source=parent;
function change(label,before,after){
 const start=source.indexOf(before);
 if(!before||start<0||source.indexOf(before,start+1)!==-1)throw Error("unique complete span "+label);
 edits.push({label,start,before,after,before_identity:I.identity(before),after_identity:I.identity(after)});
 source=source.slice(0,start)+after+source.slice(start+before.length);
}
const macros=[...new Set(parent.match(/\bHIA_TEST_[A-Z0-9_]+\b/g))].sort();
const oldHeader=parent.slice(0,parent.indexOf(".set MB_MAGIC"));
const header=`/* ISOLATED SOURCE CANDIDATE: one cooperating owner handoff, not a runtime test.
 * Derived from the complete boot-owned x86_native_owner_dispatch.S fixture.
 * Initialize actual R80/E8; acquire exact token; select old-parity slot;
 * mutate only through frozen f25. Retain the token across callback return.
 * There is no terminal completion hook. Any next callback quarantines.
 * No A1960/Q producer, user-frame claim, lease release, or reclamation.
 * No build, default, workflow, or legacy harness is connected to this file. */
#if ${macros.map(x=>"defined("+x+")").join(" || ")}
#error "This independent candidate has no legacy mutation/test profiles."
#endif
`;
change("independent header and forbidden legacy profiles",oldHeader,header);
const bootOld=`    movq task0_frame(%rip),%rdi
    /* Boot initialization: the currently running task has no parked frame. */
    movq $0,task0_frame(%rip)
    movq $0x5555,%r15
    call hia_restore_frame
    jmp abort
`;
const bootNew=`    /* Boot-owned initialization, before initial IRET. Never reset R or E.
     * .bss zero fill is a loader precondition; f19 checks every R/E word.
     * task0 is the running context; task1 has its fully initialized frame. */
    cmpq $0,owner_lease_phase(%rip)
    jne owner_lease_quarantine
    cmpq $0,owner_lease_free_expected(%rip)
    jne owner_lease_quarantine
    cmpq $0,owner_lease_held(%rip)
    jne owner_lease_quarantine
    movq $0,task0_frame(%rip)
    movq $0x31415926,owner_registration_guard_lo(%rip)
    movq $0x27182818,owner_registration_guard_hi(%rip)
    movq $0x16180339,owner_epoch_guard_lo(%rip)
    movq $0x14142135,owner_epoch_guard_hi(%rip)
    leaq owner_registration(%rip),%rdi
    leaq owner_epoch(%rip),%rsi
    leaq task0_frame(%rip),%rdx
    leaq task0_stack_top(%rip),%rcx
    leaq task1_stack_top(%rip),%r8
    call hia_owner_lease_initialize
    movq %rax,owner_lease_last_status(%rip)
    cmpq $2,%rax
    jne owner_lease_quarantine
    movq %rax,owner_lease_free_expected(%rip)
    movq $1,owner_lease_phase(%rip)
    /* f19 may clobber caller-saved registers. Recompute the real frame. */
    leaq task0_stack_top-160(%rip),%rdi
    movq $0x5555,%r15
    call hia_restore_frame
    jmp owner_lease_quarantine
`;
change("actual boot registration before initial terminal restore",bootOld,bootNew);
const tdStart=parent.indexOf("task_done:\n"),tdEnd=parent.indexOf("done:\n",tdStart+11);
if(tdStart<0||tdEnd<tdStart)throw Error("supervisor span");
change("remove inherited multi-switch success protocol",parent.slice(tdStart,tdEnd),
`task_done:
    /* A supervisor continuation is not a terminal-completion witness. */
    jmp owner_lease_quarantine
`);
const callbackStart=parent.indexOf("irq_dispatch:\n"),callbackEnd=parent.indexOf("frame_ud_handler:\n",callbackStart);
let checks=parent.slice(parent.indexOf("    /* Verify the actual interrupted RIP",callbackStart),parent.indexOf("capture_checked:\n",callbackStart));
const mutantStart=checks.indexOf("#ifdef HIA_TEST_IRQ_SAVE_MUTANT\n"),mutantEnd=checks.indexOf("#endif\n",mutantStart);
if(mutantStart<0||mutantEnd<mutantStart)throw Error("raw check variant");
checks=checks.slice(0,mutantStart)+"    cmpq $1052399,0(%rbp)\n    jne abort\n"+checks.slice(mutantEnd+7);
checks=checks.replaceAll("active_task(%rip)","owner_lease_prior(%rip)").replace(/\b(jne|jz|jnz|jb|jae) abort\b/g,"$1 owner_lease_quarantine");
const callback=`irq_dispatch:
    pushq %rbp
    pushq %r12
    pushq %r13
    movq %rdi,%rbp
    movabsq $APIC,%r12
    /* This state is a latch, not a physical-completion receipt.
     * A later entry must not release/reacquire or touch the owner triad. */
    cmpq $1,owner_lease_phase(%rip)
    jne owner_lease_quarantine
    cmpq $2,owner_lease_free_expected(%rip)
    jne owner_lease_quarantine
    testl $VBIT,0x120(%r12)
    jz owner_lease_quarantine
    testl $0x10000,0x320(%r12)
    jnz owner_lease_quarantine
    leaq owner_registration(%rip),%rdi
    movq owner_lease_free_expected(%rip),%rsi
    xorl %edx,%edx
    call hia_owner_lease_step
    movq %rax,owner_lease_last_status(%rip)
    cmpq $3,%rax
    jne owner_lease_quarantine
    movq %rax,owner_lease_held(%rip)
    movq $2,owner_lease_phase(%rip)
    incq interrupt_count(%rip)
    /* One old-generation snapshot under the held cooperative protocol.
     * This ordinary load is not an atomic multi-address snapshot proof. */
    movq active_task(%rip),%rax
    movq %rax,owner_lease_prior(%rip)
${checks}capture_checked:
    incq captured_frames(%rip)
    leaq active_task(%rip),%rdi
    movq owner_lease_prior(%rip),%rsi
    leaq task0_frame(%rip),%rdx
    leaq task1_frame(%rip),%rcx
    call hia_owner_lease_select
    testq %rax,%rax
    jz owner_lease_quarantine
    leaq task1_frame(%rip),%rdx
    testq $1,owner_lease_prior(%rip)
    jz owner_lease_chosen_cell
    leaq task0_frame(%rip),%rdx
owner_lease_chosen_cell:
    cmpq %rdx,%rax
    jne owner_lease_quarantine
    movq %rax,owner_lease_selected_cell(%rip)
    /* f4 returns the cell address. Dereference once to obtain the frame. */
    movq (%rax),%r13
    movq %r13,owner_lease_selected_frame(%rip)
    leaq owner_registration(%rip),%rdi
    movq owner_lease_prior(%rip),%rsi
    movq owner_lease_held(%rip),%rdx
    movq %rbp,%rcx
    movq %r13,%r8
    call hia_owner_lease_mutate
    movq %rax,owner_lease_last_status(%rip)
    testq %rax,%rax
    jnz owner_lease_quarantine
    /* All statuses, including partial 13 and published 14, stop above.
     * No assembly rollback, reset, release, or direct owner write exists. */
    cmpq $0x31415926,owner_registration_guard_lo(%rip)
    jne owner_lease_quarantine
    cmpq $0x27182818,owner_registration_guard_hi(%rip)
    jne owner_lease_quarantine
    cmpq $0x16180339,owner_epoch_guard_lo(%rip)
    jne owner_lease_quarantine
    cmpq $0x14142135,owner_epoch_guard_hi(%rip)
    jne owner_lease_quarantine
    movq owner_lease_held(%rip),%rax
    cmpq %rax,owner_epoch(%rip)
    jne owner_lease_quarantine
    incq actual_switches(%rip)
    incq native_owner_publications(%rip)
    /* PENDING persists even if the downstream terminal traps or returns.
     * Its only local successor is permanent quarantine on another entry. */
    movq $3,owner_lease_phase(%rip)
    movq %r12,%rdi
    movq saved_apic_msr(%rip),%rsi
    call f4
    movq %rax,eoi_status(%rip)
    testq %rax,%rax
    jnz owner_lease_quarantine
    testl $VBIT,0x120(%r12)
    jnz owner_lease_quarantine
    movq owner_lease_held(%rip),%rax
    cmpq %rax,owner_epoch(%rip)
    jne owner_lease_quarantine
    /* Kernel CS24/SS16 terminal checks and IRET occur after this return.
     * Keep exact held token; do not claim a release-to-IRET solution. */
    movq %r13,%rax
    popq %r13
    popq %r12
    popq %rbp
    ret
owner_lease_quarantine:
    movq owner_lease_phase(%rip),%rax
    movq %rax,owner_lease_failure_phase(%rip)
    movq $4,owner_lease_phase(%rip)
    cli
owner_lease_quarantine_halt:
    hlt
    jmp owner_lease_quarantine_halt
`;
change("single leased mutation and explicit pending terminal handoff",parent.slice(callbackStart,callbackEnd),callback);
const tail="generation_replays: .skip 8\n";
change("actual boot-owned registration epoch and private state storage",tail,tail+`
/* Distinct physical .bss allocations. R/E are never zeroed or reused here. */
.balign 16
owner_registration_guard_lo: .skip 8
owner_registration: .skip 80
owner_registration_guard_hi: .skip 8
owner_epoch_guard_lo: .skip 8
owner_epoch: .skip 8
owner_epoch_guard_hi: .skip 8
owner_lease_free_expected: .skip 8
owner_lease_held: .skip 8
owner_lease_phase: .skip 8
owner_lease_failure_phase: .skip 8
owner_lease_prior: .skip 8
owner_lease_selected_cell: .skip 8
owner_lease_selected_frame: .skip 8
owner_lease_last_status: .skip 8
`);
let restored=source;
for(const e of [...edits].reverse()){if(restored.slice(e.start,e.start+e.after.length)!==e.after)throw Error("inverse span");restored=restored.slice(0,e.start)+e.before+restored.slice(e.start+e.after.length);}
if(restored!==parent)throw Error("complete parent inverse");
return{source,inverse:{schema:"heptakernel.owner-lease-caller.whole-inverse.v1",parent:I.identity(parent),child:I.identity(source),count:edits.length,edits,whole_parent_restored:true},forbidden_legacy_profiles:macros,canonical_kernel_frame_checks:checks};
})
