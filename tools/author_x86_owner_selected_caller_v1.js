(function buildOwnerSelectedCaller(parent,I){
"use strict";if(I.identity(parent).git_blob!=="75071e90b7a52b2e518175b5cd31d858d0cf5b00")throw Error("exact deferred-observer caller");
let source=parent;const edits=[];
function edit(before,after){const at=source.indexOf(before);if(at<0||source.indexOf(before,at+before.length)>=0)throw Error("unique complete span");source=source.slice(0,at)+after+source.slice(at+before.length);edits.push({offset:at,before,after});}
const head=source.slice(0,source.indexOf("#if"));
edit(head,`/* ISOLATED SOURCE CANDIDATE: HIA-selected physical owner handoff.
 * Complete deferred-observer parent: 75071e90b7a52b2e518175b5cd31d858d0cf5b00.
 * HIA f26 owns actual slot selection/read and park/take/owner publication.
 * The assembly derives a cell address only for deferred diagnostics.
 * A zero HIA result always quarantines, including partial/published failure.
 * Exact held3 remains owned across callback RET/IRET and later real IRQs.
 * No lease release, physical reclamation, default path or build hook is added.
 * No compiler, HIA, VM, native or physical execution is claimed. */
`);
edit(`    /* Prior f25 success admitted prior <= U64_MAX-2. Adding one cannot
     * wrap. A successor U64_MAX-1 is observed but its next f25 refuses. */`,`    /* Prior nonzero f26 return admitted prior <= U64_MAX-2. Adding one
     * cannot wrap. U64_MAX-1 is observed but the next f26 returns zero. */`);
edit(`    /* Existing current-task checks below still precede f4/f25.
     * Phase2 is not a stored IRET-completion or physical-ownership proof. */`,`    /* Existing current-task checks below still precede the f26 call.
     * Phase2 is not a stored IRET-completion or physical-ownership proof. */`);
const begin=source.indexOf("capture_checked:\n"),finish=source.indexOf("    cmpq $0x31415926,owner_registration_guard_lo(%rip)",begin);
if(begin<0||finish<=begin)throw Error("exact mutation callsite");
edit(source.slice(begin,finish),`capture_checked:
    incq captured_frames(%rip)
    /* Diagnostic only: old parity determines the selected slot's address.
     * No slot is dereferenced here; f26 performs the real f4 selection/read. */
    leaq task1_frame(%rip),%rax
    testq $1,owner_lease_prior(%rip)
    jz owner_lease_diagnostic_cell
    leaq task0_frame(%rip),%rax
owner_lease_diagnostic_cell:
    movq %rax,owner_lease_selected_cell(%rip)
    leaq owner_registration(%rip),%rdi
    movq owner_lease_prior(%rip),%rsi
    movq owner_lease_held(%rip),%rdx
    movq %rbp,%rcx
    call hia_owner_lease_select_mutate
    movq %rax,owner_lease_last_result(%rip)
    movq %rax,owner_lease_selected_frame(%rip)
    testq %rax,%rax
    jz owner_lease_quarantine
    movq %rax,%r13
    /* Zero may follow partial mutation or successful owner publication.
     * Never infer internal f25 status, untouched state, retry or release.
     * Only a nonzero saved physical frame reaches postchecks/EOI/PENDING. */
`);
for(const before of ["    movq %rax,owner_lease_last_status(%rip)\n","owner_lease_last_status: .skip 8\n"]){
 const positions=[];for(let at=source.indexOf(before);at>=0;at=source.indexOf(before,at+before.length))positions.push(at);
 const want=before.startsWith("    ")?2:1;if(positions.length!==want)throw Error("diagnostic old symbol occurrences");
 for(let j=positions.length-1;j>=0;j--){const at=positions[j],after=before.replace("owner_lease_last_status","owner_lease_last_result");source=source.slice(0,at)+after+source.slice(at+before.length);edits.push({offset:at,before,after});}
}
let reversed=source;for(const e of [...edits].reverse()){if(reversed.slice(e.offset,e.offset+e.after.length)!==e.after)throw Error("exact inverse");reversed=reversed.slice(0,e.offset)+e.before+reversed.slice(e.offset+e.after.length);}if(reversed!==parent)throw Error("complete parent inverse");
return{source,inverse:{schema:"heptakernel.owner-selected-caller-whole-inverse.v1",parent:I.identity(parent),child:I.identity(source),edits},scope:"Source text derivation only; no assembly, linking, HIA, VM, compiler, runtime or main action."};
})
