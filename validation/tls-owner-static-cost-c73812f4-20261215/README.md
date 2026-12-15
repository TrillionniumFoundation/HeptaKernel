# Read-only cost inventory for the original 103-object static job

This is a source-level call-graph analysis of commit
c73812f4e98a6449f7478bca9268193a11efd166. It is not a timing profile,
execution trace, new test result or proposed relaxation. No repository
program, compiler, gate, provider or guest was executed to produce it.
No source implementation, lock, stack policy, gate or ref was changed.

The subject is step 18 of the existing run 49439467862, job 152184871715:
"Build the separate full image and require native mixed admission and four
fixed stacks". The source command invokes build_disk_init_tls_owner_runtime
once. Its original 90-minute job remains untouched. A still-running step
does not establish a timeout, bottleneck, completed gate call or completed
stack proof.

## What the counts mean

source-callgraph.json retains ten exact source Git blobs and SHA256/byte
identities, thirty function bodies by exact hash and line span, the relevant
call lines, normalized direct edges, and their arithmetic expansion.

The expansion assumes the complete successful path. It stops at the old
98-object builder and earlier provider implementations. It also does not
expand component build/verify internals or the older linked-binding
recursion. Thus the listed visible entries are lower bounds on that
complete path, not counts already observed in the current unfinished job.
A failure can occur before any later entry. Even the old 98-object
builder's own final verification is outside this chosen expansion.

| Work within step 18 if it completes | Visible count | Source location |
| --- | ---: | --- |
| New 103-object native builder | 1 | top-level build -> native.build |
| Preserved complete 98-object builder | 1 | native102.build -> base.build |
| New TLS components | 4 | caller, snapshot, SET, arch-prctl builds |
| Versioned timer component | 1 | native103.build -> component.build |
| Gate authoring passes | 2 | compile_gate literal range(2) |
| Gate original-Core compilation passes | 2 | compile_gate literal range(2) |
| Actual ordinary mixed gate calls | 31 | mixed.build -> call_gate loop |
| Mixed gate result readback passes | 7 | mixed.verify |
| Original gate observation rows reread | 217 | seven readbacks of 31 retained rows |
| Reconstructed case lists | 8 | first build plus seven readbacks |
| Gate standalone canonical stack analyses | 10 | one compile-time analysis plus nine verify_compiled calls |
| New full-image static_bindings | 3 | one direct call plus two top-level verify_runtime calls |
| Boot, fault, syscall and IRQ proofs | 3 each | each static_bindings computes one set |
| native103.verify_build entries | 30 | native wrapper, gate prerequisite, link and full readback paths |
| native102.verify_build entries | 107 | 103 verification, gate inventory and whole-text composition |
| original98.verify_build entries | at least 129 | visible 102 verification plus old prefix linked_binding |
| Complete prefix-plus-timer native text compositions | 22 | compose_native_binding |

The 31 actual gate calls are not multiplied by the seven readback passes.
mixed.verify reconstructs the same inert ELF bundles and compares the
retained input/output/workspace records. It does not call call_gate or load
a provider. The eight reconstructed lists contain 248 logical case rows;
this is data-validation work, not 248 native gate executions.

The gate's canonical stack proof is recomputed by verify_compiled. This
happens once through loaded_gate, once after the gate campaign, and once
inside each of the seven mixed.verify entries. Together with the first
compile-time proof, that yields ten visible analyses of the same original
gate object. No gate or source custody check was removed here.

## Why four full-image proofs run three times

The top-level build does the following in order:

1. Build the complete native graph, then perform the native mixed admission.
2. Assemble and seal-link the separate complete image.
3. Compute static_bindings for that image.
4. Call verify_runtime while the report is BUILDING.
5. Set STATIC_BUILT and its complete artifact manifest.
6. Call verify_runtime again.

Each verify_runtime recomputes static_bindings. A static_bindings entry
runs the original boot and fault proofs and the new complete IRQ proof.
The IRQ proof itself invokes the complete 103-object syscall proof and
retains that result. The top level reads the retained syscall result; it
does not independently invoke an additional syscall proof.

The later workflow step 20 calls verify_runtime once more. That adds a
fourth set for the overall static workflow, but it is outside the current
step-18 inventory. Step 19 separately rereads the producer qualifications.

## Where repeated custody work is visible

native103.verify_build rereads its saved 102-object report and invokes the
102-object verifier. The latter rereads the 98-object report, invokes its
verifier, verifies all four added component reports and import contracts,
and compares source snapshots, metadata inventory and complete original
object hashes.

Whole-image native composition also verifies that 102-object report, then
calls its linked_binding. The linked binding verifies it again before
recursing through the original 98-object linked binding. The versioned
timer publication and syscall/IRQ proofs independently demand the same
complete composition, with full before/after image and object custody.

These edges demonstrate repeated work. They do not reveal how much wall
time each invocation consumes. The original 98-object verification itself
contains an older chain, and each component may reparse native code and
reread producer inputs and artifacts. Those deeper costs are not guessed
or converted into seconds here.

## Limits and next evidence

No duration per checker, archive, input byte or native invocation is
estimated. The actual seven input object sizes and current stage reached
must come from the original produced reports and completed workflow log.
An Actions step remaining in progress provides neither.

The existing job must finish or expose its original failure first. Any
later optimization should use that actual stage evidence and retain
equivalent complete input freezing, source/object/image rereads, native
admission, physical bindings and all four fixed stack assertions. This
analysis does not authorize skipping an old validate call, memoizing
unverified state, changing a gate, changing a stack budget or rerunning the
current job.
