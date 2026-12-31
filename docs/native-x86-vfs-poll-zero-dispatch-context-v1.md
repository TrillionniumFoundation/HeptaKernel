# Poll zero-timeout: saved VFS stack-context admission

## Scope and current evidence

The original production attempt remains a failed build qualification. It completed 59 compiler processes and three prelinks, then rejected the original and candidate VFS libraries at the ordinary primitive stack-margin gate. No dispatcher fixture was called. Its complete report is Git blob 8ff0b02d49a392d3157783b607c59bfb1d0a2ad9. The two-library static diagnostic is 5fb949f04f9d62847530354b7ae2ed340447a606.

The new helper, x86_vfs_poll_zero_v1_dispatch_stack_context.py, prepares an independent file-only admission. It never changes that FAIL report, does not modify hia_primitives_native.py, and never requests a compiler, native decoder, subject-library load or target. Importing ctypes can open the process-image PyDLL(None) handle before test mocks exist. The pre-import outer audit records that system handle separately; it grants no target or qualification credit. Zero subject-library-load fields do not mean that no startup system handle was opened. Its source and 28 new contract methods are preparation until root records their first execution.

The evidence input runtime104 extract is 3e82fd862f3d96bbf22b2a169470ee221f1dfe05, 1,777,088 bytes, SHA256 363876a1553ed9a31e9a4e10efc5cb60930088876d2cae6c381c56a60ea66529. It comes from the actual 7,365,946-byte original report, SHA256 09ab48ef240121b8b82d45725584605b07c38e8f31dd80ea0d3b9fc6f44a96c1, already bound by the original 66bda445 qualification and default104 adoption. The extract preserves arbitrary-width JSON integers, complete original object bindings and the complete saved syscall call graph. The helper hashes the original syscall proof using Python integer-preserving canonical JSON before accepting its callback-return proof.

## The two stack contracts

The ordinary primitive helper computes 3 * (body + 8) + 4096 and requires that amount to fit 65,536 bytes. The fixed static analyzer also retains a raw depth limit of 65,536. Both facts are preserved, including the failed margin outcome for three exports in both libraries:

| Export | Original body | Candidate body | Original margin | Candidate margin |
|---|---:|---:|---:|---:|
| native_linux_vfs_dispatch | 28,568 | 28,840 | 89,824 | 90,640 |
| native_vfs_preadv2_syscalls | 21,944 | 21,944 | 69,952 | 69,952 |
| native_vfs_preadv_syscalls | 20,536 | 20,536 | 65,728 | 65,728 |

The ordinary primitive margin is not the actual default104 syscall allocation. The actual original image proof binds a distinct 262,144-byte syscall stack at [4460544, 4722688), the complete capture/callback/usercopy/VM/frame/VFS chain, and the same factor of three plus 4,096-byte reserve. This is an existing image- and object-bound contract, not an inference from an isolated ABI constant.

A saved context admission requires all 104 raw object bindings, all 104 loaded-text projections, the sealed-input multiset, and both original full-image identities. It matches all 23 original VFS objects to those original bindings. It then checks that the candidate reuses the first 22 objects byte for byte, retains all 23 exports, all 30 imports, all 53 ABI records and all 36 closed relocation sites. Only the unified-router object changes. Every export's actual bound, return site and lack of a handoff remain explicit; no failing export is excluded.

## Replacement calculation

The saved syscall graph contains 949 functions and 4,562 call edges. Each edge is checked as:

    bound = caller_debt + 8 + callee.bytes

The graph has no unresolved edge or recursive cycle. At most one router summary occurs on any nested stack path. Sequential calls are combined with maximum depth, not summed as simultaneous frames.

The candidate router summary grows by 272 bytes. Replacing that summary conservatively increases exactly eight ancestor summaries by the same amount. The other objects and their call interfaces remain fixed.

| Quantity | Original saved proof | Conservative replacement bound |
|---|---:|---:|
| Router body | 28,568 | 28,840 |
| Frame bridge body | 35,064 | 35,336 |
| VM frame body | 37,848 | 38,120 |
| Usercopy bridge body | 55,960 | 56,232 |
| Initial capture/callback debt | 224 | 224 |
| Bridge return address | 8 | 8 |
| Full context peak | 56,192 | 56,464 |
| Three times peak plus reserve | 172,672 | 173,488 |
| Configured stack | 262,144 | 262,144 |
| Capacity remaining after margin | 89,472 | 88,656 |

The unchanged normal callback-return proof is also bound to the entire original syscall proof. Its normal return component remains below the bridge maximum. Ordinary user return, asynchronous signals/interrupts, nested entry, SMP, reentrant stack ownership and general compiler or memory-safety correctness receive no new qualification.

This calculation is a substitution certificate for an existing saved context. It is not a newly linked 104-object ELF. A future production image still needs actual symbol, relocation, loaded-text and physical-stack binding. Neither this admission nor a later host fixture campaign installs a default runtime or grants guest-execution credit.

## Actual host stack is a separate prerequisite

The direct host FFI entry calls the six-word dispatcher, not the entire syscall bridge. Its actual entry must establish at least the margin for its selected router: 90,640 bytes for the candidate or 89,824 for the original control. A kernel stack constant, a host RLIMIT, a requested thread size or an earlier stack-pointer sample is not evidence of available stack at that machine entry.

A separate host guard is being prepared. It must bind the current thread's actual stack interval and the real RSP at the tail jump to the sealed target, preserve all six argument registers, and refuse without invoking the target if the available span, alignment, identity or ownership conditions fail. Instrumentation calls and gate executions must be counted separately from the 85 candidate plus one original-control dispatcher calls. No gate implementation or host observation is granted by this document.

## Execution separation and interfaces

The support helper and new contracts live in a separate support root. The helper reads the original frozen source tree at:

    /tmp/heptakernel-0095-poll0-dispatch-desktop-native-r1/worktree

It imports the original driver's pure verification helpers with their original module globals. It does not replace functions, patch a gate, rewrite a source pin or install a dispatcher. Original source snapshots, tools, compile records, prelink records, linked libraries, audit events and the complete original build artifact inventory are checked again as files.

The intended helper command is:

    python3 -I -S -B tests/x86_vfs_poll_zero_v1_dispatch_stack_context.py \
      --admit --failed-build ORIGINAL_FAILED_REPORT \
      --diagnostic FIXED_TWO_ELF_DIAGNOSTIC \
      --runtime104-extract FIXED_RUNTIME104_EXTRACT \
      --output FRESH_ADMISSION_DIRECTORY

The 28 newly declared contracts use the same three exact saved input files:

    python3 -I -S -B tests/test_x86_vfs_poll_zero_v1_dispatch_stack_context.py \
      --failed-build ORIGINAL_FAILED_REPORT \
      --diagnostic FIXED_TWO_ELF_DIAGNOSTIC \
      --runtime104-extract FIXED_RUNTIME104_EXTRACT -v

These commands have not been run during source preparation. The contracts combine small hand-written call graphs with mutations of the fixed saved reports. They prohibit compilation, decoding, native loading and process creation. They do not rerun the old source suite, 59 compilations, old boots or any stopped flow.

A successful helper report has status ADMITTED_CONTEXT, references the unchanged original FAIL, and keeps host_stack_precondition_established, fixture_execution_qualified and default_runtime_adopted false. The new continuation driver must consume that independent report and its host guard explicitly. It must preserve actual failure histories and actual per-phase counters; it cannot turn the old failed build into a COMPILED report.
