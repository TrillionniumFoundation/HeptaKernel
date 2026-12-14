# Runtime 98 callback completion: complete CI contract

## Candidate scope

This workflow revision qualifies the 98-object candidate by retaining the
complete runtime-97 matrix and adding the ordinary callback-completion host
campaign and its exact-image binding campaign. It changes only
`.github/workflows/native-ext2-vfs-syscall.yml` and this CI explanation.
The underlying source candidate is
`cefc0594dd03cb5e227e0cea250fdb09fa71bdfe`, based on the complete runtime-97
workflow `f14f19cdb00745f12f914c7c1c51d7f83fc1bc75`.

A committed workflow is not an execution result. Until the exact candidate
finishes all required steps, the complete image remains **UNQUALIFIED**.
Previously measured standalone component results cannot replace this run.
No compiler, release lock, provider, source program, native capacity or stack
reservation is changed by this workflow revision.

The new component owns only the normal callback-completion observations after
successful bridge and NONBLOCK-end results. It preserves the captured raw
frame, returns a full-width status, and requires the caller to reload the
captured-frame pointer into RAX before the original register pops and RET.
The status zero is not the pointer returned by that architectural callback.

## Complete matrix and build ordering

All 95 runtime-97 target names retain their original relative order. The only
new targets are:

- `test-native-disk-init-callback-finish`
- `test-disk-init-callback-finish-binding`

The runtime matrix therefore contains 97 targets: one serial cache target,
then 96 targets under the existing `--output-sync=target -j2` invocation.
The cache test remains first because it checks an unchanged cache revision,
report and symlinks. The two new campaigns write separate output directories;
neither shares a writable campaign directory with another target.

Both invocations of `runtime_make` retain the same complete 27 assignments.
The 13 released compiler bootstraps, upstream pins, independent prior steps,
QEMU identity, native admission gates, provider qualification and artifact
retention all remain in force. No guessed compiler lock is introduced.
The existing 180-minute job limit is unchanged.

Immediately after the 13 compiler profiles, the existing early
`runtime_make disk-init-runtime` preflight builds the same final image with
the same assignments and output as the later matrix. This exposes compilation,
linking and stack failures before the expensive guest and host campaigns.
It does not skip a test or award runtime credit. The subsequent cache and
matrix targets must reuse the exact build receipt and both ELF identities;
the final receipt compares them with the preflight receipt.

The preflight records the actual final-image completion bound C alongside the
existing fault P/S bounds. It requires the current image to have 98 native
objects and 27 static native call sites, with all 97 predecessor objects
preserved. Its status remains `BUILT_AND_STATICALLY_BOUND`, with zero kernel
image executions, zero guests and zero triggered hardware faults.

## New ordinary host evidence

The unchanged completion host source is
`tests/test_disk_init_callback_finish.py`. Its source-bound native component
remains one object, one ABI record, zero relocations and native gate capacity
24, with no external provider.

The receipt requires these exact normal-return counts:

| Quantity | Required count |
| --- | ---: |
| Original seeded campaign | 1184 |
| Original control witnesses | 32 |
| All unmodified coordinator calls | 1216 |
| Admitted unmodified shapes | 1199 |
| Unmodified shape refusals | 17 |
| Compiled normal-return source variants | 32 |
| Total native coordinator calls | 1248 |
| Repeated calls on the same allocation | 16 |

The original campaign contains 896 boundary cases, 192 individual-bit cases,
64 seeded random cases, three whole-root patterns, 16 repeated calls and
13 malformed-shape cases. Four of the original control witnesses add the
remaining shape refusals. Every declared extent is fully allocated.

Each admitted call compares the complete read-only 160-byte frame and mutable
512-byte runtime root, plus 256 guard bytes. The full frame and 480 runtime
bytes must be preserved; result bits, opaque frame-address scalar and counter
arithmetic remain full u64. The count wraps normally at UINT64_MAX.

The independent compressed-trace replay checks all 1248 call records and
their attempt/return journal, all payload bytes, all guards and the exact
seeded inventory. Replay adds zero native calls. Source/object/loaded-text,
tool and saved-root identities are reread before PASS.

The host observes only terminal buffer states. It performs zero providers,
actual syscall returns, guests, privileged host calls, deliberate memory
faults, invalid-memory probes or machine-code mutations. It does not observe
the intermediate phase-13 store, prove that the opaque scalar is the actual
frame address, or qualify an architectural return. Those scope flags remain
false in the final receipt even when the host campaign passes.

## New exact-image binding evidence

`test-disk-init-callback-finish-binding` requires 53 distinct claim-only
rejection controls. It binds the final source, complete original native text,
both ELF images, the 160/512-byte roots, five machine argument words and the
actual callback tail. Its receipt requires:

| Quantity | Required value |
| --- | ---: |
| Current native objects | 98 |
| Preserved predecessor objects | 97 |
| Added native objects / ABI records | 1 / 1 |
| Added ordinary closed graph | 1 |
| Added bootcall objects / changed original providers | 0 / 0 |
| Current static native call sites | 27 |
| New resident roots | 0 |
| Initial callback debt | 224 |
| Configured syscall stack | 262144 |

The binding proves the complete u64 success guard precedes stack unwinding,
the captured pointer is reloaded after success, and the original register
restore and callback RET remain. The final receipt compares its physical and
transport bindings directly with the rebuilt runtime receipt.

These 53 controls do not execute native components, providers, guests, changed
images, protected-memory probes or illegal-memory probes. Their report stays
`runtime_qualified=false`. They cannot replace the inherited guest matrix.

## Mandatory complete-image stack proofs

Every proof retains the same threefold margin plus 4096-byte reserve.

| Stack | Fixed reservation | Required final-image bound |
| --- | ---: | --- |
| Boot | 65536 | unchanged complete boot call-graph proof |
| Fatal IST | 16384 | max(216 + P, 200 + S) |
| Current CPL3 syscall callback | 262144 | max of every measured callback path |

The fatal proof remains v2. It retains the 176-byte original frame, 32-byte
temporary control prefix, 208-byte capture, complete publisher bound P and
complete stop-start bound S. P must fit 3880 and S must fit 3896; standalone
bounds are not substituted. The diagnostic is not treated as a zero/nonzero
status. The 49 fault binding controls and 59 fault-stack controls remain:
19 shared controls, 40 HIA publication controls and zero legacy-prefix credit.

The syscall proof advances to
`heptakernel.disk-init-syscall-exit-stack-proof.v4`.
It requires both expected and actual completion kind to be
`hia-callback-finish-v1`, with independently measured final-image native
bound C greater than zero:

`normal_completion = 224 + 8 + C`.

This sequential peak joins the unchanged observer, NONBLOCK begin, complete
bridge, NONBLOCK end, exit publisher and same-stack fatal paths by maximum,
not by addition. The receipt requires
`required_stack_bytes = 3 * maximum_stack_bytes + 4096 <= 262144`.
It compares the full bound C and resulting peak across preflight, the binding
campaign and the syscall control report.

The proof binds the callback's return address at syscall_top minus 168, the
returned frame pointer at syscall_top minus 160, and the matching RET target
in the original capture entry. It requires the 168-byte debt before RET and
160 bytes after it. Neither a successful status nor the slot address can
substitute for the actual captured-frame pointer.

The syscall rejection inventory is 88: all 58 prior controls plus 30
completion controls. Copied objects and images used by static rejection
checks are never executed. The cache proof-readback inventory increases
from 19 to 23 and still recomputes all three mandatory stack proofs.

The new proof establishes the normal callback RET boundary. It explicitly
keeps `post_callback_architectural_return_qualified=false`,
`ordinary_user_return_qualified=false` and
`completion_standalone_bound_reused=false`. No additional general IRET,
nested-entry, interrupt, SMP or shadow-stack qualification is inferred.

## Preserved layer receipts

Only current-image counts advance. Historical source owners retain their
real predecessor counts:

| Receipt layer | Preserved objects |
| --- | ---: |
| Callback completion | 97 |
| Fault publication | 96 |
| NONBLOCK | 95 |
| Callback observation | 94 |
| Exit publication | 93 |
| Stop-start | 92 |
| Paging activation | 91 |
| Descriptor activation | 90 |

The fault binding layer still records 97 total objects and 96 predecessors,
while its current-image call-site count is 27. The NONBLOCK binding still
records 96/95. Its inherited real guest receipt uses current image 98/27.
The explicit bootcall composition campaign requires runtime 98, validation
peer image 99, four bootcall metadata objects in that validation image and
all 56 existing rejection controls. The runtime's original three bootcall
objects remain unchanged.

The complete NONBLOCK receipt is retained: 36486 host owner entries
(36459 original plus 27 controls), 16396 original router entries, 1208 fresh
Linux-host tested calls, 87424 full readback records and the unchanged
24-object/55-record/36-relocation/capacity-24 graph. Its legal-buffer guest
campaign requires four boots, 148 syscall returns, 640 sidecar bytes
and 163840 extended-tail bytes compared, with no deliberate faults.
The 146 original returns remain; workload A adds one normal ftruncate on each
board so its 13-byte append has headroom in the unchanged 4096-byte owner.
Controlled fixture execution and final paused-guest sidecar observations
remain distinct from unobserved intermediate sidecar states.

## Artifacts and acceptance

The existing artifact set is retained, including the complete runtime tree,
13 compiler outputs, preflight, full host/guest evidence and cache controls.
Two complete directories are added:

- `build/disk-init-callback-finish-host/`
- `build/disk-init-callback-finish-binding/`

The normal aggregate receipt requires exact source-bound host counts, all
53 binding controls, all 88 syscall controls and all 23 cache readback
controls. It records full report identities and complete-image C/peak values.
All previous runtime targets and independent gates must finish before
`OBSERVED_AFTER_COMPLETE_RUNTIME_MATRIX` can be written.

Full Linux acceptance remains HOLD and `full_hia_rewrite_complete=false`.
This workflow does not route execve into the default runtime or claim that
the standalone descriptor-transaction work completes process replacement.

## Authoring checks for this workflow revision

The candidate workflow was parsed as YAML; all 25 shell run blocks passed
`bash -n`, and both embedded receipt programs passed Python AST parsing.
A separate static comparison verified the unchanged 95-target subsequence,
27 assignments, 13 bootstrap commands, job budget and complete prior artifact
list. The added host fixture inventory was evaluated only as pure Python:
1184 original cases, 32 source controls, 13 campaign shape cases and four
malformed-shape witnesses, with no native function loading or invocation.

These authoring checks executed zero native component entries and zero guests.
They do not substitute for any runtime target or its report assertions.
