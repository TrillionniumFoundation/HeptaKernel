# Candidate: wait4 under the fixed no-child runtime policy

**This is an unpromoted source candidate.** The production
`src/x86_vfs_frame_bridge.hepta` remains unchanged. No compiler, C executable,
native fixture, linked kernel or guest has been run for this candidate.
Full Linux process compatibility and the complete wait4 contract remain open.

The candidate connects the existing raw wait4 planner and complete plan
validator to the frame bridge's real syscall selection and result publisher.
Its only successful wait interpretation is that the current process has no
child under the pinned default runtime policy. It does not create a child,
publish a terminal event, block, wake a waiter, consume an event or reap a task.

## Frozen source and exact changes

The inspected HeptaKernel baseline is
`d0bd819ae49a45db8a3af7ed2c65603afa0e6fa9`.

| Item | Git blob |
| --- | --- |
| Unchanged production bridge | `708348358e4854bbc9d9db8bd04e4dc107337e72` |
| New candidate `src/x86_vfs_frame_bridge_wait4_nochild.hepta.in` | `70007fdab798d2822579e9cf9b496fd9869577bd` |
| Complete forward/inverse source relation | `5c402d9fe7e89e11c60dc8f20166c9c1c03c8ced` |
| Complete original terminal/wait bodies | `4e3b888353dc359f717af19304c7177f189d80a3` |
| Complete original raw wait4 bodies | `9ed33e60cc977e8c151d05674f1fb60c7a7b84f4` |

The relation changes one existing exit-selector successor and inserts two
wait4 blocks before the existing metadata selector. It appends two private
adapter functions followed by every original function body from both existing
task modules. Only those modules' headers, import declaration and export
declarations are omitted from their private copies. Their original files are
unchanged, and the complete retained function bodies are identical.

There are still two public exports and four public imports. No original
function other than `native_vfs_frame_bridge` is edited. The original
resident bridge, capture/result adapter, metadata owners and old VFS dispatch
remain complete. The new candidate contains 97 functions, 526 blocks and
2,733 source operations; counting every block terminator gives the conservative
3,259-line instruction total. These source counts fit the unchanged
128-function, 1,536-block and 8,192-instruction payload limits. They are not a
new compiler-admission receipt.

See the [candidate ABI](../compatibility/x86-vfs-frame-bridge-wait4-nochild-candidate.json)
and the [complete source relation](../validation/native-wait4-nochild-candidate-8180/source-relation.json).

## Why the empty-child witness applies only to this runtime

The [source binding](../validation/native-wait4-nochild-candidate-8180/default-policy-source-binding.json)
records 39 complete source identities from the inspected HeptaKernel tree,
the locked Hepta authoring tree and the fixed Linux tree. The no-child argument
depends on these exact routes and their existing ownership contracts.

The default `Makefile` routes `all` through `disk-init-runtime`, its checked
cache entry, and `tools/build_disk_init_runtime.py`. The bootstrap constructs
one initial user context and enters its one `initial_frame`. The identity
contract is PID/TID 1 with no parent. There is no general task registry in the
32-byte active/exit record.

For the pinned x86-64 creator numbers 56/57/58/435
(`clone`, `fork`, `vfork`, `clone3`), every current selector takes the
noncreator route:

1. `native_disk_init_usercopy_frame` has owned I/O, metadata, pathname and
   vectored selections; none of these numbers select them. Its unconditional
   pathname-range predicate compares scalar address values and does not
   dereference such a value. The route reaches its legacy 81,920-byte prefix.
2. `native_disk_init_vm_frame` selects its VM owner only for 9/10/11.
   The ordinary path lends the exact VFS frame context at
   `system_context[65600,79312)`.
3. The frame bridge rejects bad root shapes, nonactive process records and
   inadmissible captures first. Valid creator requests miss identity, exit,
   metadata and the proposed wait4 selector.
4. The original resident bridge copies the saved frame and namespace into a
   packet, stages the user page, and reaches
   `native_linux_vfs_dispatch`. That dispatcher has no creator handler and
   returns its existing `-ENOSYS`. The packet and staging functions only
   perform their bounded copies. None invokes a task or child owner.

The same fixed dispatcher has no ptrace or exec handler. No other supported
operation changes the fixed identities or establishes child relationships.
On ordinary return, the assembly callback returns its original captured
frame pointer. The default timer records and acknowledges its event while
preserving all raw frame bytes; its IRQ terminal also returns the original
frame. The sole process's exit path publishes its existing exit record and
halts instead of choosing a successor.

This gives a source-conditioned invariant: initialization has no child;
supported transitions do not create or adopt one; termination cannot return
to this active process. **The four-zero active record alone is not proof of
an empty child set.** The candidate's empty ledger is a policy witness for
this closed runtime, not a newly implemented authoritative registry.

The witness is invalid if process creation, adoption, ptrace children,
alternate initialization, task switching or another task owner is added.
Promotion must recheck the source bindings and the existing one-BSP,
exclusive-root, IF/DF, no-nested-entry ownership conditions. This contract
does not apply to alternate foundation kernels or the independent task-owner
fixtures.

## Syscall and error contract

The branch follows the existing low-32-bit syscall-number policy. It is
selected only after the original exact 160/4096/13712 root guards, all four
active process words and complete raw-frame capture admission have passed.
Saved RDI and RDX are copied as full 64-bit words; the unchanged raw planner
interprets their low 32 bits as Linux `pid_t` and `int options`.

The fixed reference is Linux
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`,
`kernel/exit.c` blob `25a68e1a960529dbeb2dd3f966d81a21f8fe1399`.
Its wait flags and syscall table are preserved alongside the source evidence.

| Priority | Input or condition | Published raw RAX |
| --- | --- | --- |
| 1 | Options low32 contains a bit outside `0xe000000b` | `-EINVAL` (-22) |
| 2 | Legal options and PID low32 is `0x80000000` | `-ESRCH` (-3) |
| 3 | Other legal options beyond 0/WNOHANG, or selector 0/signed <= -2 | `-ENOSYS` (-38), outside this candidate's supported subset |
| 4 | Options 0 or WNOHANG; PID -1 or positive; pinned no-child policy | The validated original plan's `-ECHILD` (-10) |
| 5 | Unexpected planner status, failed validation or inconsistent plan result | `-EIO` (-5) |

Illegal options precede the INT_MIN check. INT_MIN precedes the unsupported
subset check. High PID and option bits are retained in the raw request but
do not change their typed low32 interpretation. A legal Linux option can
still be outside the candidate's supported subset; that scope deliberately
keeps `-ENOSYS` and is not credited as Linux wait4 equivalence.

For supported calls, the helper requires all of the following before using
the plan's actual Linux-result word:

- `native_task_wait4_plan` returns component status zero.
- `native_task_wait_plan_validate` validates the complete canonical request,
  unchanged empty ledger, header, snapshots and plan tail.
- Plan disposition is exactly 2 and the full result is exactly unsigned
  `18446744073709551606`, the bit pattern for -10.

The helper never publishes a planner's zero status as a successful wait result.
The original bridge publisher writes the full result to raw RAX and returns
bridge-control status zero. Component/control results and Linux results
remain separate.

The fixed Linux no-child path retains `wo->notask_error=-ECHILD`.
Both the status copy in `kernel_wait4` and the rusage copy in the syscall
wrapper require a positive wait result. The proposed branch performs neither
copyout and leaves the entire user root unchanged.

## Private workspace and ownership

The new adapters use only the first 544 bytes of the existing staging arena.
No public root, system context, assembly allocation, physical owner or stack
reservation is enlarged.

| View | Offset relative to bridge context | Bytes |
| --- | ---: | ---: |
| Raw eight-word planner request | 320 | 64 |
| Canonical empty ledger | 384 | 128 |
| Original canonical request workspace | 512 | 64 |
| Original complete plan | 576 | 288 |
| Original saved frame, readonly | 13536 | 128 |
| Original adapter request | 13664 | 16 |
| Original active/exit process record | 13680 | 32 |

The 544-byte work range is cleared on every selected wait4 call. The ledger
has its original magic, version 1, epoch 1, current waiter PID/incarnation/TGID
1, and all ten child words zero. The waiter fields refer to the caller of
wait4; they do not change the process identity's parent PID of zero.

The context adapter creates a readonly saved-frame loan and disjoint mutable
work loan. The planner call receives sibling raw64/ledger128 readonly loans
and mutable workspace352. These loans end before parent reuse. The validator
then receives only readonly canonical64/ledger128/plan288 loans; all end before
reading the result from the mutable parent. No derived loan crosses a block
edge or escapes either adapter.

The new path preserves namespace, packet, canonical VFS state and active32.
Only its private work and the original capture/result machinery may change
context bytes. User bytes are unchanged. Later ordinary VFS dispatch
overwrites the arena's first 4,096 bytes from the user root before stage-out,
so this private wait workspace is not returned by that path.

The original terminal-publish and consume functions remain in the retained
private source for exact body custody. Neither is reachable from the new
adapter. There is no event publication, stale-plan consume, status copy,
resource release, child creation, scheduling or blocking operation.

## Object counts, imports and actual link requirements

The current top-level builder requires **90 total native objects**.
The lifecycle audit's 87-object count describes its historical source tree.
The VFS ordinary closure has **32 objects, 68 ABI records and 42 external
CALL relocations**, already at its unchanged prelink capacity of 32.
The frame bridge occupies replacement index 26. Keeping the task bodies
private in that object avoids adding two separate task-provider objects.
These are source-bound inventory requirements, not an observed new image.

The candidate's predicted `.hia.abi` is 1,952 bytes: two exports and four
imports, preserving the original public header. The imports retain call-site
counts 2/1/2/1 in this order:

| Import | Typed parameters | Result | Calls |
| --- | --- | --- | ---: |
| `native_vfs_open_packet` | readbuf, readbuf, mutbuf | u32 | 2 |
| `native_vfs_user_stage_in` | readbuf, mutbuf | u32 | 1 |
| `native_linux_vfs_dispatch` | mutbuf, mutbuf, mutbuf | u64 | 2 |
| `native_vfs_user_stage_out` | readbuf, mutbuf | u32 | 1 |

All have read/write/trap effects and borrowed-view contract 1.
The source-derived metadata uses names at record-relative byte 168, including
absolute byte 200 for the first record.

The actual new object must be inspected before any link. All **six** external
CALL relocations require full type, symbol, addend, opcode, zero displacement,
target uniqueness and resolved `S+A-P` checks. Full nonrelocated text and
metadata must also match. The zero-relocation hash runner is not applicable.

The finite host fixture supplies four C fail-if-reached import sentinels.
Its selected paths must call none of them. This isolates the new branch but
does not qualify real VFS provider composition or the default runtime.
The later ordinary gate must use the real providers and retain the complete
32-object checks. The 90-object composition still needs each original closure
and separate final binding; there is no proposed single mixed-profile gate.

The production source binder reconstructs the existing metadata composition
and will reject an unreviewed replacement. Promotion therefore also needs an
explicit reviewed extension of that binding using this complete relation;
simply overwriting the production source cannot qualify it.

## Static stack findings and open machine gate

The candidate requires the released **disjoint** compiler:
853,923 bytes, SHA256
`f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07`.
The recent scalar-library compiler is not this compiler.

The locked Core authoring source reserves
`(highest SSA slot + 2) * 16 + 576` local bytes, adds an eight-byte RBP save,
and uses eight-byte ordinary CALL return slots. The static review counts
complete source definitions and follows the closed local call graph.

| Source prediction | Bytes |
| --- | ---: |
| Original common bridge local reservation, 248 slots | 4560 |
| First unexecuted draft, 263 slots | 4800 |
| Revised candidate, 257 slots | 4704 |
| Revised common-frame increase | 144 |
| New private context-adapter transitive path | 11512 |
| New wait path from the bridge's public wrapper entry | 16360 |

The deepest weighted new private path is
`frame_wait4_nochild_context -> frame_wait4_nochild ->
native_task_wait4_plan -> native_task_wait_plan -> tw_wait_check ->
tw_ledger_valid -> tw_zero`.
The public bridge and its wrapper sit above it. The outer usercopy and VM
wrappers, callback, entry debt, old dispatch branches and refusal paths are
not included in the 16,360-byte source prediction.

As a check on the source counting method, the original separate raw planner
and provider wrappers reconstruct the historical 8,648-byte bound and
30,064-byte policy requirement. The complete terminal provider reconstructs
9,544 and 32,752 bytes. These matches support the counting method; they do not
supply new machine-code evidence.

The first draft added 240 common-frame bytes. Under the unchanged factor
three, that increment would cost 720 policy bytes on any affected former
peak. It was revised before compilation and retained in history. The revised
144-byte increase would cost 432 bytes under the same conditional comparison.
**The historical 480-byte margin is not transferred to this candidate.**
No new machine peak or final capacity PASS is claimed.

The actual final checker must bind every native object and both image
encodings, derive the entry/callback debt and every reachable machine frame,
and require `3 * maximum + 4096 <= 262144` without changing the reservation,
factor, reserve, decoder, recursion or unknown-instruction rules.

## Finite regression source and arithmetic

The [C fixture](../tests/linux_wait4_nochild_frame_native.c) plans 6,056 entries:

| Group | Planned entries |
| --- | ---: |
| Ten PID boundaries, 142 option patterns, four high-word carriers | 5680 |
| Fixed sequential RNG corpus | 256 |
| Repeated requests on the same context | 64 |
| Existing identity requests | 28 |
| Logical root-length refusals within allocated storage | 6 |
| Existing nonactive-record refusals | 12 |
| Existing capture-admission refusals | 10 |

The option set contains all 64 combinations of the six legal bits plus each
of the 26 illegal single bits combined with three legal bases. The 6,000 wait
requests partition into 107 ECHILD, 3,256 EINVAL, 264 ESRCH and 2,373 deliberate
scope ENOSYS results. The explicit empty-child C model would enter its
`do_wait` stub 2,480 times.

Every call compares all allocated raw/user/context bytes, including adjacent
guards and the extra allocated byte used by the length-refusal cases.
The plan is 18,168 whole-root comparisons over 109,413,752 bytes.
The full raw RAX and the bridge's full machine RAX are observed. No invalid
host pointer, inaccessible page, privileged instruction or real user frame
is executed.

The [reference header](../tests/linux_wait4_nochild_reference.h) retains the
complete fixed 886-byte `kernel_wait4` body. It adds static storage and a
documented C type/function scaffold. Its `do_wait` is explicitly an
empty-child model; forbidden copyout is counted and must stay zero.
This is not a real Linux kernel invocation.

Only pure source arithmetic has run. Its final fingerprint is
`2765538c4cecdad3`, RNG state `f30e6e4d07fa262f`, and expected stdout is
318 bytes. The generated expectation is stored separately and cannot count
as a subject's returned output. The source-only metadata checker also
retains its first regular-expression failure and the precise correction;
that failure involved no compiler or native invocation.

## Remaining qualification and remaining Linux work

Before this candidate can replace the production bridge it needs the exact
released disjoint compiler, two retained fresh compilation observations,
canonical object/metadata/relocation checks, the finite host regression,
complete linked bytes, real-provider ordinary admission and the new final
runtime binding/stack proof. The relevant existing return/transport checks
remain required. Historical stopped workflows are not invoked by this source
package.

Even after those gates pass, nonempty child state, authenticated task
identity and generations, parent relationships, blocking and wakeup,
terminal-event ownership, consume/reap transitions, status/rusage copyout,
signals, thread groups and waitid remain separate integration work.
This candidate closes none of those general contracts.
