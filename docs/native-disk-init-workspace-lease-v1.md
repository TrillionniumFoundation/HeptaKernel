# Root-bound BSP workspace lease, version 1

This additive component joins the existing workspace activation implementation
to a one-shot bootstrap lease protocol. Its HIA source has been compiled by the
unchanged pinned kernel-profile compiler and bound into a separate 104-object
boot image. Fourteen actual PC/Q35 guest executions qualify the path from the
genuine original physical claim and completed original loader retirement to
the new lease: six completed ACTIVE publications, six preflight refusals, and
two post-install nonzero-payload controls that return 23 and remain POISONED.

The default runtime's physical claim, loader retirement, consumer contracts,
compiler locks, and four stack reservations remain unchanged. The separately
qualified image stops before anonymous initialization, syscall/timer setup,
and user entry. The original `HKUSR001` user-memory claim retains its original
type. This lease does not synthesize `HKDDOM01` paired-domain ownership, grant a
transferable task lease, or establish SMP or general Linux acceptance. Subject
privileged instructions execute only inside the actual guest.

## Native result

| Item | Observed result |
|---|---|
| Source | `src/disk_init_workspace_lease_v1.hepta`, 41,123 bytes, 30 functions |
| Profile | `hepta.hia.program.kernel-tlb.v1` |
| Native export | `native_disk_init_workspace_lease_v1(request:u64) -> u64` |
| Compiles | Two complete-source empty-PATH compiles of the coordinator, and two of the original activation reference |
| Subject object | One closed ELF64 object, zero undefined imports, zero external relocations |
| Native text | 31,418 bytes; 31 reachable functions including the public adapter |
| Original activation retained | All 16 internal functions; one exact contiguous 10,570-byte machine body at coordinator offset 20,799 |
| Maximum reachable component stack | 8,088 bytes |
| Conservative component requirement | `3 * (8,088 + 8) + 4,096 = 28,384` bytes |
| Available fixed boot capacity | 65,536 bytes; no enlargement |
| Exact atomic instructions | Two `lock cmpxchg QWORD PTR [rdx],rcx` sites, belonging to the retained install and rollback functions |
| Privileged host entries | Zero |
| Guest executions in this native capsule | Zero |

The source SHA256 is
`612275c302761cf3264dbf3e6e915f16ad384f984913b48699f169acd5589c84`.
The compiled renamed object SHA256 is
`687c007ad9e68eff123679b84ca89463d049fd6a24d5faf63a14e2149f364ecc`;
its complete text SHA256 is
`1ceed5d9339fe0de3633102167aaa00f0870247763793341a7cf825192f4b22d`.
The exact retained activation body SHA256 is
`fc78301122adbe1e4c8181f6be2d28195f4e4553c8d916b7e289f5c49df67f3b`.

These are artifact identities, not substitutes for the accompanying checks.
The saved verifier reruns source derivation, compiler qualification, object
shape checks, complete symbol/section comparisons, retained-body comparison,
source-to-machine call order, and the reachable stack analysis.

## Authority and entry contract

The entry takes the address of a 128-byte request. All declared roots must be
owned resident allocations in the identity-mapped kernel arena. The numeric
checks cover complete extents and overflow, not just their first addresses.
The live table, before table, and candidate table each occupy 24,576 bytes and
are page aligned. Their complete geometry is checked by the retained original
activation geometry function. The resident end must satisfy that function's
page alignment and `0x5de000` ceiling.

The request names these roots:

| Offset | Field | Complete declared extent |
|---:|---|---:|
| 0 | `HKWLQ001` magic | 8 |
| 8 | Version 1 | 8 |
| 16 | Resident end | Scalar |
| 24 | Live CR3 root | 24,576 |
| 32 | Original paging request | 320 |
| 40 | Original physical workspace claim control | 24,640 |
| 48 | Original loader-retirement receipt | 64 |
| 56 | Original loader-retirement state | 16 |
| 64 | Before-table storage | 24,576 |
| 72 | Candidate-table storage | 24,576 |
| 80 | New lease record | 128 |
| 88 | Complete original runtime context | 512 |
| 96 | Complete original system context | 122,880 |
| 104 | Physical payload base `0x620000` | Scalar |
| 112 | Payload size 1,048,576 | Scalar |
| 120 | Generation 1 | Scalar |

The new before, candidate, and lease roots must be disjoint from every other
declared extent and from one another. Existing readonly parent/subview
relationships remain possible, including the paging request within its complete
system context. Image qualification must additionally prove that the new roots
exclude every original resident root and all four fixed stacks.

Entry requires one exclusive BSP phase with IF clear. The caller must exclude
NMI/reentry, concurrent CPUs, and DMA mutation of these roots. The genuine
physical claim and original loader retirement must have completed once before
entry. Their successful record schemas are checked by the coordinator. Their
actual provenance comes from independently bound predecessor objects, actual
boot call order, and complete original-root observations. The raw-address
profile's header checks do not establish this provenance by themselves.

## Transaction and publication

Preflight checks actual RFLAGS, request geometry and schema, a completely fresh
128-byte lease, the original claim's eight-word successful header, the complete
original retirement receipt and state, and exact current CR3 equality. No new
root is written during a refused preflight.

After admission, the coordinator publishes PREPARED and fills the root/generation
bindings in the lease. It copies all 3,072 live table words to both new table
buffers. Only candidate indices 1,568 through 1,823 change: each receives its
corresponding 4 KiB physical workspace frame with supervisor, writable, and NX
permissions. Every other candidate word is copied exactly.

The lease enters INSTALLING immediately before calling the retained original
activation function. That function preserves its complete original mode,
parent, full-table, atomic install, CR3 reload, and rollback implementation.
The caller records its entire returned u64 status. A nonzero result returns
unchanged and leaves FAILED, except original status 13 leaves POISONED.

An activation result of zero is followed by three new native observations:

1. Read CR3 and compare every live table word against the complete candidate.
2. Read every eight-byte unit of the entire mapped 1 MiB payload and require zero.
3. Read CR3 again and repeat the complete 3,072-word table comparison.

The table relation permits only the original narrow, monotone hardware A/D
changes: A in present nonleaves, A/D in present leaves, and no ignored bits in
absent entries. The coordinator records the observed root and complete zero-read
extent, then publishes ACTIVE last. The two external table readbacks cover
6,144 words in total, in addition to checks inside the original activation body.

This is an exclusive-phase publication protocol. The ABI explicitly makes no
multiword atomic publication claim. Consumers may use only a completed ACTIVE
record whose immutable root/generation bindings still match their owner.

| Result | Lease state | Meaning |
|---:|---|---|
| 0 | ACTIVE, phase 3 | Activation and all new postconditions completed |
| 6 | Untouched fresh lease | Invalid request or complete geometry |
| 9 before transaction | Untouched fresh lease | Current CR3 differs |
| 16 | Untouched existing lease | IF set or a nonfresh lease |
| 21 | Untouched fresh lease | Original claim success header differs |
| 22 | Untouched fresh lease | Original retirement receipt/state differs |
| Nonzero original activation result except 13 | FAILED, phase 4 | Original status retained exactly |
| 13 from original activation | POISONED, phase 5 | Original uncertain rollback result |
| 23 | POISONED, phase 5 | A nonzero payload byte was observed after installation |
| 24 | POISONED, phase 5 | A post-install root or table comparison failed |

The complete 128-byte lease contains magic, version, phase, generation, root,
request, claim, retirement, before/candidate addresses, resident end, activation
status, observed root, observed zero-byte extent, attempt count, and
postcondition status. A repeated call using an unchanged successful request
finds the nonfresh lease and returns 16. There is no reset, transfer, release,
retry, or SMP ownership API in this version.

## Compiler and retained implementation

`tools/author_disk_init_workspace_lease_v1.py` derives the new HIA source from
explicit new functions plus the unchanged complete original activation source.
Private definition/call renaming is exactly reversed before acceptance. Neither
the original source nor its lock is edited.

The existing kernel compiler is pinned to Hepta commit
`565ee9bb13c06e6aaf748611747617379b76c4c2` and compiler SHA256
`b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78`.
The original `bootstrap_hia_kernel.validate_compiler` gate checks its source,
three generation images, both rebuilt compilers, original compiler, and
qualification report. The new subject is emitted directly by that native
compiler. GNU objcopy performs only the public-symbol rename; complete
allocated text, symbol attributes, and nonmetadata sections are compared.
There is no assembler implementation of the HIA body or fallback emission path.

The stack checker uses the unchanged existing analyzer and margin policy.
It models only the two exact already-qualified atomic encodings as stack
neutral, retaining their actual address, bytes, and operand record. Their
ownership is tied to the exact retained install/rollback functions. Every
reachable source function's ordered call list is matched against the native
call targets. The analysis does not execute privileged code on the host.

## Reproduction and saved readback

With the original qualified compiler directory available:

```sh
python3 -B tools/author_disk_init_workspace_lease_v1.py --check
python3 -B tests/disk_init_workspace_lease_v1_build_support.py \
  --kernel-compiler-dir /path/to/qualified/kernel-compiler \
  --output /path/to/fresh/workspace-lease-native
python3 -B tests/disk_init_workspace_lease_v1_build_support.py \
  --verify-report /path/to/fresh/workspace-lease-native/report.json
```

The output must be fresh. The native build retains the four exact compile
stdout/stderr pairs, frozen complete stdin sources, raw and renamed objects,
15 frozen source inputs, tool identities, compiler qualification, call graph,
retained-body proof, and artifact inventory. Saved verification recompiles
nothing and enters no privileged code.

The published capsule is
[`native-evidence.tar.xz`](../validation/workspace-lease-v1-20261222/native/native-evidence.tar.xz).
It is 667,276 bytes, SHA256
`8d9b6f1eeef3a460b45727adf33b51d4ae96bf362f657f47ab4dee92a8581e61`.
It contains 45 regular-file members and 8,914,466 uncompressed bytes. Every
member's actual bytes and mode were reread after compression, and the downloaded
copy was independently rechecked against its complete member manifest.

The capsule retains all native outputs, frozen source inputs, every compiler
artifact read by the original compiler qualification gate, the qualification
report, the recorded native host-tool binaries, and the packaging program.
`original-paths.json` maps the strict original absolute identities to members;
`archive-members.json` lists their sizes, SHA256 values, and modes. The saved
report SHA256 is
`748d0d4f3121e0befae17c3390b4b562e9e0ee9792f2fdf2ccc34e11bcd6c94b`.

Strict replay requires the recorded absolute paths and matching Python/tool
runtime dependencies. The archive is evidence and reconstruction input; it
does not install system binaries or replace permission checks. Do not rewrite
report paths or hashes to make a different environment appear identical.

## Original physical producers and separate boot image

`tools/build_disk_init_workspace_lease_v1_runtime.py` retains all 103 objects
from the original physical-workspace claim image and appends this one closed
object. All 133 original external relocations remain unchanged. The original
103-object saved verifier runs before qualification, including its original
native claim/provider validation and boot, fault, syscall-exit, and callback
stack checks. Its fixed 101-object predecessor report, historical full-verifier
PASS receipt, all 101 objects, complete source inputs, images and tool identities
are reread. No report, historical source identity, original compiler lock, or
original verification algorithm is rewritten.

The original predecessor report SHA256 is
`f5951b4459d1ddaad244a5409d5f71f86eda8e473ebd200ece45c089334d7de9`.
Its exact 101-object baseline report is 38,362,570 bytes, SHA256
`4b009f18e9f1b743aaa2bd7c56695fe0c6f41e2dc08cc3f2784c83b95179c398`.
Missing original report/images were restored create-only from the already
published authentic predecessor capsule, SHA256
`3036585b7729dc2b0b7d0906c493c2f260623faa0488fb39e3de1961e4ca44f7`.
The current qualification reruns the complete original 103-object saved gate;
it does not claim a new execution of every nested historical 101-object build.

Each new image binds every complete native text and metadata section, every
declared relocation, all exported symbol attributes and the complete observer
object to both ELF64 and the actual ELF32 boot image. The only wide absolute
symbol representation rule is the original `HIGH_ALIAS` SHN_ABS constant:
`0xffff800000000000` has the explicit low-32-bit representation zero in ELF32.
Allocated addresses and all runtime symbols retain exact equality. The full
diagnostic that established this distinction is preserved.

The derived linker changes only the original resident ceiling from `0x5df000`
to the stricter `0x5de000`. Forward and inverse source comparison prove this
single change. All executable bytes remain below the original `0x400000` data
base. Complete original writable symbol addresses and all four original stack
capacities are compared against the predecessor, with the new resident-end
symbol explicitly accounted for.

| Root | Complete actual interval |
|---|---|
| Original claim control | `[0x4d2000, 0x4d8040)` |
| New before-table snapshot | `[0x4d9000, 0x4df000)` |
| New candidate table | `[0x4df000, 0x4e5000)` |
| New lease | `[0x4e5000, 0x4e5080)` |
| New result/done observations | Immediately after the lease; 24 bytes |
| New request | `[0x4e6000, 0x4e6080)` |
| Resident end | `0x4e7000` |

Every added root excludes all original mutable roots and fixed stacks. The
request is BSS, preserving the original 126,976 initialized writable bytes and
the original loader-zero admission. A precisely bound 272-byte sequence of
16 `movabs`/RIP-relative stores materializes the request after genuine loader
retirement. Fixed argument setup, native call, result observation and an
unconditional branch to the original halt complete the transport. There is no
assembly replacement for the HIA lease or activation body.

The complete reachable boot stack is 20,320 bytes. The unchanged full boot
analyzer and margin policy require `3 * 20,320 + 4,096 = 65,056` bytes, within
the original 65,536-byte reservation. Its full function/instruction graph and
entry accounting are retained. All original claim, loader-retirement and new
lease calls are reachable, while anonymous, syscall, timer and user-entry paths
are unreachable. The observer also reads identical before/after RSP at the
original boot-stack top; this endpoint observation does not replace the complete
static maximum-stack proof.

## Fourteen actual guest executions

`tests/test_guest_disk_init_workspace_lease_v1.py` runs the fixed matrix below
on both `pc` and `q35`, with one CPU and the original qualified QEMU runtime.
The exact same production image is used for the poisoned-payload controls.

| Case, on each board | RAM / ext2 | Actual outcome |
|---|---|---|
| Production stimulus a | 32 MiB / 1 KiB blocks | Status 0, ACTIVE phase 3 |
| Production stimulus b | 64 MiB / 4 KiB blocks | Status 0, ACTIVE phase 3 |
| Immediate repeat | 64 MiB / 1 KiB blocks | First 0/ACTIVE; second 16, complete lease and snapshots unchanged |
| Wrong claim pointer | 64 MiB / 1 KiB blocks | Status 21, fresh lease and new snapshots untouched |
| Wrong retirement pointer | 64 MiB / 1 KiB blocks | Status 22, fresh lease and new snapshots untouched |
| Generation 2 | 64 MiB / 1 KiB blocks | Status 6, fresh lease and new snapshots untouched |
| Post-install nonzero payload | 64 MiB / 1 KiB blocks | Status 23, POISONED phase 5, never ACTIVE |

QEMU starts paused with an entirely nonzero payload and distinct guard bytes.
The original claim must genuinely zero the payload and retain its actual
physical admission record. The original loader maps and fills five ELF pages,
then completes its real retirement protocol. An independent original PMM oracle
predicts all six original selected user pages; all five ELF pages are compared
against their actual program bytes. The sixth initial-stack page is observed
as opaque because the original stack initializer has not run.

The observer uses hardware breakpoints and read-only QMP memory observations.
It captures complete original claim control (24,640 bytes), retirement receipt
(64), retirement state (16), boot work (16,384), original user claim (12,288),
runtime (512), system context (122,880), all live table words, the new snapshots,
request and lease, the entire 1 MiB payload and both 4 KiB guards. Original
ownership roots are compared before and after. CR3, IF=0, CPL0 and RSP are
checked against the actual stopped CPU. Every complete RX segment is compared
against the original loaded ELF, including while breakpoints are armed.

Production, repeat and all preflight-refusal cases contain zero live guest
memory writes by the observer. In each poisoned-payload control the observer
stops at the genuine native `wl_payload_zero` entry, after original activation
and the first full table check. It records an entirely zero payload, writes
exactly one declared byte `0x7f` at `0x71ffff`, rereads the exact one-byte
difference, removes the hardware breakpoint and resumes. The native zero-read
rejects the payload and publishes POISONED with status 23. These are explicit
data-fault controls, not production behavior. There are no software text
breakpoints, register writes, code patches or undeclared memory writes.

The final full guest report is 9,610,091 bytes, SHA256
`57115f8666f0b20c286b684ab8d2e3d9422e345988c22cb457584b834b74ccb3`.
A fresh process then reread the exact original native/runtime producers, all
QEMU runtime files, every frozen source and every saved guest byte. This full
replay passed with zero additional compiler calls or guest boots.

## Independent review and retained failed attempts

Two independent saved-evidence reviews ran the unchanged full verifier and
original observer. The first actual PC guest refused 58 isolated saved
mutations, including every one of the 16 lease words and the original claim,
request, retirement, context, live table, snapshots, payload, guards, RX, RSP
and QMP transcript bindings.

The complete matrix review independently checked five images times 104 whole
native objects times both ELF representations: 1,040 complete object bindings.
It compared 43,008 before/after table-word pairs across all 14 runs, with the
complete payload, guards and original ownership roots. Its 54 refused saved
mutations include all status/phase and guard controls, candidate writes in all
six preflight refusals, erased/undeclared writes in both poisoned cases, and
both repeated-call status controls. Neither review compiled or booted anything.

Both reviewer programs, complete reports and durable process stdout/stderr and
exit witnesses are retained. Their source SHA256 values are respectively
`b574f9cd5eca956fb179a49925df8d9e29df36502829519f685fe28419ccd974`
and `eae41cc4d2e014130e58783baa4e7a467ef02e21d8ab86d09e579204492e3b0b`.

The evidence also retains failed attempts: the initial initialized tail was
rejected by the unchanged loader-zero gate; the next image exposed the explicit
wide SHN_ABS representation difference; a later fresh replay rejected a
tuple/list serialization mismatch in the new receipt. The accepted production
image requires an actual on-disk saved reread before success. Two preflight
attempts failed before QEMU, and the first full matrix attempt hit the remote
`/tmp` quota while preparing images, before any machine was started. The final
matrix was built in a separate fresh home-directory output; no bound old tree
was moved, deleted or relabeled.

## Guest reproduction and evidence reconstruction

The Makefile entry `tools/workspace_lease_v1.mk` provides separate native,
runtime, guest and saved-verification targets. Direct commands expose the same
explicit prerequisites:

```sh
python3 -B tools/build_disk_init_workspace_lease_v1_runtime.py \
  --prior-report /original/103-object/runtime/report.json \
  --prior-readback /original/103-object/readback.json \
  --component-report /qualified/lease-native/report.json \
  --output /fresh/lease-runtime
python3 -B tests/test_guest_disk_init_workspace_lease_v1.py \
  --runtime-report /fresh/lease-runtime/report.json \
  --qemu /qualified/qemu/runtime/run-qemu \
  --qemu-binary /qualified/qemu/runtime/usr/bin/qemu-system-x86_64 \
  --output /fresh/lease-guests
python3 -B tests/replay_disk_init_workspace_lease_v1.py \
  --report /fresh/lease-guests/report.json
```

The full experiment's source, results, independent review reports and sealed
archive identities are published under
[`validation/workspace-lease-v1-20261222/full`](../validation/workspace-lease-v1-20261222/full)
while the complete compressed capsule is still being transferred from ai395
in five parts. This source/results publication does not claim that all parts
are already downloadable. The sealed archive retains actual outputs and logs,
all used frozen source copies, native objects,
compiler qualification artifacts, the original baseline and claim inputs,
the entire qualified QEMU runtime, both independent reviews and failed attempts.
Its `summary.json`, `archive-members.json`, `original-paths.json`, `inventory.json`
and `archive-readback.json` give exact archive identities and reconstruction
scope. `publication-status.json` separately records the incomplete GitHub
delivery. Once all five parts are published, join them in lexical order to
obtain `full-evidence.tar.xz` and check the full archive identity before use.

Identical immutable file bytes with the same mode share a single regular-file
archive member. The complete original-path map retains every distinct source,
output and report identity. Every member's actual bytes and mode, every original
file, and every split part were reread; the joined part hash must equal the full
archive hash. Extraction to a staging directory alone does not satisfy the
strict saved verifier's original absolute paths. Restore only authorized paths,
preserve their exact bytes/modes, and retain matching Python and host-tool
runtime dependencies. Do not edit reports to disguise relocation. The older
nested full-101 build tree remains an explicit additional dependency for
rerunning that historical verifier itself; the complete inputs consumed by the
unchanged current 103-object saved gate are retained in this capsule.

## Remaining integration boundary

This publication closes the executable and observed path from genuine physical
claim and completed loader retirement through workspace activation to a
root-bound bootstrap lease. The complete default runtime still requires
compatible versioned consumers for the additional workspace leaves before it
can continue through anonymous initialization and user entry. Actual paired
pool production, ownership handoff for already staged old pages, task-pair page
initialization, live grants, lease transfer/release, SMP shootdown and full Linux
compatibility remain outside this component's demonstrated scope.
