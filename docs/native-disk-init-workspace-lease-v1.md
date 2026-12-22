# Root-bound BSP workspace lease, version 1

This additive component joins the existing workspace activation implementation
to a one-shot bootstrap lease protocol. Its HIA source has been compiled by the
unchanged pinned kernel-profile compiler. The native evidence in this first
publication qualifies the closed component, its exact retained activation body,
and its complete reachable stack/call graph. It contains no privileged host
execution and grants no general Linux, SMP, transferable task, or default-runtime
acceptance.

The default runtime's physical claim, loader retirement, consumer contracts,
compiler locks, and four stack reservations remain unchanged. A separately
qualified image and real guest execution are required to connect this component
to their physical roots. In particular, the original `HKUSR001` user-memory
claim must retain its original type. This lease does not synthesize `HKDDOM01`
paired-domain ownership.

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

## Remaining integration boundary

This native publication closes the missing executable coordinator between a
completed original activation and an explicitly root-bound bootstrap lease.
Physical producer composition and privileged guest execution are separate
acceptance gates. The complete default runtime still requires compatible
versioned consumers for the additional workspace leaves before it can continue
through anonymous initialization and user entry. Paired-domain retirement,
task-pair physical ownership, lease transfer/release, SMP shootdown, and full
Linux compatibility remain outside this component's demonstrated scope.
