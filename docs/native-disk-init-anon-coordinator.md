# Native anonymous-memory transaction coordinator (v1 checkpoint)

This document retains the coordinator v1 qualification at published commit
`2aabe53fd0878abe0168f89abcfe1d18ad98bdfc`. Its counts, image/source identities
and unsupported-policy statements describe that checkpoint. The current source
adds bounded non-executable `mprotect`; see the [current contract](native-disk-init-mprotect.md)
and [current validation receipt](../validation/native-disk-init-mprotect-20261212.json).
The context geometry and underlying providers are retained, while the
coordinator and frame source bindings have explicit version-2 lineage.


This checkpoint qualifies ordinary host-buffer transactions in
`native_disk_init_anon_init` and `native_disk_init_anon_syscall`. The frozen
native caller executes with the real native PMM allocator, map policy,
shadow-table builder and ownership guard. Two explicit arithmetic-only doubles
replace the privileged publication and page-zero terminals in the host link.

The [validation receipt](../validation/native-disk-init-anon-coordinator-20261212.json)
binds a fresh **374-entry** campaign, **175 committed transactions** and
**24,248,326 complete-root bytes compared**. It records zero guest boots,
actual Linux syscall instructions, real privileged-terminal calls, physical
page operations, live page-table publications or CR3/TLB operations. Default
runtime integration needs separate evidence. Full Linux acceptance remains
**HOLD**.

## Sources and ABI

The production owner is
[`src/disk_init_anon_coordinator.hepta`](../src/disk_init_anon_coordinator.hepta).
Its [ABI](../compatibility/disk-init-anon-coordinator-abi.json) and
[build helper](../tests/disk_init_anon_coordinator_build_support.py) bind exact
source, retained helper adaptations, compiler signatures and linked text.
The [independent campaign](../tests/test_disk_init_anon_coordinator.py) builds
expected complete roots from mathematical ownership sets and independent wire
models.

Both native entries accept:

```text
(pool: readbuf[12288], claim: readbuf[12288], context: mutbuf[40960]) -> u64
```

Pool and claim are immutable roots from the
[PMM initializer](native-disk-init-pmm.md) and
[initial six-frame claim](native-disk-init-user-memory-claim.md). Current official
metadata lives in context. The original claim remains an ownership baseline;
it is never treated as the current allocator state.

### Context layout

| Offset | Bytes | Meaning |
| ---: | ---: | --- |
| 0 | 256 | Immutable configuration, `HKVMC001`, version 1 |
| 256 | 128 | Published state, `HKVMR001`, version 1 |
| 384 | 64 | Admission request |
| 448 | 32 | Map-policy reply |
| 480 | 32 | PMM request |
| 512 | 24 | PMM reply |
| 544 | 128 | Publication request |
| 672 | 64 | Page-zero request |
| 736 | 16 | Shadow reply |
| 4096 | 4096 | Official allocator metadata capacity |
| 8192 | 544 | Official anonymous-frame book |
| 9280 | 544 | Mapping-transition request capacity |
| 12288 | 4096 | Private staged metadata |
| 16384 | 544 | Private staged book |
| 20480 | 4096 | Previous metadata snapshot |
| 24576 | 5216 | Shadow request |
| 32768 | 4096 | Table A |
| 36864 | 4096 | Table B |

Official and staged metadata-plus-book views are exactly 4,640 bytes. Gaps
`[536,544)`, `[752,4096)`, `[8736,9280)`, `[9824,12288)`, `[16928,20480)` and
`[29792,32768)` are untouched. Whole-context comparison includes these gaps and
all private capacity tails.

The 32 configuration words are:

```text
magic, version, kernel_start, kernel_end,
pml4, pdpt, kernel_pd, user_pd,
context_base, context_bytes, table_a, table_b,
virtual_window, window_pages, pool_low, pool_high,
pool_root, pool_bytes, claim_root, claim_bytes,
metadata_bytes, book_bytes, page_bytes, reserved[9]
```

Fixed values include kernel start `0x100000`, context size 40,960, anonymous
window `[0x40200000,0x40240000)`, 64 slots, PMM window
`[0xc01000,0x4000000)`, pool and claim sizes 12,288, metadata capacity 4,096,
book size 544, page size 4,096 and nine zero reserved words. Kernel end is page
aligned and at most `0x3ff000`.

The declared original table slab, context, pool and claim must be disjoint and
fit inside the declared kernel image. `pdpt=pml4+4096`,
`kernel_pd=pml4+8192`, `user_pd=pml4+16384`; table A and B are context offsets
32,768 and 36,864. These are numeric admission rules. Host fixtures use authored
numeric addresses. Actual resident pointer identity requires runtime caller and
privileged-terminal binding; the host campaign does not establish it.

### Published state

The 16 state words are:

```text
magic, version, generation, active_index,
used_metadata_bytes, arena_count, live_pages, free_pages,
last_linux_result, last_kind, last_first, last_pages,
published_transitions, reserved0, reserved1, reserved2
```

Initialization requires zero state/book and official metadata containing the
six retained initial owners. It stages an empty versioned book, authenticates
complete ownership, requests attachment of table A, then commits official
state. Generation starts at 1, active index at 0 and live anonymous count at 0.
Free count equals the original claim's remaining free count. Last-operation
and reserved fields are zero. The real publisher requires both tables empty;
host fixtures supply that state and do not qualify privileged admission.

Later, book generation equals state generation, transition count equals
`generation-1`, active index is transition parity and free count is original
post-claim free count minus live anonymous owners. The
[ownership guard](native-disk-init-anon-ownership.md) proves that complete
official metadata contains exactly the six retained owners plus unique nonzero
book entries. It checks geometry, bitmap/free counts, padding and the zero
capacity tail. All 512 active PTEs must agree with the book: the first 64 may
contain user RW/NX leaves; other entries are zero. Hardware A/D bits are allowed
only on present owned leaves.

## Policy and transaction order

The 64-byte request contains operation 0, normalized syscall number, address,
length, protection, flags, fd and offset. `mmap` number 9 accepts protection 3,
flags `0x22`, zero hint and zero offset. Length rounds to pages. Virtual slots
use the first available contiguous run; physical pages are independent
first-free allocations in arena order and may span discontiguous arenas. The
fd field is ignored for this anonymous policy. `munmap` number 11 releases
admitted owned entries and permits holes. Empty unmap returns zero without
changing generation. This owner does not implement `mprotect`, `brk` or other
syscall numbers.

| Signed result | Component meaning |
| --- | --- |
| Nonnegative | Initialization, no-op unmap or transaction result |
| `-22` | Invalid roots/configuration or malformed admitted request |
| `-16` | Occupied initialization state or book |
| `-38` | Unsupported syscall number, including `mprotect` |
| `-95` | Unsupported mapping or unmapping policy |
| `-12` | Insufficient virtual slots or private allocator free pages |
| `-75` | Nonempty transaction would wrap generation |
| `-5` | Ownership, state, provider or terminal failure |

Results use full-width `u64` signed encodings. These are host component calls,
not executed Linux syscall instructions.

The transaction validates live state and the active table, stages the official
metadata/book, admits the request and queries the private allocator count. A
mapping privately allocates each frame and retains its previous exact metadata
for the zero terminal. Zero must succeed before the frame enters the proposed
book. Unmapping releases entries only in private metadata. The coordinator
then authenticates the proposed owner set, checks the final free count, builds
the inactive shadow table and calls publication. Only publication success
reaches the bounded official copy and state update. No further fallible
provider or privileged-terminal call occurs in that commit path.

Errno preserves official metadata, book, published state and the current active
table. Private scratch and the inactive table may change; the independent
model compares those changes exactly. In real execution a zeroed but
unpublished free frame could already have changed before a later refusal.
No physical zeroing occurs in this host campaign.

The real publisher switches one PDE and reloads the same CR3. Its two 32-bit
parent writes and the subsequent official commit require exclusive BSP
execution with IF clear and no concurrent NMI-side ownership activity. This
is not an SMP or concurrent-reader protocol. Entry-to-return observations and
static source order are separate evidence; there is no instruction-time
hardware observer in this campaign.

## Metadata length and readable capacity

The zero-terminal request remains 64 bytes. Its word at offset 32 is the
logical `used_metadata_bytes`, still checked in the range 105 through 4,096.
The two readonly metadata views passed to that terminal are each the complete
4,096-byte capacity. Capacity tails are not part of the logical allocator
metadata and do not supply ownership information.

This distinction allows the provider to read packed metadata bytes and
unaligned arena-header words through aligned 32-bit accesses entirely inside
the declared capacity. The coordinator changes one HIA instruction in
`ac_zero_exact`: the shared subview length changes from `int.cast(n)` to
`const(4096)`. Both existing metadata borrows use that value. The request,
logical-length validation, branches and every other transaction-source byte
remain unchanged. The ABI/build helper checks the inverse adaptation against
the complete previous source hash.

The arithmetic-only zero double now accepts exactly `[64,4096,4096]`. Trace
predictions record these capacity lengths separately from the logical length
inside the request. This makes an accidental old-length call fail ordinary
mapping cases. The native provider and its aligned packed-reader qualification
remain distinct from this host transaction campaign.

## Exact native and host binding

The caller uses
[`hepta.hia.program.vmviews.v1`](native-hia-vm-views.md), contract 3, with eight
`.hia.vabi` records and ten declared external call sites. Exports use three
views, six scalar register words, `u64` results and effect mask 30. The ordinary
providers retain contract 1 in `.hia.abi`. The production helper compiles the
caller twice with empty `PATH` and requires identical output. It links nine
actual objects without executing real privileged terminals. Independent
ordinary graphs retain their native admissions; the structural contract-3
observer is not a general mixed-profile native gate.

For the host campaign, the four directly used PMM/map/shadow/ownership objects
form a separately admitted graph of four records and zero relocations. Each
host library contains those four unchanged native providers, the original
caller and two arithmetic doubles:

| Host variant | Publication double result | Zero double result |
| --- | ---: | ---: |
| `success` | 0 | 0 |
| `zero_refusal` | 0 | 10 |
| `publish_refusal` | 9 | 0 |

The doubles check lengths and return the chosen status without accessing
semantic input views or frame addresses. Compiler-generated private stack and
scalar argument transport still occur. Their raw six-word ABI adds no extra
`.hia.vabi` section. Independent disassembly review finds no privileged
instruction. The real privileged objects are excluded from every loaded host
library.

All complete object text is bound to the final libraries, allowing only the
ten declared relative-call operand relocations in the caller. Each library's
complete 248,816-byte loaded text is compared with its file before and after
the campaign. The original source, object and text identities are:

| Artifact | SHA-256 |
| --- | --- |
| Coordinator source | `06f5fe3f46b3d417631e869d0cb145809fbaf985c54d8a93fbd4dbdc584e368d` |
| Coordinator ABI | `81d9b5018f784aeb4dcd7a1f448ced45c18d645a90ec070a696a9aab1513dd3c` |
| Coordinator object | `aa669637dabb1be27140afbea794acd6926d387ab442eb2c8860abbc93f0ec7f` |
| Original 65,856-byte caller text | `bfa91730e555a6e3545efe4116d1fa9802e44a95ee4b9838670efb5115999bea` |
| Final test source | `a38c9d96c3b9b68347fd760daaed6db243f244445459bfbaa9d660c191244e4b` |

## Fresh campaign observations

| Actual measurement | Count |
| --- | ---: |
| Coordinator entries | 374 |
| Initialization entries | 34 |
| Syscall-shaped host entries | 340 |
| Accepted initializations | 18 |
| Committed transactions | 175 |
| Accepted calls without publication | 39 |
| Errno returns | 142 |
| Complete-root bytes compared | 24,248,326 |
| Canary bytes compared | 71,808 |
| Full-size errno official-state preservation checks | 134 |
| Applicable initialized errno active-table checks | 121 |

Every supplied root is compared in full, including shortened and extended
shape fixtures. Byte totals count actual lengths once per entry; they do not
double-count before/after snapshots, per-field checks or later replay. Phases
contain 206 contract calls, 20 terminal-refusal/retry calls and 148 lifetime
calls. Four initialization calls for the lifetime histories belong to the
contract phase, making those complete histories 152 entries in total.

Cases cover ordinary and 32-arena pools, module exclusions, end-window frames,
zero through 63 additional free pages, 64-slot capacity, partial and empty
unmap, first-fit reuse, unsupported policy, generation overflow and authored
A/D bits. Native refusals also cover exact view extents, declared geometry,
occupied initialization and incoherent ownership/state. All are ordinary
host-buffer inputs; no live guest memory or register is altered.

Chosen-status terminal failures are followed by successful retries on the same
host roots. Publication refusal after mapping or partial unmap preserves the
previous official owner state. Zero refusal prevents a proposed frame from
entering the book. Complete private scratch results are checked as well.

Four deterministic histories each contain initialization, 36 requests and final
cleanup. Adjacent complete snapshots differ only in externally authored request
bytes before the next call. They have 93 commits before cleanup, 18 errno
responses and 69 reused logical frame values. Each finishes with an empty
anonymous book and exactly its original six-owner metadata.

Independent replay checks 232 exact owner unions and 1,392 retained initial
bits. The 175 committed transactions account for 755 observed logical metadata
ownership additions and 755 removals. These are host-buffer bitmap transitions,
not physical page operations. Separate trace provider totals are model
predictions; imported provider entrypoints are not individually instrumented.

The replay rechecks all 374 raw rows, every canary, all 85 source identities,
compiler/tool/object binding, complete caller metadata and all three host
links. It adds no new native entry calls or guest boots.

### Recovery and retained evidence

An executor restart removed an earlier successful run's `/tmp` and `/dev/shm`
artifacts. The surviving source was reread, the exact released VM compiler was
reproduced, and a newly named native build and host campaign were executed.
The fresh helper used an independently validated kernel compiler and actual
linker-tool identities as its build context, with no runtime image represented.
Earlier lost hashes remain unavailable history. A subsequent full-capacity
API revision rebuilt the component and repeated the same 374 cases. Its new
readable evidence is used here; the pre-capacity recovery run and unpublished
receipt are retained separately. Repeated runs do not increase the distinct
case count.

| Fresh evidence | SHA-256 |
| --- | --- |
| Native component report | `b874eab713ac2fb4e1e9d3a5f27084949987bd365a59a89e0fea47b27db63fbf` |
| Host report | `73c182482f82178dfef88fe2c226e0bd8e722527084b97a9798d07985e718d39` |
| Compressed complete-buffer trace | `14f06a6195018581a3784578d59e9441af43bbd05c112358fe632c24372a7eef` |
| Independent replay | `f00e7a4c93f98348676360786ad85fe96291b4ca20da47c3f502ac4df507a946` |
| Workspace evidence capsule | `cc201b56a6806163ec74d57cff125bc2c5a7e787c07c27915adcfb91aea151ac` |

The 2,951,340-byte capsule preserves 493 files containing 14,253,821 uncompressed
bytes. Every archive file was read back and hashed. It includes the fresh PMM
base build, production component and host campaign; qualified compiler artifacts
remain separate dependencies; their current paths and lock identities are recorded. The validation receipt records exact
paths and identities. This is not a claim that GitHub Actions ran or that the
local capsule was uploaded as a release artifact.

## Reproduce

Use a new output directory with a frozen component report:

```sh
python3 tests/test_disk_init_anon_coordinator.py \
  --build-report /path/to/component/report.json \
  --output /path/to/new-host-campaign
```

Alternatively rebuild the component and run the campaign:

```sh
python3 tests/test_disk_init_anon_coordinator.py \
  --runtime-report /path/to/qualified-runtime/report.json \
  --core-compiler /path/to/native-compiler \
  --views-compiler-dir /path/to/link-views-compiler \
  --disjoint-compiler-dir /path/to/link-disjoint-compiler \
  --kernel-compiler-dir /path/to/kernel-compiler \
  --vm-views-compiler-dir /path/to/vm-views-compiler \
  --output /path/to/new-host-campaign
```

The runtime report supplies compiler and tool identities for this standalone
build. It does not turn host evidence into runtime qualification. The helper
first binds the real component without invoking its privileged terminals;
the host test constructs and loads only explicitly separate double links.
Assertions are required. No Make or GitHub Actions execution is implied.

## Remaining boundary

Actual resident root identity, physical zero before user access, PDE/CR3/TLB
effects, syscall-register adaptation, mapped user access and timer coexistence
require independent runtime evidence. This component also does not provide
`mprotect`, `brk`, `fork`, scheduler behavior, process teardown reclamation,
shared mappings, general address-space allocation or SMP synchronization.
The [coverage ledger](../compatibility/coverage.json) remains the acceptance
record; this component checkpoint closes no full-Linux gate.
