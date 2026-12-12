# Bounded anonymous memory (r5 runtime checkpoint)

This document retains the runtime r5 qualification at published commit
`2aabe53fd0878abe0168f89abcfe1d18ad98bdfc`. Its counts, image/source identities
and unsupported-policy statements describe that checkpoint. The current source
adds bounded non-executable `mprotect`; see the [current contract](native-disk-init-mprotect.md)
and [current validation receipt](../validation/native-disk-init-mprotect-20261212.json).
The context geometry and underlying providers are retained, while the
coordinator and frame source bindings have explicit version-2 lineage.


The implemented integration connects the native HIA physical-page allocator,
anonymous ownership book, shadow-page-table builder, page-zero terminal and
page-table publisher to the default disk-init syscall path. The resulting
image links 64 native objects. Its qualified user interface is anonymous
read/write, non-executable `mmap` and `munmap` within a fixed 64-page window.

**The final r5 bounded runtime campaign passes.** Four normal PC/Q35 boots
execute 132 syscalls and complete all 132 user returns on one frozen image,
including 98 anonymous-memory requests. The programs check every qword of
newly mapped pages, write and reread patterns, release and reuse pages, and
finish with an empty anonymous book and all six initial frames retained.
The [integration receipt](../validation/native-disk-init-anon-runtime-20261212.json)
binds this result to the corrected sources, final image and independent
reviews. Earlier r3/r4 development failures remain history and receive no
passing-runtime credit. Whole-Linux acceptance remains **HOLD**.

## Sources and object composition

The integration is authored and bound by these files:

| Responsibility | Source or binding |
| --- | --- |
| Default architecture calls and resident roots | [disk_init_boot.S](../arch/x86_64/disk_init_boot.S) |
| Final ELF geometry, initial bytes and call-site binding | [build_disk_init_runtime.py](../tools/build_disk_init_runtime.py) |
| Original graphs plus the six new objects | [disk_init_vm_runtime_build_support.py](../tests/disk_init_vm_runtime_build_support.py) |
| Same-object syscall route and coordinator | [disk_init_vm_frame.hepta](../src/disk_init_vm_frame.hepta) |
| Reproducible HIA composition and frame ABI | [author_disk_init_vm_frame.py](../tools/author_disk_init_vm_frame.py), [frame ABI](../compatibility/disk-init-vm-frame-abi.json) |
| Frame object's source, compiler and linked-text checks | [disk_init_vm_frame_build_support.py](../tests/disk_init_vm_frame_build_support.py) |
| Transaction implementation and context ABI | [disk_init_anon_coordinator.hepta](../src/disk_init_anon_coordinator.hepta), [coordinator ABI](../compatibility/disk-init-anon-coordinator-abi.json) |
| Pool, initial-owner and live-book reconciliation | [disk_init_anon_ownership.hepta](../src/disk_init_anon_ownership.hepta) |
| Ordinary map policy and shadow table | [disk_init_anon_map.hepta](../src/disk_init_anon_map.hepta), [disk_init_anon_shadow.hepta](../src/disk_init_anon_shadow.hepta) |
| Privileged publication and zeroing | [disk_init_anon_publish.hepta](../src/disk_init_anon_publish.hepta), [disk_init_anon_zero.hepta](../src/disk_init_anon_zero.hepta), [terminal ABI](../compatibility/disk-init-anon-privileged-abi.json) |

The previous 58 objects remain in the link. The additional six are the map
and shadow providers, the ownership guard, the two privileged terminals and
the composed frame/coordinator object. The standalone coordinator object is
not also linked into the runtime. Its function bodies are incorporated into
the composed object, together with the retained original frame adapter and
the new route. The original ordinary VFS frame bridge remains a provider.

| Linked group | Objects | Admission or binding |
| --- | ---: | --- |
| Disk, resident VFS and ELF providers | 32 | Existing closed ordinary graph |
| Boot-memory and initial publication providers | 8 | Separate closed ordinary graph |
| PMM and six initial user-frame ownership | 4 | Separate closed ordinary graph |
| Anonymous map and shadow providers | 2 | Separate closed ordinary graph |
| Anonymous ownership guard | 1 | Separate closed ordinary graph |
| Privileged owners, including publish and zero | 16 | Their individual profiles and complete native-text binding |
| Composed VM frame/coordinator caller | 1 | Exact VM-view contract and linked caller-text binding |
| **Total** | **64** | No general mixed-profile native admission gate |

The ordinary graph sizes remain `[32,8,4,2,1]`. The separate
[`vmviews` profile](native-hia-vm-views.md) uses `.hia.vabi`, magic `HIAVMW01`
and contract 3. It permits exactly the two declared privileged imports
`native_disk_init_anon_publish` and `native_disk_init_anon_zero`, each with
effect mask 30. The same object can call its coordinator functions locally
without adding a third privileged import. Existing ordinary import, loan and
effect rules remain in force.

The final builder verifies both executable encodings, complete original and
new object text, declared relocations, resident geometry, the full initial
system context and the actual call-argument/status-guard bytes. A report marked
`BUILT` still has `runtime_qualified: false`.

## Resident system context

The frame entry receives three views:

```text
native_disk_init_vm_frame(
    raw: mutbuf[160], user_copy: mutbuf[4096], system: mutbuf[81920]
) -> u32
```

The `u32` is the frame-route status. A successful Linux result is separately
published into the saved raw frame's full 64-bit RAX field. The caller supplies
the established fixed user-copy window at `0x600000`; this integration does
not expand VFS user-copy addressing to arbitrary anonymous mappings.

All offsets in the following table are relative to `system_context`:

| Offset | Bytes | Resident region |
| ---: | ---: | --- |
| 0 | 40960 | `anon_context`: live VM state and private work |
| 40960 | 12288 | Immutable original `pmm_work` |
| 53248 | 64 | Fixed original paging-request header |
| 53312 | 12288 | Immutable original six-frame `user_memory_work` |
| 65600 | 13712 | Retained VFS/frame/process context |
| 79312 | 2608 | Reserved system tail |

The paging owner still sees its original 320-byte request: the 64-byte header
followed by the first 256 bytes of the actual adjacent claim. The anonymous
coordinator sees the original pool and claim as two immutable 12,288-byte
roots and the first 40,960 bytes as its mutable context. Root and subroot
relationships are explicit in the final-image binder; they are not treated
as accidentally disjoint allocations.

Within `anon_context`:

| Offset | Bytes | Purpose |
| ---: | ---: | --- |
| 0 | 256 | Immutable `HKVMC001` configuration |
| 256 | 128 | Official `HKVMR001` publication state |
| 384 | 64 | Normalized syscall admission packet |
| 448 | 32 | Ordinary map reply |
| 480 | 32 | Allocator request |
| 512 | 24 | Allocator reply |
| 544 | 128 | Privileged publication request |
| 672 | 64 | Privileged zero request |
| 736 | 16 | Shadow-table reply |
| 4096 | 4096 | Official PMM metadata capacity |
| 8192 | 544 | Official 64-slot anonymous book |
| 9280 | 544 | Private mapping-transition request capacity |
| 12288 | 4096 | Private current metadata |
| 16384 | 544 | Private proposed book |
| 20480 | 4096 | Metadata snapshot preceding one allocation |
| 24576 | 5216 | Shadow request: header, old/new books, current table |
| 32768 | 4096 | Anonymous page table A |
| 36864 | 4096 | Anonymous page table B |

The official and staged ownership-guard views are each 4,640 bytes:
metadata capacity plus book. The gaps are `[536,544)`, `[752,4096)`,
`[8736,9280)`, `[9824,12288)`, `[16928,20480)` and `[29792,32768)`.
The runtime observer does not currently claim a complete independent
reconstruction of private VM scratch.

The official 16-word publication record contains:

```text
magic, version, generation, active_index,
used_metadata_bytes, arena_count, live_pages, free_pages,
last_linux_result, last_kind, last_first, last_pages,
published_transitions, reserved0, reserved1, reserved2
```

The book contains `HKVM0001`, version 1, generation, slot count 64 and 64
physical page addresses, with zero representing an unowned slot. State and
book generations agree. Transition count is `generation-1`; its parity
selects the active table. Initialization starts at generation 1, active table
A and zero anonymous owners. It does not release or replace any of the six
original stack, code and data frames.

## Exact x86-64 syscall argument mapping

The raw frame has its own register order, and the retained 128-byte saved
packet has another. Neither is Linux's six-argument order by simple contiguous
offset. The route normalizes only the syscall number with `0xffffffff` and
then explicitly reads the correct saved fields.

| Meaning | Register | Raw-frame byte offset | Saved-packet byte offset | VM request byte offset |
| --- | --- | ---: | ---: | ---: |
| Syscall number | RAX | 112 | 0 | 8 |
| Address | RDI | 72 | 24 | 16 |
| Length | RSI | 80 | 32 | 24 |
| Protection | RDX | 88 | 40 | 32 |
| Flags | R10 | 40 | 64 | 40 |
| File descriptor | R8 | 56 | 48 | 48 |
| File offset | R9 | 48 | 56 | 56 |

The request's first word, at offset 0, is admission operation 0. Request
offsets are relative to context offset 384. The saved packet starts at system
offset 79136, the 16-byte adapter request at 79264, and the 32-byte process
state at 79280. Those regions end at 79312, exactly at the end of the retained
VFS/frame context.

The source and ABI name the argument sequence explicitly as
`RDI, RSI, RDX, R10, R8, R9`, with saved offsets
`24,32,40,64,48,56`. The full original syscall number remains in the saved
packet; its normalized low 32 bits choose the route and enter the VM request.
Only numbers 9 and 11 use this VM owner. Other numbers continue through the
ordinary VFS/process provider.

The original frame adapter validates selectors, user RIP/RSP geometry,
RFLAGS and RCX/R11 return bindings before request construction. The coordinator
returns a full-width `u64` Linux value; adapter operation 1 writes it to raw
offset 112. Other raw-frame fields retain their admitted values.

## Bounded user policy

The anonymous virtual interval is `[0x40200000,0x40240000)`: 64 pages of
4,096 bytes. It occupies `user_pd[1]`, separately from the initial code,
stack and data mappings under `user_pd[0]`. The original table slab and all
six initial physical owners remain intact.

`mmap` accepts a zero address hint, protection 3 (`PROT_READ|PROT_WRITE`),
flags `0x22` (`MAP_PRIVATE|MAP_ANONYMOUS`) and offset zero. Its fd is ignored
under that anonymous policy. Nonzero length is rounded up to a page count.
The book chooses the first available contiguous virtual run; the unchanged
multi-arena allocator supplies each physical page independently. Physical
contiguity is not required. Published user leaves are present, user, writable
and NX.

`munmap` requires a page-aligned starting address inside the window and a
positive, bounded length. Its length is rounded to pages. It can remove a
partial interval and can cross holes; only currently owned book entries are
released. An interval containing no owned entries returns zero without a
publication, generation increment or table switch.

| Signed result | Meaning in this owner |
| --- | --- |
| Nonnegative address | Successful `mmap` |
| 0 | Successful `munmap`, empty unmap or initialization |
| `-22` | Invalid shape/configuration or malformed admitted request |
| `-16` | Initialization finds an occupied publication record or book |
| `-95` | Unsupported mapping/unmapping policy |
| `-12` | No suitable virtual run or insufficient allocator capacity |
| `-75` | A nonempty transaction would wrap the generation |
| `-5` | Ownership, state, provider or privileged-terminal failure |
| `-38` | Unsupported number when calling the coordinator directly |

The surrounding ordinary dispatcher retains responsibility for non-VM
syscalls. This table is not a claim that the runtime implements every Linux
operation having a related errno.

## Ownership, publication and retirement order

The boot path first admits loader memory, constructs the PMM pool and claims
the six initial frames. Native paging installs the fixed initial user
mappings and temporary supervisor loader aliases. The ELF owner fills its
five pages through those aliases. The separate
[loader-alias retirement owner](native-disk-init-loader-alias-retire.md)
then removes the five loader leaves and reloads the same CR3.

Immediately after the successful retirement guard, before initial-stack
construction and user entry, the new initializer authenticates the original
six-frame metadata, constructs an empty anonymous book and asks publication
operation 0 to attach table A. That operation requires an absent
`user_pd[1]` and two empty anonymous tables. The initializer commits official
metadata/book and the state receipt only after publication succeeds.

A subsequent nonempty syscall transaction has this order:

1. Validate the immutable geometry, original pool/claim, official owner set,
   publication record and all entries of the active anonymous table.
2. Copy the official metadata and book into private staging. Admit the
   request and obtain an independent private allocator count.
3. For `mmap`, allocate each page in private metadata, retain its preceding
   metadata image and require successful physical zeroing. For `munmap`,
   release only selected book owners in private metadata.
4. Build the proposed book, reconcile the complete staged owner union and
   verify its final free count.
5. Build the inactive shadow table, checking the proposed transition and the
   number of changed leaves.
6. Ask publication operation 1 to verify the actual current parent, switch
   `user_pd[1]` to the candidate table and reload the same CR3.
7. Copy the admitted metadata/book into their official region and publish
   the new state. There is no further fallible provider or privileged call
   on this successful commit path.

The ownership guard requires the occupied PMM set to equal exactly the six
initial frames plus unique nonzero anonymous book entries. A set allocator
alone cannot establish that relation. The original claim is an immutable
baseline, not a substitute for current PMM metadata. Module and firmware
exclusions remain absent from the initialized arena pool.

In particular, private `munmap` releases do not make frames officially free
while their old user translations remain active. The old table is retired
and the same-root reload finishes before the official allocator update.
The next allocation must clear its selected frame again before publication.

All ordinary refusals precede a successful parent publication and preserve
official metadata, book and publication state. Private scratch or the
inactive candidate table may have changed. A newly allocated but unpublished
frame may already have been zeroed before a later refusal. These distinctions
are part of the contract; complete rollback of physical contents is not
claimed.

The publisher validates the actual CR3 and required table topology, both
complete candidate/current PTs and the user PD. It preserves the initial PDE,
changes only the owned PDE, and ignores only admitted hardware A/D bits on
present entries. Absent entries remain exact zero. Its parent store consists
of two 32-bit writes followed by CR3 reload. Exclusive BSP execution, IF clear
and exclusion of NMI/reentrant writers are required throughout publication
and official commit. This is not an SMP shootdown or CAS protocol.

## Metadata capacity and packed readers

The zero terminal needs both a logical metadata length and a physically
readable buffer capacity. The corrected, source-bound call is:

```text
native_disk_init_anon_zero(
    request: readbuf[64],
    before: readbuf[4096],
    after: readbuf[4096]
) -> u64
```

The request is eight little-endian words:

```text
HKVMZ001, version=1, physical_page, arena_index,
used_metadata_bytes, pool_low, pool_high, reserved=0
```

`used_metadata_bytes`, at request offset 32, remains the exact packed PMM
length, bounded by 105 and 4,096. It controls structural metadata validation,
bitmap/free-count reconciliation and the exact permitted allocation delta.
It is distinct from the two full 4,096-byte read-only view extents. Unused
capacity bytes do not become additional PMM metadata or writable storage.
The transport satisfies the underlying guarded 32-bit primitive's alignment
and full access-extent requirements within those admitted roots. Its byte
reader aligns the word offset with `index & ~3`, loads that aligned word,
then selects the requested byte. Packed 64-bit fields are assembled from
eight such byte reads, so later arena records need not have aligned fields.

The terminal validates both logical metadata states and permits only one
previously clear allocation bit becoming set plus its arena's free-count
decrement. Before storing zeros, it also validates actual identity
translation of the selected physical page through the active CR3 and the
expected resident page-table topology. A numeric in-range physical address
and a bitmap transition alone do not establish that transport.

After admission, the physical effect is exactly 1,024 zero-valued
32-bit stores to one 4 KiB page. Neither metadata view is modified. Any
ordinary refusal precedes the first page store. The separate
[reader and compiler qualification](native-hia-vm-views-zero-readers.md)
checks the exact production reader bodies in 32,580 ordinary-array native
calls and refreshes the VM-view compiler's source dependency binding. Those
calls execute no complete zero terminal and clear no physical pages.
The [coordinator qualification](native-disk-init-anon-coordinator.md) binds
the full-capacity caller using arithmetic-only terminal doubles. The actual
page-zero and mapping effects are supplied by the final r5 guest evidence
below; old exact-used-view results are not substituted for this interface.

## Development findings

Two actual development issues are relevant to the integration boundary:

| Issue | Source/API correction | Qualification status in this document |
| --- | --- | --- |
| The initial frame route copied six consecutive saved words, placing R8/R9/R10 into flags/fd/offset. | Name the Linux argument register order explicitly and use saved offsets `24,32,40,64,48,56`; bind that order in the frame ABI. | Corrected source and both loaded-image call bindings are reviewed; the final r5 campaign executes the corrected route. |
| The zero-owner boundary conflated logical packed-metadata length with readable capacity, and its readers did not meet guarded 32-bit access geometry for all packed fields. | Pass two full 4,096-byte read-only metadata roots, retain logical-used length in request word 4, align each byte reader's backing load, and assemble packed words from bytes. | The reader/compiler qualification and corrected caller binding pass separately; the final r5 guest campaign checks actual full-page zero results. |

The first issue caused a standard anonymous request to be interpreted as
unsupported policy. The second was exposed only after the request reached
the real zero path. These observations are development failures, not passing
runtime samples. Host links using explicitly arithmetic-only terminal doubles
do not execute the real zero or publication terminal and therefore cannot
close these hardware/caller boundaries.

## Final r5 runtime evidence

The [guest campaign](../tests/test_disk_init_anon_runtime.py) runs on PC and
Q35, using two independent normal `/bin/init` disk programs on each board.
All four final r5 executions pass. They cover ordinary mmap access, every
qword of newly mapped pages, pattern writes and rereads, partial/full unmap,
holes, first-fit reuse,
fragmentation/exhaustion errors, low-32 syscall-number normalization,
unsupported policy and VFS/getpid interleaving. Each program ends with an
empty anonymous book and the original six retained frames.

The expected PMM geometry comes from actual loader records and independent
initial-PMM/claim models. An independent set model predicts anonymous owners,
both tables and final publication state. The observer compares complete
final metadata, book, state, tables, returned-register records, user code/data/
stack and retained VFS state. User-space full-page zero checks OR every qword;
pattern checks OR exact per-qword mismatches, so paired differences cannot
cancel as they could in an XOR checksum. QMP performs read-only observations
and external stop/quit; no live memory or register change is part of the test.

| Final anonymous campaign observation | Count or result |
| --- | ---: |
| Actual boots | 4: PC/Q35, two programs each |
| Actual syscall captures / completed user returns | 132 / 132 |
| VM requests | 98: 56 `mmap`, 42 `munmap` |
| Interleaved getpid / VFS requests | 18 / 16 |
| High32-tagged numbers checked through low32 normalization | 18, included in the calls above |
| Published transitions, bound to returned calls and final generation | 60 |
| Allocations / frees from the independent owner model | 808 / 808 |
| Actual full-page initial-zero checks / full-page pattern writes | 808 / 808 |
| Full-page pattern comparisons, including later rereads | 1,126 |
| Zero qwords read / pattern qwords compared | 413,696 / 576,512 |
| Predicted dirty physical-page reuses followed by actual zero checks | 552 |
| Errno returns | 34: `-12` x 8, `-22` x 8, `-95` x 18 |
| Complete returned-register bytes compared | 21,120 |
| Complete final VM publication bytes compared | 51,840 |
| Complete initial user-frame bytes compared | 98,304 |
| Complete retained VFS context bytes compared | 54,848 |
| Final anonymous owners / retained initial owners per boot | 0 / 6 |
| Privileged host executions / live guest memory or register writes | 0 / 0 |

Allocation/free and dirty-reuse totals are independently predicted from the
successful-call history, actual loader-derived PMM geometry and original
six-frame claim. They are bound to every actual return record and the complete
final public roots. They are not an allocator-entry trace or intermediate
QMP snapshots of each ownership change. The 60 committed transitions likewise
agree with the actual final generation and both page tables; the campaign
does not independently count every internal publisher call or CR3 write.
Full-page zero and pattern results come from the executing user programs,
whose saved results and final buffers are compared exactly.

The final kernel image is 1,898,384 bytes and its resident kernel end is
`0x3a5000`. Its exact identity and the evidence identities are:

| Artifact | SHA-256 |
| --- | --- |
| Final r5 QEMU-loadable ELF32 image | `a4d5842e5baaffa0f3c6e95159a9ea36eb078611d9536cc71550d5a3c54d7498` |
| Final r5 four-boot guest report | `1f97aeaec6760cb66fe7d29bc531f722da30bdafa49b4de483f214f1610552d5` |
| Independent saved-guest-evidence review, r2 | `a1f415d052d85f29f54a778c54f24bc4e9016e440a0a19a9c79ebbd0ff0ebc7b` |
| Independent source/native/integration review, r5 | `e1b5fbfaf2f9541e83fc6b682fcceebecce034f4127fd467784f9e546b0bdac6` |
| Complete retained guest-evidence archive | `b3e3f576a64243771cad2d0644b3b33b0c6c57b6b66466dfa5f6ff0da12fcfd8` |

The independent guest review rereads the frozen source/tool identities and
both runtime and guest artifact manifests, reconstructs expected owners from
the recorded loader input, and replays the saved complete-buffer and
register observations. It checks the two programs independently on both
machines. This read-only review adds zero guest boots and zero native calls.
The separate integration review checks the exact 64 native objects, argument
mapping, sibling views, complete initial context, physical image segments
and call/relocation bindings in both ELF encodings. Static binding does not
replace the four actual guest runs.

The guest archive contains 935 reread and hashed files, 70,391,928 bytes
uncompressed and 5,629,016 bytes compressed, including disks and memory
observations. It retains the guest evidence and runtime report, but not the
separate runtime native-object artifacts. Those runtime/build artifacts have
their own preservation record in the integration receipt; the guest archive
alone is not a complete native rebuild archive.

The complete final integration regression campaign passes **56 boots,
1,514 syscall captures and 1,508 completed returns**. It includes these four
anonymous boots. Of the 56 executions, 48 use the canonical final image;
eight use separately compiled, bounded caller-control variants containing
the same 64 native objects. The control variants have different caller bytes
and are not described as additional executions of the identical ELF. Prior
development runs and independent evidence replays are excluded from these
totals. The [integration receipt](../validation/native-disk-init-anon-runtime-20261212.json)
records the ordinary, process, stop, memory, timer and caller-control reports.
Whole-Linux acceptance remains **HOLD**.

## Reproduction commands

Run from the repository root with assertions enabled. Use the locked compiler
profiles described in the [build guide](build.md) and the separately qualified
[VM-view compiler](native-hia-vm-views.md). Set `PATH` so the required
`mke2fs`, `debugfs` and `e2fsck` are available. The QEMU launcher and underlying
binary are separate arguments when a wrapper is used. Use fresh qualification
output directories so a failed attempt remains available.

With the documented `.toolchain` layout, the default build reads its selected
compiler directories. Explicit paths can be supplied as follows:

```sh
make disk-init-runtime \
  PYTHON=python3 \
  HEPTA_COMPILER=/path/to/core/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/path/to/kernel-compiler \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/path/to/link-views-compiler \
  HEPTA_LINK_SUBVIEWS_COMPILER_DIR=/path/to/link-subviews-compiler \
  HEPTA_LINK_DISJOINT_COMPILER_DIR=/path/to/link-disjoint-compiler \
  HEPTA_SYSCALL_CAPTURE_COMPILER_DIR=/path/to/syscall-capture-compiler \
  HEPTA_USER_FRAME_COMPILER_DIR=/path/to/user-frame-compiler \
  HEPTA_IRQ_USER_COMPILER_DIR=/path/to/irq-user-compiler \
  HEPTA_VM_VIEWS_COMPILER_DIR=/path/to/vm-views-compiler \
  DISK_INIT_RUNTIME_OUTPUT=build/disk-init-anon-runtime
```

The build does not boot a guest. After it succeeds and the current component
contracts have been qualified, run the four-boot campaign on that exact report:

```sh
python3 -B tests/test_disk_init_anon_runtime.py \
  --runtime-report build/disk-init-anon-runtime/report.json \
  --qemu /path/to/qemu-launcher \
  --qemu-binary /path/to/qemu-system-x86_64 \
  --output build/disk-init-anon-runtime-guest-new
```

The equivalent Make target is `test-disk-init-anon-runtime`, with
`DISK_INIT_RUNTIME_OUTPUT`, `DISK_INIT_ANON_RUNTIME_TEST_OUTPUT`, `QEMU` and
`QEMU_BINARY` set appropriately and the same compiler selection used by the
build. `--smoke` runs only a development subset and does not mark the full
campaign qualified. The independent host component target remains
`test-native-disk-init-anon-coordinator`; its arithmetic-only doubles provide
no actual privileged-host execution.

After a successful run, preserve the report, source/tool identities, generated
programs and disks, QMP/CPU/device/trace records and memory observations. Verify
each file when rereading a compressed archive. A compact archive that omits
raw memory must list those omissions and must not be described as supporting
independent full-buffer replay after the original files disappear.

## Remaining scope

The owned anonymous window is only 256 KiB, backed by the already bounded PMM
pool `[0xc01000,0x4000000)`. The runtime still has one address space and one
initial process on one BSP. This work supplies no scheduler, SMP allocator,
concurrent page-table readers, NMI-side mutation protocol, general VMA tree,
page-table growth, demand paging, copy-on-write, shared/file-backed mapping,
`mprotect`, `brk`, `fork`, `execve` or process-teardown reclamation.

The six initial frames and fixed device/DMA/snapshot resources retain their
existing lifetimes. Anonymous pages are released only through admitted
`munmap` transactions. Supervisor identity aliases are retained, so user NX
and loader-alias retirement are not a global W^X claim. The bounded final
guest campaign also does not directly observe intermediate kernel roots,
reconstruct all private staging bytes or independently measure every provider
entry, CR3 write or cached TLB entry. Those limits remain explicit alongside
the passing four-boot qualification of this bounded lifecycle.
