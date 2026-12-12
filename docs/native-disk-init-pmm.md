# Native PMM initialization in the default disk-init runtime

The default [disk-init runtime](disk-init-runtime.md) initializes a native
physical-page allocator from its admitted Multiboot/E820 handoff. The
coordinator discovers usable whole pages inside `[0xc01000, 0x4000000)`,
retains loader-module exclusions, stages allocator metadata privately and
publishes a final receipt after reconciliation.

This owner initializes a bounded discovered subset. The current runtime then
uses a separate [native user-memory claim](native-disk-init-user-memory-claim.md)
to allocate six independent physical pages for its stack, code and four data
pages, retaining every page for the entire boot. The historical 56-object evidence below predates that consumer and
performs **zero guest allocation/free operations**. General virtual memory,
reclamation, scheduling and full Linux acceptance remain open; the overall
acceptance state is **HOLD**.

## Native graph and caller binding

The contract is
[`compatibility/disk-init-pmm-abi.json`](../compatibility/disk-init-pmm-abi.json).
The initialization subgraph has three native objects:

| Source | Linked export | Role |
| --- | --- | --- |
| `src/disk_init_pmm.hepta` | `native_disk_init_pmm` | Admit the boot records, stage discovery and initialization, reconcile and publish |
| `src/pmm_multi_init.hepta` | `native_disk_init_pmm_discover` | Measure and construct multi-arena metadata from firmware and reservation intervals |
| `src/pmm_multi_arena.hepta` | `native_disk_init_pmm_pages` | Query the initialized free-page count; retain the existing allocator interface |

The coordinator uses `hepta.hia.program.disjoint.v1`. The two existing
provider bodies are preserved except for their public definitions; explicit
exports and the existing `link-views.v1` profile make them linkable. The build
binds both original and adapted sources. The separate closed graph is admitted
by unchanged gate24 with five ABI records and two external relocations.

The metadata-only checkpoint contains **56 native objects**: the ordinary
graph of 32, boot graph of eight, PMM graph of three, and thirteen separately
bound privileged objects, with 22 external native call sites. The current
six-page consumer keeps the PMM graph at four objects, seven ABI records and
three external relocations. The subsequent
[loader-alias retirement owner](native-disk-init-loader-alias-retire.md) adds
one privileged object, yielding **58 native objects and 24 external native
call sites**. It retains the six allocations and all PMM bytes. The three
ordinary graphs have no cross-graph imports.
These compositions use eight locked compiler profiles; none introduces a
general mixed-profile gate. The intervening single-stack image also had
57 objects, but its receipt and execution evidence remain historical. The
historical [six-page evidence](native-disk-init-user-memory-claim.md#executed-evidence)
is also bound to its own 57-object image. The current
[retirement evidence](native-disk-init-loader-alias-retire.md#executed-evidence)
records 216 retained allocations and zero frees across 40 boots.

The assembly caller invokes the coordinator immediately after successful
`native_disk_boot_memory` and phase 2, before user paging, CR3 reload or device
initialization. Both final executable encodings bind the preceding admission
guard, phase update, invocation count, actual root addresses and lengths, call
target and full-width status check. `pmm_init_state` is a separate 16-byte
record containing `(calls, status)`; successful startup publishes `(1, 0)`.
Memory-admission refusal leaves it and both PMM output roots zero.

## Three-root contract

`native_disk_init_pmm(boot:readbuf, work:mutbuf, metadata:mutbuf) -> u64`
requires resident, stable, pairwise-disjoint roots:

| Root | Exact bytes | Ownership |
| --- | ---: | --- |
| `boot_work`, read-only | 16,384 | Original successful boot-memory work, unchanged throughout the call |
| `pmm_work`, mutable | 12,288 | Receipt and private request/reply/staging regions |
| `pmm_metadata`, mutable | 4,096 | Public allocator metadata capacity |

The caller authenticates the original successful boot operation and the
physical identity of these roots. Consistent numerical fields and receipt
bytes alone do not prove that provenance. Work and metadata reside inside the
reserved linked kernel image below `0x3ff000`. Startup is exclusive to one BSP
with IF clear, before any allocator consumer exists. Concurrent publication,
reset of an allocator with live allocations and reinitialization are outside
this contract.

The owner checks the original version-2 boot receipt at offset 32, canonical
E820 count at 48 and rows at 3800, retained module count at 56 and `(base,
byte_length)` records at 10032. It also validates the original low-memory
reservation at 10016 and the duplicated boot/request facts. It does not use
the boot owner's obsolete scratch reservation-request header as authority.

The receipt's initial 128 bytes and the entire public metadata root must be
zero. Private work scratch may contain other bytes. A successful output cannot
be passed again as an empty destination: that repeat call returns `-16` while
preserving the published state.

## Discovery policy and staged publication

The discovery packet contains the admitted canonical firmware rows and one
permanent reservation `[0, 0xc01000)`, followed by every original module
payload reservation, including modules outside the allocator window. Enabled
ordinary RAM contributes candidates; enabled non-RAM or nonvolatile intervals
and all reservations exclude bytes. The provider combines usable intervals,
subtracts exclusions and retains only complete aligned 4 KiB pages.

The lower bound excludes the linked image, loader metadata, user backings,
DMA/context resources, disk snapshot and all their retained boundary pages.
The upper bound deliberately caps this allocator at 64 MiB even when firmware
reports more RAM. The window contains at most 13,311 pages and the provider
accepts at most 32 arenas. The worst permitted metadata size is 4,027 bytes,
which fits the separate 4,096-byte capacity. These bounds describe an admitted
subset, not all system memory.

The coordinator first asks the unchanged discovery provider to measure its
output. It checks the required size, constructs an exact private view of that
size and initializes the staged metadata. It then calls the unchanged
allocator's read-only count operation `(2, 0, 0, 0)`. The initialization reply
`(0, used_bytes, arena_count, free_pages)` must agree with the count reply
`(0, free_pages, UINT64_MAX)`.

Only after these checks does the coordinator copy the exact used prefix into
public metadata. It writes the receipt fields and publishes its `HKPMM001`
magic last. The metadata capacity tail, private staging tail and unused work
regions retain their prior bytes. No candidate physical frame is read or
written by this initialization. Publication is bytewise under exclusive
ownership; writing the magic last does not make it a concurrent or multiword
atomic transaction.

### Work-root layout

| Work offset | Capacity bytes | Region |
| --- | ---: | --- |
| 0 | 128 | Final receipt |
| 128 | 4,176 | Discovery/initialization request; actual length is `64 + 24*rows + 16*(modules+1)` |
| 4304 | 16 | Untouched gap |
| 4320 | 32 | Initialization provider reply |
| 4352 | 32 | Read-only free-count request |
| 4384 | 24 | Free-count reply |
| 4408 | 8 | Untouched gap |
| 4416 | 4,096 | Private staged metadata; only the measured prefix is written |
| 8512 | 3,776 | Untouched tail |

The retained initialization packet has operation 1. Its capacity tail also
remains unchanged; the provider receives the exact packet length, not the
whole 4,176-byte capacity.

### Final receipt

The receipt is sixteen little-endian `u64` words:

| Byte offset | Field | Value |
| --- | --- | --- |
| 0 | Magic | `HKPMM001`, published last |
| 8 | Version | 1 |
| 16 | Window start | `0xc01000` |
| 24 | Window end | `0x4000000` |
| 32 | Used metadata bytes | Exact initialized prefix |
| 40 | Arena count | 1 through 32 |
| 48 | Initial free pages | Sum of all discovered arena pages |
| 56 | Canonical rows | Actual admitted firmware-row count |
| 64 | Module count | Actual retained module count |
| 72 | Reservation count | Module count plus one permanent prefix |
| 80 | Metadata capacity | 4,096 |
| 88 | Boot receipt version | 2 |
| 96–127 | Four reserved words | Zero |

### Refusal behavior

| Signed result | Meaning |
| --- | --- |
| 0 | Complete metadata and receipt published |
| -22 | Invalid root shape, boot contract or provider records |
| -16 | Receipt or metadata already populated/dirty |
| -12 | No usable whole page in the bounded window |
| -7 | More than 32 discovered arenas |
| -5 | Unexpected provider result or reconciliation mismatch |

Results retain their full two's-complement `u64` encoding. All refusals
preserve public metadata and receipt, and the complete boot input is always
read-only. Shape, occupied-destination and boot-admission refusals preserve
the entire work root. A provider refusal may have changed declared private
scratch, so that scratch is not promised unchanged or counted as exact
preservation evidence. Hardware faults and concurrent mutation are outside
the publication contract.

## Executed evidence

The historical metadata-only [2026-12-12 PMM receipt](../validation/native-disk-init-pmm-20261212.json)
binds the sources, native graph and original campaign reports. The qualified
Multiboot image SHA-256 is
`1e9036c217b16355ecbc3154aebbc4218614c5b366fdc27a435b0e86be304df9`.
The PC/Q35 campaigns use the pinned QEMU executable
`d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067`.

### Actual default-runtime boots

`tests/test_disk_init_pmm_runtime.py` passes ten normal boots: eight successful
initializations across 16, 32, 64 and 96 MiB, and two 8 MiB boot-memory refusals.
Each board reports the same independently predicted allocator sizes:

| RAM | Initial free pages | Used metadata bytes | PC IRQ0 events | Q35 IRQ0 events |
| --- | ---: | ---: | ---: | ---: |
| 16 MiB | 988 | 228 | 317 | 365 |
| 32 MiB | 5,084 | 740 | 410 | 403 |
| 64 MiB | 13,276 | 1,764 | 307 | 308 |
| 96 MiB | 13,311 | 1,768 | 416 | 386 |
| 8 MiB, refused before PMM | 0 | 0 | 0 | 0 |

The actual maps contain seven E820 rows on PC and nine on Q35. The 96 MiB
case reaches the allocator's `0x4000000` upper bound exactly. Lower-RAM
results retain the firmware's reserved ranges; the oracle does not infer
free pages simply from the requested QEMU memory size.

Successful programs issue **616 actual SYSCALLs and 616 returns**, with
**2,912 actual CPL3 IRQ0 events**. Two externally stopped observations per
successful boot, separated by resumed execution, see **73 additional idle
IRQs**. The whole boot input, PMM work, public metadata, invocation record,
VFS/user state and separate last-SYSCALL frame remain unchanged across those
intervals. QMP only reads memory and controls stop/resume/quit; it performs no
live guest memory modification or state injection.

The independent observer parses the actual Multiboot header, variable-width
E820 rows, module table and loader metadata from guest memory. It compares
the native canonical rows, boot receipt and retained reservation records with
those original bytes. A separately authored interval/set model then constructs
every expected PMM packet, provider reply, arena header, offset, bitmap,
receipt and unchanged tail. All 12,288 work bytes, 4,096 metadata bytes,
128 receipt bytes and sixteen invocation bytes are compared.

The reused runtime/timer observations also compare complete page tables,
descriptors, loaded ELF/VFS data, actual returned GPRs, GS, complete raw160
IRQ frames and the last syscall frame. Hardware trace markers, interrupt
origin `i=0`, CPL3 and exact tick/event counts establish actual PIC/PIT entry.
Their RF interpretation remains the separate saved-frame, pre-entry-trace
and resumed-user observations described in the
[timer contract](native-disk-init-timer.md).

Four actual `-initrd` modules, 1,024 or 4,096 bytes each, are retained and
represented in the native packets. QEMU placed them at `0x34c000`, below the
allocator floor. These boots therefore qualify real module retention and
packet inclusion; they do **not** exercise a module hole inside the allocator
window. The separate native host campaign covers in-window module exclusions.
The 8 MiB boots leave all PMM roots zero and perform no device initialization.

There are **124 rejected offline observation controls**: altered receipt,
window/map/module packet fields, provider replies, staged/public metadata,
unused gaps/tails, call status and original boot records. They alter retained
copies only. Sources, tools, compiler/image bindings, complete disks and
module files are reread after the campaign. Guest allocation/free count is
zero throughout; initial free-page publication is the qualified boundary.

### Native host calls

The corrected r2 host campaign executes the actual three-object graph from
the verified runtime report. It passes **222 coordinator calls**, comprising
90 publications and 132 refusals, over independently authored ordinary,
fragmented, overlapping, disabled, reserved, module and boundary records.
It includes dirty private scratch, exact root lengths, occupied public roots,
boot consistency and repeat-publication cases. The host input is a model of
the admitted boot contract, not evidence of actual firmware provenance.

Eight published states also undergo **218 native allocator lifetime calls**:
aligned allocation, count queries, release, complete reuse and retained-module
exclusion checks. The independent allocator model compares each reply and the
whole 4 KiB metadata root. Original boot/work roots remain unchanged, and
complete metadata returns to its initial state after cleanup. These calls
operate on host-owned allocator metadata; they do not read or write guest
physical frame contents and are not counted as default guest allocations.

The corrected exact comparison total is **8,010,696 bytes**: 7,983,200 bytes
from complete-root comparisons plus 27,496 compared bytes outside permitted
private scratch changes. The report explicitly excludes 58,520 bytes of
allowed refusal scratch from that metric. Full loaded native text, sources
and tool identities are reread. The independent reference itself passes six
unit tests, including a 96-case cross-check with the existing independent
PMM models; those Python tests are separate from native executions.

### Separate integration regressions and cache

| Campaign | Result on the 56-object image |
| --- | --- |
| Ordinary disk runtime | 12 boots, 308 SYSCALLs and 308 returns; successful programs and existing file/ELF/memory refusal paths |
| Process runtime | 6 boots, 150 SYSCALLs and 144 returns; 54 fstat calls and 4,320 stat bytes compared; six exits do not return |
| CPL3 stop paths | 4 boots, four delivered exceptions and 264 exact diagnostic bytes; complete PMM state also observed |
| CR3 admission refusals | 4 existing caller variants retain all 56 native objects, preserve the already published PMM state and stop before device initialization |
| Cache upgrade and reuse | New revision produces ELF32/ELF64 bytes identical to the guest-qualified direct build, matches 176 runtime source identities and preserves all 1,888 prior revision files; repeat reuse creates no further revision |

The cache operations execute no additional QEMU boots and do not qualify
power-loss durability. Each guest campaign retains its own original inputs,
observations and source identities. The earlier
[53-object timer receipt](../validation/native-disk-init-timer-20261212.json)
continues to identify its historical image; its counts are not added to the
PMM image's qualification. No whole-Linux acceptance gate is promoted by this
bounded integration.

## Reproduce

Use the same eight locked compiler profiles in
[the build guide](build.md#build-the-standalone-disk-init-runtime):

```sh
make test-native-disk-init-pmm test-disk-init-pmm-runtime \
  QEMU=/path/to/qualified/qemu-launcher \
  QEMU_BINARY=/path/to/qualified/qemu-system-x86_64 \
  DISK_INIT_PMM_TEST_OUTPUT=build/disk-init-pmm-host \
  DISK_INIT_PMM_RUNTIME_TEST_OUTPUT=build/disk-init-pmm-runtime
```

Both targets build or revalidate the selected default runtime first. Their
evidence directories must be fresh. For an already verified report:

```sh
python3 -B tests/test_disk_init_pmm.py \
  --runtime-report build/disk-init-runtime/report.json \
  --output build/disk-init-pmm-host
python3 -B tests/test_disk_init_pmm_runtime.py \
  --runtime-report build/disk-init-runtime/report.json \
  --qemu /path/to/qualified/qemu-launcher \
  --qemu-binary /path/to/qualified/qemu-system-x86_64 \
  --output build/disk-init-pmm-runtime
```

The normal ext2 fixture tools must be available. The guest campaign's optional
`--smoke` selects only the PC/16 MiB development case and does not claim the
full matrix. `python3 -B tests/test_disk_init_pmm_reference.py` runs only the
independent reference's unit tests.

## Remaining boundary

The allocator manages only its bounded discovered subset. The current
[user-memory consumer](native-disk-init-user-memory-claim.md) owns six pages
for the boot and supplies them to paging v3, the unchanged stack initializer
and the unchanged native ELF page owner. The earlier
[single-stack consumer](native-disk-init-stack-claim.md) remains a separately
qualified component. There
is no demand paging, general mapped-page allocator, runtime reclamation, SMP synchronization, memory
hotplug or general process/address-space ownership. Initialization requires
an exclusive single-BSP boundary and an already admitted immutable loader
input. Real physical hardware remains unqualified. Whole-Linux acceptance
remains **HOLD**.
