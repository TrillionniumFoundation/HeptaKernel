# HIA rewrite progress and remaining work — 2026-12-27

Native work now moves callback completion and terminal publication into HIA
and establishes a second task lifetime on reclaimed stacks in the dedicated
owner fixture. Real disk-process integration is advancing through user-access
revocation. The retained runtime102 workflow has **68 completed targets out of
83**: **67 candidate-bound targets plus one independent reference model**.
Fifteen workflow targets remain outside the complete published snapshot.
The exec fetch/preparation pair has accepted execution and replay with raw
archive transfer pending; its frozen source publication is recorded below.

Full Linux acceptance remains `HOLD`. The pinned Linux 7.3.4 coverage file
continues to record `full_rewrite_complete=false` and `inventory_complete=false`.
Workflow counts identify bounded evidence coverage, not the fraction of all
Linux behavior implemented.

## Native implementation delivered

The [HIA callback-completion component](../validation/callback-complete-v1-native-20261227/README.md)
owns ordinary completion and terminal publication through six scalar inputs.
Its caller preserves capture/bridge/return transport, saved registers and
data/BSS. The separate assembly dispatch/exit call is removed; candidate and
parent contain 25 and 26 assembly call sites respectively. An exact whole-file
inverse checks all remaining caller bytes.

The component completed 274 new-owner calls: 35 normal outcomes, 163 terminal
outcomes, 24 bridge errors and 52 refusals. A separate comparison uses 222 cases
and 385 original-provider calls. Full 4 KiB pages, compiler outputs and native
text are retained. Its linked runtime103 image has now passed four PC/Q35
boots: 204 completion calls, 202 user returns and two terminal publications.
Fresh-process replay, 28 image/report refusals and 27 trace refusals also pass.
The [source publication](../validation/callback-complete-v1-runtime-20261227/SOURCE_PUBLICATION.md)
records the original summary and the full raw archive's transfer status.
The separate [full 34-case campaign](native-disk-init-callback-complete-v1-baseline34.md)
now has 34 actual guests, 1,074 system calls and 1,068 completed returns:
12 writable, 12 read-only, six process and four timer cases. Independent
qualification runs the frozen original complete reader, checks exact scope
booleans and the qualified QEMU launcher/binary pair, and rejects ten changed
inputs. A fresh process replays the qualification. Exact original execution
sources and later qualification sources retain separate identities. Source,
complete qualification reports and durable process receipts are published;
the raw guest archive remains on the execution host. These 34 guests are
distinct from the earlier four, and readbacks add zero execution credit.

The [runtime104 HIA exit-deactivation owner](../validation/native-disk-init-exit-deactivate-v1-20261227/README.md)
now passes four production guests and two independent privileged fixtures.
Production execution records 204 completion calls, 202 ordinary returns and
two terminal deactivations. The fixtures record 22 calls: two successes and
20 refusals. Both saved reports pass fresh-process replay. The 13 executed
source files, original campaign journal and exact image/report identities are
published; the complete raw dependency archive remains pending. This r7
batch retains every physical page and allocator claim. Actual post-deactivation
CPL3 probes and production reclamation remain separate work.

The [v8 task-lifetime campaign](../validation/native-owner-task-generation-v8-20261227/README.md)
runs native frame construction, actual IRQ/IRET handoff, second retirement and
physical stack recycling. Six PC/Q35 guests observe 64 APIC IRQs, including 16
in the new lifetime. Each positive run reuses and reclaims eight body pages,
ending at scrubbed/free allocation generation three. The new lifetime uses a
separate registration/lease; the old tombstone and epoch remain retired.
Wrong-generation and occupied-fresh-epoch guests refuse admission. Six actual
compiler processes, 16 reader corruption controls and independent portable
replay are retained. Root also extracted and replayed the complete archive.

V8 is the fixed BSP CPL0 fixture. Production CPL3 claims, live kernel stacks
and general process lifecycle integration retain separate obligations.

## Exact runtime102 workflow coverage

The [83-target snapshot](../validation/runtime102-frontier-20261227-a51f/snapshot-v4.json)
binds each completed target to an exact report/hash and lists every outstanding
target. Its categories remain separate:

| Evidence category | Targets |
| --- | ---: |
| Retained runtime-image guest targets | 26 |
| Fresh ordinary-native targets | 17 |
| Retained native qualifications rebound to whole objects | 8 |
| Static binding/control targets | 15 |
| Standalone candidate-owner guest fixture | 1 |
| Independent reference model | 1 |
| **Completed workflow targets** | **68** |
| **Outstanding targets** | **15** |

Nine runtime102 image campaigns retain 152 PC/Q35 boots, 4,506 syscalls,
4,496 returns and ten terminal calls. Of these, 144 boots use the unchanged
image; eight explicit CR3/alias caller variants retain all 102 native objects.
The four new arena-fixture boots, six v8 boots and new103/104 campaigns receive
their own attribution and transfer no execution credit to these totals.

| Additional batch | Actual result and saved replay |
| --- | --- |
| [Descriptors](../validation/native-descriptors-runtime102-20261226/receipt.json) | 5,497 native calls; 5,482 complete ordinary payload cases plus six compiled-control output hashes replayed |
| [Owned stat metadata](../validation/runtime102-owned-stat-metadata-20261226/execution-evidence.json) | 85,294 total calls, including a separate prelink call; 18,645 original-path reference calls remain host-only, with host-authored normalization |
| [Entry stacks](../validation/runtime102-entry-stack-20261227/report.json) | 97 static refusals: 89 original controls plus eight explicit capture-provenance controls; all 1,180 cohort files compared |
| [Eight startup bindings](../validation/runtime102-startup8-20261227/report.json) | 370 static refusals; all 199 cohort files, including 191 non-report mutations, regenerated and compared |
| [Arena entry](../validation/runtime102-arena-20261227/report.json) | Four fixture boots; 98 candidate-owner and 98 separate legacy calls; 508 saved-data refusal controls |
| [ELF layout / initial stack](../validation/runtime102-layout-stack-20261227/report.json) | 91 native calls, 12 HIA compiler and six linker processes; 85 cases / 463,865 payload bytes and six compiled-control hashes replayed |
| [Resource layout](../validation/runtime102-resource-layout-20261227/report.json) | 15 literal and six receipt refusals; separate replay compares all 21 cases and five observer files |
| [PMM / user-memory claim](../validation/runtime102-native-pmm-20261227/report.json) | 889 native calls; complete original catalogs and saved lifetime records replayed |

PMM contributes 222 coordinator and 218 allocator-lifetime calls; claim adds
82 pool, 281 claim and 86 lifetime calls. Original live checks retain their
scratch allowances. Saved canary bytes, lifetime request postimages and PMM
lifetime boot/work postimages receive no saved-data replay credit. This PMM
batch adds no compilation, linking or guest execution.

### Latest original-component evidence

| Batch | Actual execution | Independent saved readback |
| --- | --- | --- |
| [Exec fetch / prepare](../validation/runtime102-exec-acquire-20261227/SOURCE_PUBLICATION.md) | 319 fetch and 208 prepare calls | Two complete 527-record replays; 22,911,838 root bytes and 76,032 import-observation bytes per replay; 38 separate read-only debugfs references per replay |
| [User paging / context](disk-init-fault-controls-user-boot.md) | 4,866 calls: 4,853 ordinary, seven protected children, six compiled mutations | All ordinary records and 90,093,219 payload bytes, plus separately bounded child records and mutation hashes |
| [Cold boot memory](disk-init-fault-controls-boot-memory.md) | 105 original calls plus one separate prelink-gate call | All 105 records and 23 receipt-reuse refusals; 20,160 guard bytes before and after calls |

User paging/context and boot memory now include their complete compressed
archives. Root streamed all 743 and 787 members, checked each size, mode and
SHA-256, compared all eight executing sources byte for byte, and bound the
original reports and fresh replay logs. Their three targets enter snapshot-v4;
snapshot-v3 is retained unchanged. Exec acquisition retains its verified
remote archive while local transfer continues. No execution count is
duplicated into the retained guest totals.

Static derivatives retain exact source pins, reversible edits, distinct view
schemas and explicit original-main flags. Original101 component proofs and
actual102 executable/physical/stack proofs keep their respective identities;
verifier functions and historical reports remain unchanged. Several complete
execution replays require retained absolute dependency paths, as documented
in the individual evidence READMEs.

## Remaining workflow work

These 15 targets remain outside the complete published evidence snapshot.
Exec fetch/preparation awaits raw transfer. Frame bridge and memory
admission/start have passed original execution and separate readbacks, with
their new publications being prepared. The other ten retain outstanding
execution, qualification or publication work. Source availability alone does
not complete qualification.

| Group | Remaining targets |
| --- | --- |
| Acquisition / ELF preparation | `test-native-disk-init-exec-fetch`, `test-native-disk-init-exec-prepare` |
| ELF page preparation | `test-native-disk-init-elf-pages` |
| VFS ordinary consumers | `test-native-vfs-fstat`, `test-native-vfs-frame-bridge`, `test-native-vfs-path-stat`, `test-native-vfs-newfstatat` |
| Memory admission / startup | `test-native-disk-init-memory-admit`, `test-native-disk-init-memory-start` |
| Anonymous memory | `test-native-disk-init-anon-model`, `test-native-disk-init-anon-ownership`, `test-native-disk-init-anon-coordinator`, `test-native-disk-init-anon-zero-readers` |
| Usercopy plan | `test-native-disk-init-usercopy-plan` |
| Runtime cache | `test-disk-init-runtime-cache` |

The complete runtime103 baseline34 matrix now has separate accepted
qualification, as recorded above. The accepted runtime104 r7 batch remains
separate from later unqualified attempts. Its
[read-only handoff](runtime104-readonly-handoff-20261227.md) preserves their
exact failure states. Further work on that post-deactivation/reclamation lane
was stopped by platform safety review; the active component batches do not
resume it. Production physical reclamation remains unfinished.

## Full Linux acceptance boundary

The [coverage inventory](../compatibility/coverage.json) was recounted directly:

| Full-scope inventory | In progress | Not implemented | Total |
| --- | ---: | ---: | ---: |
| Whole-system gates | 13 | 4 | 17 |
| x86 syscall rows | 41 | 381 | 422 |
| Source-family obligations | 4 | 655 | 659 |

Whole-source/ABI/configuration enumeration, target HIA purity, kernel machine
semantics, reproducible builds, platform boot, memory, scheduling, Linux ABI,
filesystems, block storage, networking, drivers and isolation remain in
progress. General concurrency correctness, pinned upstream acceptance suites,
unmodified whole-system workloads and final full-HIA closure remain marked
not implemented. No full-scope obligation is promoted by this snapshot.

The main integration sequence is: complete and replay each current graph's
original consumers; finish HIA callback/exit migration and its full guest
regressions; establish actual process revocation and physical lifecycle;
qualify one default graph with reproducible build inputs; then close the
remaining architecture, ABI, subsystem, driver and upstream-workload gates.
Every completed batch retains its original failures and is published
independently. The current default profile is preserved until the replacement
graph satisfies its complete adoption requirements.
