# Full HIA rewrite: current native and runtime frontier

This snapshot records completed work against the exact fault-controls
runtime102 image and the separate terminal-release fixtures. The original
Linux-wide scope and coverage ledger remain authoritative. Later historical
checkpoint wording below the README's current section refers to its original
source and execution stage.

## One native graph, nine completed guest campaigns

The selected runtime102 image contains 2,519,212 bytes and has SHA-256
`11bcfd4b7e908ce15a429b989cee1015092aed7ed351976cc4da4a9be83399ee`.
Its retained build report has SHA-256
`8bec5cefee810a03fb96619c7c43de76366b5c72c32eed1b5c5faba357102c5e`.
The complete candidate verifier binds all 102 native objects, both ELF forms,
original call relocations, physical layout and source roles. The original
101-object baseline retains its separate report and verifier.

| Completed campaign | Original targets covered | Actual boots | Syscalls | Returns | Terminal calls |
| --- | ---: | ---: | ---: | ---: | ---: |
| [Baseline](../validation/runtime102-baseline34-20261226/README.md) | 4 | 34 | 1,074 | 1,068 | 6 |
| [Memory and exception paths](../validation/runtime102-memory16-20261226/README.md) | 4 | 16 | 280 | 280 | 0 |
| [Physical memory manager](../validation/runtime102-pmm10-20261226/README.md) | 1 | 10 | 616 | 616 | 0 |
| [VFS and usercopy](../validation/runtime102-vfs14-20261226/README.md) | 4 | 14 | 554 | 550 | 4 |
| [Owned file and pathname state](../validation/runtime102-owned20-20261226/README.md) | 5 | 20 | 670 | 670 | 0 |
| [Vector I/O, FIONREAD and cloexec](../validation/runtime102-vector40-20261226/README.md) | 5 | 40 | 1,312 | 1,312 | 0 |
| [CR3 refusal variants](../validation/runtime102-cr34-20261226/README.md) | 1 | 4 | 0 | 0 | 0 |
| [Loader-alias retirement refusals](../validation/runtime102-alias4-20261226/README.md) | 1 | 4 | 0 | 0 | 0 |
| [Executable-fetch failures](../validation/runtime102-exec-fetch10-20261226/README.md) | 1 | 10 | 0 | 0 | 0 |
| Total for this exact native graph | 26 | 152 | 4,506 | 4,496 | 10 |

The unchanged original image runs in 144 boots. Four CR3 and four alias boots
use explicit caller variants preserving all 102 native objects. Their complete
changed and unchanged bytes have separate admission. The alias run makes six
native retirement calls and frees zero pages. The fetch run observes ten real
stat and six real read entries across five failure fixtures on both boards.

Every row has its own original durable job, exit code zero, exact launch
command, complete small logs, case inventory and successful saved-observation
replay. The new adapters call the original full observers and independently
check the machine, whole disk, physical dumps, source and tool identities.
They do not execute the older baseline-only consumer mains.

The [new snapshot](../validation/runtime102-frontier-20261226/snapshot-v2.json)
lists all 83 targets and 46 with completed evidence: 26 guest targets, eight
fresh native targets, eight retained native readbacks and four static targets.
The remaining 37 have no completed candidate evidence in this snapshot; this
preserves their older component qualifications. The original six-campaign
snapshot and its original receipt identities remain unchanged.

The committed compact receipts are not substitutes for the raw guest corpus.
The complete original reports, source copies, QMP/trace observations, disk
and physical dumps remain at the operator-host paths recorded in each
campaign. The PMM run includes 428 original observer corruption controls,
18 stopped snapshots and two early-memory refusals. The memory run includes
eight actual exceptions and eight native stop-report calls. The VFS run
preserves the original `root_paths: false` newfstatat profile.

Owned20 observes 198 errno returns and 39,132 native copied bytes. Vector40
observes 302 errno returns and 28,060 native copied bytes. The latter also
rechecks the complete retained Linux cloexec reference: 738 observations across
the original host, PC and Q35 runs. Those reference runs are not new Linux
executions or additional HIA guest credit.

## Native consumers and static bindings

The [native15 evidence](../validation/runtime102-native15-20261226/README.md)
retains three separate completed campaigns. Seven original mains ran freshly:
exec-start, owned-path, owned-open, iovec, piov, piov2 and FIONREAD. Eight earlier
qualifications were read back against unchanged runtime102 objects, adding no
new native calls. Original owner, coordinator and instrumented-import counts
stay separate; import doubles do not establish real VFS provider execution.

The [ioctl/cloexec caller](../validation/runtime102-cloexec-caller-20261226/README.md)
adds 522 cases and 734 actual native calls, including 668 real owner entries.
Its independent readback covers artifacts, complete case catalogs and root
blobs. Saved guard bytes are absent; original live guard comparisons are not
counted as a new complete semantic replay.

The [publication bindings](../validation/runtime102-publication3-20261226/README.md)
pass 134 original refusal controls across callback, exit and fault publication.
The [boot-stack target](../validation/runtime102-boot-stack-20261226/README.md)
passes five positive controls and 48 refusals, with a 20,272-byte maximum stack
use and a 64,912-byte requirement under the original policy. Independent saved
replay passes both. These four targets add no guest or native executions.

## Native terminal release after the real final IRET

The separate [terminal v1 fixture](native-x86-owner-terminal-v1.md) reaches its
nonreturning control stack after real IRQ/IRET completion. It retains all
original task allocations, registration and owner state while quiescing
interrupt sources and detaching the callback routes.

The [integrated HIA terminal release v2](native-x86-owner-terminal-release-v2.md)
moves the final admission-to-release decision into one native HIA entry. Its
native body calls the quiet predicate before the lease transition. On each
of PC and Q35, a deliberately unmasked stopped timer produces quiet status
5 and public result zero without entering the private release function or
changing held epoch 3. The healthy transaction releases to 4; a stale
transaction returns zero.

The complete v2 campaign has two real boots, sixteen hardware IRQs, six
integrated entry calls, two dirty refusals, two successful releases and two
stale refusals. Both original observation replay and a fresh-process saved
replay pass. Its [committed complete archive](../validation/native-owner-terminal-release-v2-20261226/README.md)
contains 109 original members, including every one of the 81 guest-output
files, the selected native build artifacts and the QEMU qualification report.
These fixture boots are separate from the runtime102 table above.

The subsequent [terminal teardown v3](native-x86-owner-terminal-teardown-v3.md)
moves interrupt-source quiescence and continuation-route detachment into HIA.
Its two actual PC/Q35 boots retain sixteen hardware IRQs, two successful source
quiesces and two wrong-count refusals. Native route detachment redirects the
dispatch cell and every complete IDT gate, with two wrong-callback refusals.
The original v2 healthy, dirty and stale release paths all remain intact.
All eighteen quiet-body calls are bound to their actual native call sites.
The [124-member archive](../validation/native-owner-terminal-teardown-v3-20261226/README.md)
contains all 84 qualified-output files and the native prerequisites. New-process
replay, 28 native source/object controls and 15 reader controls pass.

The completed [v4 SIDT admission](native-x86-owner-terminal-teardown-v4.md)
moves loaded-IDTR checks into HIA. Two actual PC/Q35 boots observe eight SIDT
stores, ten private admissions and eight public route calls. Scratch-alias,
wrong-limit and wrong-callback controls refuse at their original boundaries.
The [178-member archive](../validation/native-owner-terminal-teardown-v4-20261226/README.md)
retains the complete guest and native prerequisite evidence.

The completed [v5 restore handoff](native-x86-owner-terminal-restore-v5.md)
calls the unchanged 300-byte HIA restore provider. Two terminal handoffs restore
all 15 GPRs, RSP, selectors and flags. The exact IRET suffix and resulting
control entry bind the transition. Its
[167-member archive](../validation/native-owner-terminal-restore-v5-20261226/README.md)
retains full execution and independent replay. Both abandoned return records
and all old task frames remain allocated in their original stacks.

The new [generation-safe page recycler](native-x86-page-recycle-v1.md) owns
claim, retire, scrub, full zero verification and next-generation publication
in native HIA. Eight actual PC/Q35 boots cover the positive provider and three
deliberately faulty providers on both boards. Its
[complete evidence](../validation/native-page-recycle-v1-20261226/README.md)
remains separate from terminal lifecycle and runtime102 execution counts.

The completed [old-stack reclamation v2](native-x86-stack-reclaim-v2.md) now
composes that recycler with the real native restore provider in a closed
caller. Execution leaves four actual task-stack pages for a separate permanent
control stack, admits the complete restored register state, scrubs the old
pages, reuses all 16 KiB, and scrubs them again at the next generation. Its
[eight-boot evidence](../validation/native-stack-reclaim-v2-20261226/README.md)
includes six real negative controls and 25 independent admission/evidence
checks. The original v5 lifecycle still has separate registration/frame roots;
this closed-caller result does not free its permanently allocated stacks.

## Remaining integration work

The 37 pending workflow targets are enumerated individually in the snapshot.
They include startup, memory, paging and context bindings; syscall/fault stack
controls; resource and arena controls; remaining native memory, ELF and VFS
components; managed runtime cache; loader-alias reference execution; and
owned-stat metadata. Each needs exact-object admission and completed original
execution or saved verification. Whole-runtime and default-profile promotion
remain separate acceptance decisions after the complete matrix.

The owner path proceeds from native handoff to registration retirement and
storage reuse. Retained registration copies, frame roots, old continuations
and generation exhaustion must be handled before old task storage enters the
recycler. V5 task/context storage remains permanent. The bounded recycler does
not establish general scheduler reachability removal or SMP safety.

The separately rebuilt wait4/no-child candidate also has 102 native objects
but is a different image. Its build, native calls, guest observations and
owned-caller checks are recorded separately. They add no evidence to this
fault-controls graph. Composition requires a new image and qualification.

## Whole-Linux scope remains unchanged

The unchanged [coverage ledger](../compatibility/coverage.json) records the
pinned Linux baseline and these full-scope obligations:

| Inventory | In progress | Not implemented | Total still pending |
| --- | ---: | ---: | ---: |
| Whole-system acceptance gates | 13 | 4 | 17 |
| x86 syscall-table rows | 41 | 381 | 422 |
| Source-family obligations | 4 | 655 | 659 |

These counts are not completion percentages. A passing bounded case does
not close a whole syscall, architecture, driver family or subsystem.
The remaining work includes complete process/scheduler behavior, general
physical and virtual memory ownership, Linux ABI and filesystem/network
semantics, device/platform coverage, concurrency and ordering, upstream
acceptance suites, and unmodified distribution workloads.

`inventory_complete`, `full_rewrite_complete`, candidate whole-runtime
qualification and default-profile promotion remain false. Whole-Linux
acceptance remains `HOLD`. This snapshot preserves those states and does
not rewrite historical evidence or transfer results from another image.
