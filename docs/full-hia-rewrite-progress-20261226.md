# Full HIA rewrite: current native and runtime frontier

This snapshot records completed work against the exact fault-controls
runtime102 image and the separate terminal-release fixtures. The original
Linux-wide scope and coverage ledger remain authoritative. Later historical
checkpoint wording below the README's current section refers to its original
source and execution stage.

## One runtime image, four completed guest campaigns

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
| Total for this exact image | 13 | 74 | 2,524 | 2,514 | 10 |

Every row has its own original durable job, exit code zero, exact launch
command, complete small logs, case inventory and successful saved-observation
replay. The new adapters call the original full observers and independently
check the machine, whole disk, physical dumps, source and tool identities.
They do not execute the older baseline-only consumer mains.

The [machine-readable snapshot](../validation/runtime102-frontier-20261226/snapshot.json)
lists all 83 current workflow targets, the thirteen covered by these complete
adapter campaigns, every original job/report identity, and the source ledger
counts. The remaining seventy have no completed candidate evidence in this
snapshot. This label describes this snapshot's evidence boundary; it does
not erase older component qualifications or label all seventy unimplemented.

The committed compact receipts are not substitutes for the raw guest corpus.
The complete original reports, source copies, QMP/trace observations, disk
and physical dumps remain at the operator-host paths recorded in each
campaign. The PMM run includes 428 original observer corruption controls,
18 stopped snapshots and two early-memory refusals. The memory run includes
eight actual exceptions and eight native stop-report calls. The VFS run
preserves the original `root_paths: false` newfstatat profile.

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

The terminal task/context storage remains permanent. This result establishes
the bounded one-BSP release path; it does not free physical task pages or
install a general concurrent scheduler into the default runtime.

## Next integration boundaries and implemented execution routes

The next routes have executable entry points and local controls. Their
completion requires their own actual producer and retained evidence:

| Route | Required execution | Implementation |
| --- | --- | --- |
| Owned file and pathname state | 20 guest cases across five original campaigns | [Owned20 adapter](disk-init-fault-controls-owned-matrix.md) |
| Vector I/O, FIONREAD and cloexec | 40 guest cases plus the retained complete Linux reference | [Vector40 adapter](disk-init-fault-controls-vector-matrix.md) |
| CR3 admission refusals | Four actual boots of exact operand-only variants | [CR3 adapter](disk-init-fault-controls-cr3-matrix.md) |
| Original ordinary-native components | Fifteen original component mains with exact whole-object membership | [Native15 adapter](disk-init-fault-controls-native-consumers.md) |

Loader-alias refusal variants, remaining native/runtime binding and stack
checks, managed-cache integration, and the complete current 83-target
qualification remain part of the candidate's acceptance work. Whole-runtime
and default-profile promotion are separate from a collection of passed
guest or native targets.

On the owner path, the next implementation moves the final IRQ source
quiescence and callback/IDT detachment policy into bounded native HIA. The
architectural nonreturning stack pivot and the real loaded descriptor-table
binding remain explicit integration obligations. Dynamic physical allocation
ownership, reclamation after all hardware reachability is removed, and
connection to the production task lifecycle follow that boundary.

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
