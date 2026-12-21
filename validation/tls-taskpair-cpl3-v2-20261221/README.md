# Protected dual-CR3 retained TLS pair v2

This is a separate HIA candidate and complete qualification capsule. The default
101-object production runtime and original zero-TLS authorities are unchanged.
Whole Linux remains **HOLD**.

## Completed evidence

The admitted graph contains **11 objects / 53 ABI records / 21 calls**. The
unchanged gate has separate capacities of **24 objects / 1,024 ABI records**.
Five additional original raw terminals are qualified separately. Full component
stack is **53,872 / 65,536 bytes**; the complete guest callback and boot stack
bound is **54,544 / 65,536 bytes**, with the original 3x + 4,096 reserve policy.

The ordinary host graph made **362 calls**: 65 accepted data controls, 297
refusals, 62 return-gate refusals and 29 calls on the same allocations. The host
executed no privileged object. Every complete backing, guard and saved record
was replayed.

The authoritative current PC and Q35 boots completed **32 actual CPL3 SYSCALL
entries**, **14 actual CR3 switches**, **16 applied SET requests**, **28 applied
restore receipts**, **30 capture-terminal returns**, and **28 completed user
syscalls**. Each boot has two retained slots; the aggregate report labels four
task instances across two boots, not four simultaneous tasks. Two terminal
returns start the second task for the first time. The final parent yield remains
pending in each boot while the child observer finishes; those are not counted
as completed user syscalls.

Both tasks use distinct nonzero virtual TLS offsets and distinct physical pages.
Their actual user FS/GS readback, complete GPR/flag/selector observations,
generation/incarnation/epoch, kernel GS, raw/selected frames, complete guarded
roots, every intermediate restore state, all 5,120 page-table entries per boot,
all configuration aliases and complete native text are verified.

The final checker passed **44 saved-copy rejection controls**. A fresh process
independently ran the original author, native, host, transport and full saved
guest verifiers, plus **14 outer saved-report/trace rejection controls**. These
checks added zero subject calls or guest boots. Four earlier experimental boots
are preserved separately and are not added to the two current qualified boots.

## Complete deliverable

- [publication.json](publication.json): source, evidence, job identities and scope.
- [native-report.json.gz](native-report.json.gz): complete eleven-object qualification.
- [host-report.json.gz](host-report.json.gz) and [calls.jsonl.gz](calls.jsonl.gz): all 362 ordinary calls.
- [transport-report.json.gz](transport-report.json.gz): five complete unchanged raw terminals.
- [guest-report.json.gz](guest-report.json.gz): current PC/Q35 report, all bindings and 44 controls.
- [pc-capture.bin.gz](pc-capture.bin.gz), [q35-capture.bin.gz](q35-capture.bin.gz): complete raw current captures.
- [independent-readback.json.gz](independent-readback.json.gz): fresh five positive checks and fourteen additional controls.
- [complete-native-capsule.tar.xz](complete-native-capsule.tar.xz): 5,353 members / 133,637,745 original bytes.
- [capsule-manifest.json](capsule-manifest.json), [capsule-readback.json](capsule-readback.json): every member, mode, identity and complete original reread.

The archive includes all final and experimental native objects, linked/shared/
boot ELFs, raw captures, commands, original source closures, independent models,
operator inputs, compiler bytes and qualification artifacts, and the original
dependency graphs. It preserves the early ordinary binder refusals and the
pre-boot assembly stack refusal. The original stack policy and instruction
decoder were not relaxed. The finalized assembly checks the exact configured
frame pointer before dereferencing it.

A later report-field clarification renamed the summed retained-task count to
retained_task_instances. Complete earlier/current guest ELF equality was checked;
the final fresh pair is independently recorded and qualified.

This is a cooperative single-BSP path with protected immutable configuration,
actual entry capture and exact CR3/GS/stack witnesses. NMI, nested entry, SMP,
migration, asynchronous preemption, arbitrary allocation and postwrite recovery
are not qualified. After a partial-write uncertainty the path refuses return;
there is no rollback or reset API.

See [the design and reproduction document](../../docs/native-tls-taskpair-cpl3-v2.md).
Source base: 1b1ba0f2244d6df82d76d0d79fd7b4fa301468d5; 11 new files, no tracked old source edits.
