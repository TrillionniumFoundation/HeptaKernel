# Normal-event waitid Linux reference entry points

The Make fragment and CI workflow run the existing own-child Linux observer and
compare its histories with the three complete ordinary HIA objects. They consume
the caller, admission provider and five-export owner provider without rewriting
their source, native reports, object bytes, metadata or recorded source roots.
The original component contract remains in `native-task-waitid-normal-step.md`;
the reference protocol remains in `native-task-waitid-normal-linux-reference.md`.

## Independent Make phases

`tools/task_waitid_normal_linux_reference.mk` has five independent targets:

| Target | Operation |
| --- | --- |
| `record-task-waitid-normal-linux` | Compile the normal Linux observer and record its own-child histories. |
| `prepare-task-waitid-normal-linux-reference` | Build the 288-entry comparison plan without calling HIA. |
| `test-task-waitid-normal-linux-reference` | Execute the comparison against an existing complete native report. |
| `verify-task-waitid-normal-linux-saved` | Reverify the original Linux observation files without new waits or forks. |
| `verify-task-waitid-normal-linux-reference-saved` | Reverify the original comparison files without new compiler or HIA entries. |

Run a phase using `make -f tools/task_waitid_normal_linux_reference.mk TARGET`.
There are no target prerequisites that implicitly build, fork, wait or invoke
HIA. Source and output paths can be overridden using the variables in the
fragment, including paths containing spaces. The Python command uses `-I -S -B`
and assertions remain enabled. Recording and execution require fresh output
directories. The saved targets require the exact original source roots and
artifacts recorded by the corresponding report.

The native graph is built separately by
`build-task-waitid-normal-step-native` in
`tools/task_waitid_normal_step.mk`. Its three producer stages are the Core,
kernel and released disjoint compiler stages already used by that component.
This entry point does not add a compiler policy or a new producer.

## Source and observation binding

The workflow pins the six original caller files, the four Linux reference files
and the three primary Linux source files by complete byte length and SHA-256.
It records the checkout's exact commit and each tracked Git blob. The Linux
primary source commit is
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`; this is a source reference, not a claim
that the runner is executing that kernel. The Linux observer records the actual
runner kernel with `uname` and keeps `pinned_kernel_executed=false`.

The reference performs 32 sequential self-owned child lifecycles and records
256 `waitid` attempts and returns, including live no-event, repeated `WNOWAIT`,
consumption and no-child observations. No unrelated process is selected. A
successful report requires zero remaining owned children, zero cleanup waits
and zero cleanup kills. Failure and cleanup observations are retained as such.
All original `siginfo` bytes, allocation guards and command outputs remain in
the artifact tree.

The HIA comparison executes 32 owner-publication entries and 256 normal-step
entries. It retains 512 actual root reuses without host resets. The independent
projection compares all 128 public result bytes, the ledger, allocation tails
and guards. It retains all 416 private scratch bytes and their observed changes
as evidence. Those bytes may change; the comparison does not require a prescribed
private output. Logical incarnations and epochs
remain model tags; the Linux PIDs and terminal statuses are observed values.

The builder verifies the complete graph of three objects, eleven records, four
relocations and seven exports, the original native text and 3,616 bytes of
metadata. The whole component's measured 42,496-byte stack requirement remains
bounded by its 65,536-byte independent host reserve. This does not prove the
stack budget of an integrated kernel syscall path.

## CI acceptance and retained evidence

The workflow requires successful author reproduction, all three producer
stages, the complete native build, normal Linux recording, comparison planning,
comparison execution and both saved-verification commands. Every command has
its original stdout, stderr and exit code retained. The acceptance step checks
the saved reports, exact identities, actual entry counts, source immutability
and the source-tree commit after execution. It compares the same Linux report
and original native report used by the host comparison.

The `always()` artifact step retains source-state receipts, all producer
outputs, complete objects, all Linux observations and all comparison artifacts
even when an earlier step fails. A workflow that has only been parsed or
uploaded has no runtime qualification; CI acceptance requires its actual
successful result.

The workflow does not claim default syscall 247/529 routing, user-memory
copyout, a real task registry, scheduler wake-up, PID-reuse authority, guest
execution or whole-Linux compatibility. These acceptance fields remain false
or `HOLD`. The normal reference's actual child syscalls and the separate HIA
entry counts are reported independently.
