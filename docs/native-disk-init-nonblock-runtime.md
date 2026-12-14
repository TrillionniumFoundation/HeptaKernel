# Regular-file NONBLOCK runtime qualification

This campaign runs normal ELF programs from independently generated ext2 disks
through the 96-object kernel runtime. The programs use legal owned buffers and
ordinary file operations. An actual PASS requires both workloads to return on
PC and Q35 using one unchanged kernel image; authoring the tests or preparing
the disk programs does not confer guest execution credit.

The runtime entry remains the original syscall capture and user return.
The new ordinary HIA owner brackets the complete original frame provider with
`begin` and `end`. The runtime binds 25 static call sites and preserves all
95 predecessor objects. This test changes no kernel instruction, native
provider, compiler lock, admission gate, resource reservation, or stack policy.

## Exact admission before any guest

The test first invokes the complete runtime verifier. It requires the paired
owner's two exports to be in the same one-object, two-record, zero-relocation
ordinary component, admitted by the unchanged gate with capacity 24. It checks
the saved component report, the exact original-object count, and the complete
runtime bindings.

The two mutable roots are the 160-byte captured raw frame at
`syscall_top - 160` and the existing 122,880-byte system context at
`0x401000`. The sidecar is exactly 160 bytes at context offset 119,040:
eight shared OFD flag words followed by the 96-byte transient transaction.
The roots must remain disjoint, the raw frame must exclude the native-call
frames, and the context must exclude all four active stacks.

The instruction binding requires the 24-byte begin argument sequence, the
unchanged 35-byte original-provider argument sequence, and the 27-byte end
argument sequence. End receives the original bridge status as `u32` in
`r8d`, returns `u64`, and precedes every final status selection.

The mandatory syscall-stack proof must be version 3 in explicit
`hia-nonblock-bracket-v1` mode. It must include both additional native peaks,
each at `224 + 8 + callee_bound`, preserve the fixed 262,144-byte stack, and
retain `3 × maximum + 4096`. A proof for an earlier callback mode cannot satisfy
this test. The stack proof retains its documented non-nested scope; these
ordinary return workloads add no interrupt or fault-nesting claim.

## Two independently modeled workloads

Workload A has 37 syscalls. It opens alpha with NONBLOCK and close-on-exec,
duplicates the OFD, and checks shared status alongside independent descriptor
flags. It writes 11 bytes at cursor 7 with NONBLOCK alone and checks the shared
cursor is 18. This observes that NONBLOCK did not enable append behavior.
A positional read and a later owned read retain complete user snapshots and
verify the actual file bytes.

A later setter enables APPEND and NONBLOCK through the alias. The real disk
starts alpha at the resident owner's complete 4096-byte capacity. An added
ordinary `ftruncate(0, 2399)` creates headroom while preserving the OFD cursor
and shared NONBLOCK state. The original 13-byte append must then use offset2399,
and the other alias must observe cursor2412. All prior calls remain. The workload clears both status flags, creates an
independent OFD, changes only the surviving shared OFD, replaces the independent
OFD with `dup2`, closes the last aliases, and reopens the released row. The
reused row must start without NONBLOCK.

Workload B has 37 syscalls. It opens beta read-only with NONBLOCK, obtains a
close-on-exec duplicate, reads through owned memory, and receives ordinary
`EBADF` for a write through the read-only descriptor. It checks APPEND/NONBLOCK
updates across aliases, an invalid-descriptor setter, independent descriptor
close-on-exec bits, `dup3`, and both close-range close-on-exec and release.

The surviving alias retains its shared status. A new independent read/write
OFD has no status flags and writes at an explicitly selected offset. The
workload then closes both OFDs, reuses the old row through a legal legacy
pathname, changes NONBLOCK again, reads the updated file, closes the final
descriptor, and receives `EBADF` from a closed-descriptor query.

Both workloads finish with all descriptors closed and a final successful
`getpid`. Neither maps anonymous pages or changes page protections. No pointer
targets inaccessible memory, and no page fault is an intended test outcome.

## Independent expectations

The byte oracle reuses the existing independently written resident-file and
owned-copy models. It projects only the NONBLOCK bit before invoking those
models; the old canonical OFD state continues to contain only APPEND. It
maintains a separate eight-word flag model from the request sequence and
canonical OFD liveness, not from guest-reported flags or native object contents.

Successful open and setter results publish the requested bit for the proper
OFD. Aliases share that row; independent OFDs do not. Free or new rows lose an
old bit. A getter first has to match the old access/APPEND/LARGEFILE value,
then receives the independent NONBLOCK bit. The oracle restores complete
original arguments in expected saved registers, packet, and owned-open request.

All expected physical pages come from the independently decoded loader records
and allocator model. Native allocation receipts or observed page-table values
do not select expected addresses.

## What each boot observes

The existing owned-memory observer compares the complete initial six user
frames, every 160-byte returned integer-register record, all intermediate
owned snapshots, the final original VFS context and canonical inode/OFD/FD
state, the final raw frame, original private requests and copy plans, the
legacy copy window, allocator and paging state, descriptor activation, timer,
immutable runtime text, disk snapshot, and any retained loader module.

This campaign additionally compares all **40,960 bytes** in the extended
system-context tail, including the complete final NONBLOCK sidecar. All eight
persistent flag words and all 96 transient transaction bytes must be zero.
The last-close/reopen behavior is also observed through actual syscall return
records, rather than inferred solely from final zero storage.

QMP only reads guest memory and registers, stops the machine at the user's own
pause loop, and terminates the emulator. The observer does not patch guest
state or impose a kernel syscall quota.

The kernel sidecar is observed in full at the final pause. Per-call sidecar
images are independently expected values, not direct intermediate kernel
snapshots. There is no separate invocation counter for begin/end; actual
syscall returns and the exact mandatory bracketing instruction binding are
reported without relabeling them as instrumented entry counts.

## Inventory and retained evidence

The default matrix uses the same frozen kernel for:

| Board | Workload | RAM | ext2 block size | Extra loader module | Expected completed syscalls |
| --- | --- | ---: | ---: | ---: | ---: |
| PC | A | 64 MiB | 1 KiB | none | 37 |
| PC | B | 32 MiB | 4 KiB | 1,024 bytes | 37 |
| Q35 | A | 64 MiB | 1 KiB | none | 37 |
| Q35 | B | 32 MiB | 4 KiB | 1,024 bytes | 37 |

These are **planned** counts until an actual report passes: four boots and
148 syscall returns, 640 final sidecar bytes, and 163,840 extended-tail bytes.
The user code and data tokens, user ELF, file payloads, ext2 images, and optional
modules are generated after runtime and observer inputs are frozen.

The output retains complete disks, program sources, ELF objects, syscall and
pathname inputs, QMP dumps, hardware logs, expected per-call register and
storage records, source copies, tool identities, and image bindings. Source,
tool, runtime, and disk inputs are re-read before success. Every case uses the
same runtime image; user-program bytes never enter its build.

## Running and preparation

~~~sh
python tests/test_disk_init_nonblock_runtime.py \
  --runtime-report build/disk-init-runtime/report.json \
  --qemu build/qemu-wrapper \
  --qemu-binary build/qemu-system-x86_64 \
  --output build/disk-init-nonblock-runtime
~~~

The QEMU wrapper and binary must match the existing qualified toolchain
receipts. The default matrix is the qualification path. `--smoke` runs only
PC/workload A and keeps the qualification flags false.

A separate preparation command assembles the normal user inputs and evaluates
only the pure models:

~~~sh
python tests/test_disk_init_nonblock_runtime.py \
  --prepare-only --output build/disk-init-nonblock-prepared
~~~

Preparation records zero native owner calls and zero guest executions. Its
synthetic loader input is not a runtime or physical-mapping qualification.
It checks program geometry, complete modeled returns, file/flag lifetime, and
final zero sidecars before a guest run is attempted.

## Scope

The qualified behavior is shared NONBLOCK/APPEND state for the current regular
resident files and supported normal descriptor lifecycle. There is no new
asynchronous I/O, readiness, device, socket, pipe, terminal, scheduler, or SMP
implementation. These programs do not execute execve or exit and do not add an
exec-lifetime, process-exit, fault-recovery, or nested-entry qualification.
Full Linux acceptance remains **HOLD**.

## Observed preparation on 2026-12-14

The independent [preparation run 49236345532](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49236345532), [job 151472029308](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49236345532/job/151472029308), completed successfully at source [91528cc6e9475bdde6d987ec01cfcd3b2405763e](https://github.com/TrillionniumFoundation/HeptaKernel/commit/91528cc6e9475bdde6d987ec01cfcd3b2405763e). Its final receipt is **PREPARED**, with **zero native owner calls, zero privileged host executions and zero guest executions**. That source's four boots and 146 syscall returns remained planned counts; runtime_qualified was **false**. It used a 2399-byte alpha preparation fixture, which did not expose the real disk's full-capacity append precondition. Its measurements remain historical and do not qualify the revised 148-return campaign.

The prepared A/B code sizes were **3,280 / 3,344 bytes**. Their user-ELF SHA-256 values were **19865903b4b4409be0852100e0cef6cad9f36d095bf638f9b47ef0ac7aacc8d9** and **133bb6fb6a60ee841ee403da2b0bfa9fcee16d05f2f530cfec4af81f30eedf16**. The preparation report contains **95,501 bytes**, SHA-256 **f09f65b20259e47e566d97e3b62075e0150dd67e7d83bfa6939d02c16e0599f4**. It passed the independent model checks without executing either user ELF in a guest or calling the HIA owner.

The [retained preparation evidence](../validation/nonblock-preparation-20261214/README.md) preserves the raw log, exact printed receipt and API identities. Artifact **16730717343** contains **1,160,588 bytes**, SHA-256 **0616b80b5c271579a47cf96f6c4a41a831dec2a7d688ac4ac4e06953316ccafc**. The collector did not download its ZIP, modify a native test or add execution credit.

This result does not qualify the separate ordinary owner host campaign, the 96-object runtime, syscall-stack mode or hardware mappings. Full Linux acceptance remains **HOLD**.

## Corrected full-capacity append precondition

Runtime96 source `81d776f5e438f331ee8d8b8044b1625d9f1ff72e` failed
[run49278690906](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49278690906)
while its independent observer computed `append-write`: the model returned
`-ENOSPC`, but the original test demanded 13. The canonical provider capacity
and actual alpha file are both 4096 bytes, so a positive append cannot fit.
The earlier prepare-only path used 2399 bytes and therefore missed this case.

The revised program retains all original 73 A/B calls and adds one real
ftruncate to A: 37+37 calls per board, 148 across PC/Q35. Both preparation and
real execution now start with alpha4096/beta3073; the oracle checks those
sizes before evaluating any call. The existing preflight step therefore
uses the same capacity boundary as the real disk. The original successful
append requirement, complete file/state comparisons, native providers and
fixed capacities remain. This correction changes normal user input and its
independent oracle; it does not supply a completed new guest result.
