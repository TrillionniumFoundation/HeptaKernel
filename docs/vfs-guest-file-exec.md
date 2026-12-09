# Native file-backed execve with actual address-space replacement

The canonical VFS caller now executes syscall 59 from a real CPL3 program,
loads bytes written through its own openat/pwrite descriptors, and enters a
different static ELF program. Native HIA admits the executable and arguments,
validates staged CLOEXEC/OFD releases and every new page, publishes the new
page-directory parent with a hardware CAS, and installs the canonical
descriptor and executable-pin state. The same 3089-byte ELF actually runs
under raw Linux execve and exits successfully.

This closes the gap between the earlier descriptor-only exec fixture and a
file-backed executable launch. Full Linux acceptance remains `HOLD`. This
profile retains two flat file names, eight FDs/OFDs and 4096 backing bytes per
inode. Assembly still captures and returns syscall registers, transports
already admitted buffers and implements independent observations.

## Executable and process-state contract

Program A copies an ELF payload into its admitted user page, opens `alpha`,
writes the payload with pwrite and fixes the logical size with ftruncate.
The kernel does not preload the new program into executable memory. Its ELF
walker, page planner and page filler consume a snapshot of the canonical
inode selected by native pathname resolution. The final native publisher
compares that snapshot with the still-current canonical state and compares
all physical image bytes before making the new mappings visible.

The accepted ELF profile is deliberately bounded:

| Property | Admitted value |
| --- | --- |
| ELF identity | 64-bit little-endian SysV, ET_EXEC, x86-64, version 1 |
| Headers | 64-byte ELF header, two 56-byte program headers at file offset 64, no section table |
| File size | 177 through 4096 bytes |
| Code load | PT_LOAD, RX, offset 0, VA 0x400000, file size equal to inode size, memory size 4096 |
| Data load | PT_LOAD, RW, zero file bytes, VA 0x600000, memory size 8192 |
| Segment alignment | 4096; physical-address fields zero |
| Entry | Any byte from 0x4000b0 up to the logical file end |
| Page permissions | One RX code page; separate RW/NX data and stack pages |

There is no payload signature or known-program admission: bytes within that
profile may contain arbitrary user code. Other valid Linux ELF layouts,
ET_DYN, PT_INTERP, dynamic linking, scripts and shared-library loading remain
outside this admitted interface.

Arguments and environment strings are copied from the admitted 4 KiB user
page. Null argv or an initial null argv entry produces an empty first
argument. Multiple arguments, nonempty environments and strings longer than
63 bytes use the native [vector-stack extension](vfs-exec-vectors.md), which
accounts for every pointer and string byte within the 4 KiB output stack.
An oversized complete layout returns `E2BIG`; invalid pointers or unterminated
strings outside the admitted page return `EFAULT`. These limits are not
Linux-wide limits.

The initial stack is 16-byte aligned. The original single-argument/empty-env
layout remains at 0x601f40; extended layouts select their stack pointer from
the complete vector/string size. It contains argc, argv, the environment
and the auxiliary-vector entries AT_PHDR, AT_PHENT,
AT_PHNUM, AT_PAGESZ, AT_ENTRY and AT_NULL. AT_RANDOM, AT_EXECFN, credentials,
platform entries and the full Linux startup contract remain open. The test
program scans auxv by type so identical ELF bytes also accept Linux's larger
auxiliary vector.

## Canonical state and native ABI

The existing 8992-byte owner state is retained without moving any field.
The exec profile appends 32 bytes, making a 9024-byte state:

| Offset | Meaning |
| --- | --- |
| 0..255 | Eight descriptor records |
| 256..383 | Generation-bound CLOEXEC sidecar |
| 384..767 | Eight canonical OFDs, including independent cursors and reference counts |
| 768..4879 | First inode header and 4096 backing bytes |
| 4880..8991 | Second inode header and 4096 backing bytes |
| 8992 | Executable-pin format marker |
| 9000 | Exec generation, initially 1 |
| 9008 | Current executable inode, initially 0 |
| 9016 | Pinned canonical inode epoch, initially 0 |

`src/vfs_exec_image.hepta` exports one six-scalar SysV function. The arguments
are request pointer/size, reply pointer/size and state pointer/size. Scalar
RAM accesses use aligned native 32-bit reads/writes, with bounded byte
assembly where required. Buffers are disjoint and caller-owned throughout
the operation. The bounded supervisor high mapping and low identity address
are normalized before overlap checks, so aliases cannot masquerade as
independent buffers. Hardware page-table fields always contain physical
addresses; kernel virtual aliases are not placed in entries.

The four native phases are:

| Phase | Request | Reply | Effect |
| --- | --- | --- | --- |
| 0 | 4152 bytes | 9024 bytes | Admit canonical graph, executable, arguments and generation headroom; prepare image and initial stack |
| 1 | 13456 bytes | 9024 bytes | Recompute and validate the captured image, complete descriptor stage and original CLOEXEC release packet; prepare final OFD state |
| 2 | 13456 bytes | 9024 bytes | Repeat admission/stage validation, validate live paging and materialized bytes, then publish |
| 3 | 24 bytes | 24 bytes | Reject write-capable or truncating opens of the current executable inode |

The phase 0 reply contains eight scalar header words, 768 descriptor/OFD
bytes, 4096 canonical file bytes and a 4096-byte initial stack. Phases 1 and 2
receive the original phase 0 input, its complete captured reply, a 216-byte
release packet and eight paging-context words. All unused release records
and tail bytes must be zero. Every captured qword is checked against native
recomputation, including otherwise unused file and stack bytes.

The existing native `vfs_fd_exec_close.hepta` primitive performs the staged
descriptor removals. The new owner validates its exact ordered release
records, aggregates releases by canonical OFD, advances each affected OFD
generation once, decrements reference counts, and clears an OFD only when
its last reference disappears. A CLOEXEC descriptor can close while its
non-CLOEXEC dup alias continues to use the same OFD and cursor. Independent
descriptions retain their own cursors. Descriptor, OFD and exec-generation
overflow are refused before publication.

## Publication order and failure preservation

The caller holds IF=0 on one CPU and exclusively owns its canonical state,
request/reply buffers, page tables and backing frames. The original native
E820, boot-reservation and PMM operations admit and allocate six private
frames at 8 MiB. Two three-page banks and two shadow table sets are selected
by exec-generation parity. Frame ownership remains live for this bounded
process; reclamation is a separate task.

All potentially failing work precedes the parent-entry CAS:

1. Resolve the path, reject a writable open description of the executable,
   validate the ELF and arguments, and prepare canonical state changes.
2. Validate the original ELF walker, CLOEXEC primitive and OFD release stage,
   plus the new user entry and stack pointer.
3. Fill the three private pages and shadow page tables while the old user
   mappings remain installed.
4. In one native call, recompute all canonical dependencies and staged
   results; check IF, CR0.PE/PG/WP, CR4.PAE with LA57/PCIDE clear,
   EFER.LME/LMA/NXE, CR3, the exact live parent entries,
   all six table addresses, all directory and leaf entries and every one of
   the 12288 materialized bytes.
5. Perform `x86.atomic.cmpxchg64` on the live PDPT entry. An expected-entry
   mismatch returns `EIO` without changing either mapping or canonical state.
6. After successful CAS, copy the prevalidated 768-byte FD/OFD metadata,
   publish the executable pin and generation, and reload CR3. No subsequent
   admission or error branch can abandon half of the transition.

The shadow directory preserves every old mapping outside the old code and
data windows. The live kernel text, stack and canonical state stay mapped
across the parent switch. New code exposes only its first 4 KiB, so the old
huge code mapping at VA 0x500000 disappears. The independent fault fixture
actually reads that address from CPL3 and observes page fault error 4 at the
exact new-program instruction, with CR2 0x500000.

Failed ELF, pathname, argument, writable-executable, live paging-mode, materialization,
captured-CLOEXEC and CAS attempts retain all 9024 canonical bytes and all
old code/data/stack bytes. The observer compares the full directory and
parent entry, excluding only hardware-maintained Accessed/Dirty bits; first
access to a private staging frame can set those bits in the old identity
mapping without changing its address or permissions. The failure cases
resume the old program, and the injected failures retry successfully.

The [paging-mode regression](native-file-exec-paging-mode.md) executes the
historical and repaired native publishers under actual CR0.WP and CR4.PCIDE
changes. It observes all canonical state bytes before refusal and verifies
a subsequent user-visible exec retry. PGE remains permitted. The live-mode
guard applies only to privileged phase 2; pure prepare, staging and
executable-open admission retain their existing host-executable behavior.

This is an exclusive-owner, admitted-memory publication contract. It is not
an SMP transaction, arbitrary kernel-fault recovery or general process
address-space replacement API. Both banks exist, but this campaign qualifies
the first successful exec and failed-attempt retry. The subsequent
[cross-inode re-exec campaign](vfs-guest-file-reexec.md) additionally qualifies
three successful publications and reuse of the first bank, including failure
and retry while a previously published image is running. Neither campaign
claims an unbounded sequence or reclaims the original user-image frames.

## Executable write exclusion

Any canonical writable OFD for the target inode makes execve return
`ETXTBSY`, including a writable descriptor marked CLOEXEC. That refusal occurs
before descriptor closing. After success, an open that requests write access
or `O_TRUNC` on the pinned executable inode returns `ETXTBSY`. In particular,
`O_RDONLY | O_TRUNC` cannot bypass executable exclusion. A read-only open
remains admitted, and other files remain writable.

The existing pathname/capacity order remains in place: name admission and
descriptor capacity are checked before lookup and the executable-write gate.
This does not add credentials, executable permission checks, mount flags or
general inode locking. The two-file fixture has no DAC metadata.

## Retained verification

`validation/native-guest-file-exec-20261205/` records:

- **1685 native checks** using the exact kernel-profile object for its
  nonprivileged phases. These include 80 independently generated canonical
  graphs, ELF header mutations checked by a separate Python parser, every
  captured plan/release qword, argument and generation boundaries, malformed
  graphs and high/low alias overlap. Read-only request and canonical-state
  pages enforce the prepare/finalize no-write contract.
- **Actual raw Linux execve** of the same 3089-byte ELF after 23 independently
  checked prefix syscalls. The new program validates argc/argv/auxv, BSS,
  closed CLOEXEC descriptors, preserved shared/independent cursors, file
  reads, executable write exclusion, freed FD/OFD reuse and final writes.
  It exits 0 and leaves `beta` as `UVGOEXEC`. The observed Linux release is
  recorded; this does not replace the project's pinned full-Linux baseline.
- **18 PC/Q35 executions** of nine images, each binding 39 complete native
  objects to the linked machine text. Positive cases have 44 syscalls,
  injected-failure/retry cases 45, and the old-code fault case 43. Four
  separately compiled native mutants omit CLOEXEC publication, page-content
  validation, active-image open exclusion or pre-exec writable-OFD exclusion;
  the actual caller rejects all four on both machine profiles.
- **22 existing O_TRUNC PC/Q35 regression executions**, preserving its
  original 89-syscall positive program and all ten negative controls after
  the shared boot and syscall transport edits.

Initial CPL3 entry and syscall MSR setup are native HIA. This fixture still
uses its explicit assembly syscall capture/return path and terminal fault
observer. Syscall 60 is a test termination observer, not a general process
exit implementation. Timeouts and crashes do not count as successful
negative controls. Native mutants must differ in machine code, reach the
specific expected observations and fail at their specified call counts.

Reproduce with the two existing compiler locks:

```sh
make HEPTA_COMPILER=/path/to/core/native-compiler \
     HEPTA_KERNEL_COMPILER_DIR=/path/to/kernel-compiler \
     QEMU=qemu-system-x86_64 \
     test-vfs-exec-image-native test-guest-file-exec
make HEPTA_COMPILER=/path/to/core/native-compiler \
     HEPTA_KERNEL_COMPILER_DIR=/path/to/kernel-compiler \
     QEMU=qemu-system-x86_64 test-guest-open-otrunc-native-entry
```

The dedicated workflow rebuilds both unchanged compiler pins, executes these
checks and retains their build reports, logs and CPU traces. General Linux
execve, fork/clone/wait, signals, credentials, dynamic linking, unrestricted
argv/envp, process teardown and filesystem namespace ownership remain open.
