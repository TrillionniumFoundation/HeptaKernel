# Native HIA storage preparation in the disk runtime

The fixed disk boot calls `native_disk_init_storage_prepare` after the original
PIC mask succeeds and before the first disk snapshot. This ordinary HIA owner
clears the original 256-byte device context, publishes its ready observation,
sets phase 3 and increments the original snapshot counter modulo 2^64. The
runtime remains a fixed single-process x86-64 disk boot.

The two arguments are mutable views of exactly 256 and 512 bytes. Both complete
64-bit lengths are checked before the first payload access. A shape refusal
returns -22 without changing either root. On an admitted call, the remaining
488 runtime bytes are preserved. The component has no external imports and
adds one ordinary native object to the preserved 91-object runtime.

## Actual startup handoff

The assembly replacement occupies only the original continuous block following
`pic_mask_guard_return`. It supplies four machine words: device pointer and
length, then runtime pointer and length. The instruction binding checks the
complete 22 argument bytes, the actual five-byte direct call, and the nine-byte
full-RAX failure branch in both ELF64 and the bootable ELF32 conversion. A
nonzero status enters the existing fatal diagnostic path.

The successful guard falls directly into the original 23-byte snapshot argument
sequence. The snapshot still receives the buffer at 0x800000, its 4,194,304-byte
length, zero disk offset, 8,192 blocks and the 1,000,000-spin bound. Its original
native target is also bound. There are no assembly context-clear or phase/count
publications between the PIC guard and snapshot call.

The original memory-admission, PMM, paging, CR3 and PIC instruction checks remain
part of runtime verification. The source receipt binds the complete startup
assembly, and the reviewed change preserves every instruction before the PIC
success boundary. These are checks of this exact startup graph; the stack proof
does not claim a general control-flow dominance theorem.

## Physical ownership and stack bound

The device context at 0x5f0000 lies within the existing device reservation
[0x5ef000, 0x5f1000). It is external to the ELF load segments. The same original
memory-admission policy must admit that reservation before boot continues. The
512-byte runtime remains the unique `exec_fetch_context` resident root, in one
readable/writable, non-executable PT_LOAD segment. The runtime and context are
disjoint from one another and from all four active stacks. No new resident root
or physical reservation is introduced.

The builder verifies all 92 complete native texts and ABI records in both loaded
images. The first 91 objects must equal the SHA-256-bound predecessor receipt.
The boot stack analysis traverses the new call and its internal HIA helpers and
retains the original 65,536-byte capacity. Its capacity policy remains three
times the largest reachable live stack debt plus 4,096 bytes. The existing fault
and syscall stack proofs remain mandatory.

## Reproduction and evidence

With the pinned producer directories configured, run:

```sh
make test-native-disk-init-storage-prepare \
     test-disk-init-storage-prepare-binding \
     test-disk-init-boot-stack \
     test-disk-init-runtime test-disk-init-process \
     test-disk-init-runtime-readonly
```

The component host test invokes the compiled original HIA implementation and
independently checks complete root contents, guards, counter wrapping, seeded
cases, refused shapes and compiled-source controls. Its isolated protected-page
probes are reported separately from ordinary writable-view calls.

The runtime binding test requires 88 rejected controls covering predecessor
receipts, actual caller and admission-chain instruction bytes, full native text,
ABI metadata, symbols, physical roots, stack overlaps and load permissions.
Those changed final executables are parsed and never executed. The existing
callback-completion binding retains its 56 controls and reads the exact
91-object predecessor through its bound receipt.

The full runtime workflow preserves all 84 predecessor targets and adds the two
storage targets, for 86. A build or binding result does not grant guest runtime
qualification; the exact-source guest campaigns and complete workflow results
must be recorded separately. One BSP, exclusive root ownership and the existing
interrupt-entry discipline remain prerequisites. General scheduling, SMP and
full Linux acceptance remain separate outstanding work.
