# Deferred owner IRQ observer in HIA

This opt-in RF guest replaces the deferred observation block in the frozen
two-task caller. The original caller, 28-function owner, timer, initial
restore and RF IRQ provider remain intact in the repository. The builder
assembles the new caller after replacing exactly one labelled span.
The first callback still acquires held token 3. Every later IRQ calls
`hia_owner_deferred_observe` before current-frame validation. Only a full
64-bit return of one continues. Any other result enters permanent quarantine.

The SysV arguments are the address of the low registration guard, the address
of task0's frame slot, the raw current frame, then the two expected frame
addresses (stack top minus 160). The code bounds and separates the 176-byte
record and 24-byte slot triad in the low 1 GiB before touching them. It
verifies the held token, epoch, all four guards, prior generation and successor,
recapture address, selected cell identity and both slot contents. The current
frame and saved pointer fields are only compared. The slot read uses an
address derived from the caller's labels. The next HIA call independently
checks the current frame contents.

The protocol requires stable, writable, aligned normal RAM and a single
cooperating BSP. The HIA atomic observation can write an identical value and
therefore requires write permission even on a logical refusal. The generation
is sampled once. Sequential observations do not provide an atomic snapshot.
No release, physical reclamation, nested interrupt, DMA or SMP claim follows.

## Reproduction

Use a fresh directory per build and an x86-64 Linux host. The compiler must
match the kernel-tlb lock. The original owner and RF evidence capsules supply
the four compiled providers. The QEMU test accepts a path to the system
emulator or its qualified wrapper.

~~~sh
python3 tests/test_x86_owner_deferred_observe.py \
  --compiler "$HIA_COMPILER" --output build/deferred-host
python3 tests/test_x86_owner_deferred_observe_qemu.py \
  --compiler "$HIA_COMPILER" --qemu "$QEMU" --output build/deferred-irq
python3 tests/test_x86_owner_deferred_observe_qemu.py \
  --verify --qemu "$QEMU" --output build/deferred-irq
~~~

The host test binds both observer spans to the four original PC/Q35 BSS
captures at their original addresses. It replaces their final branch targets
with return stubs. Of 3,342 paired executions, 12 accepted and 3,330 refused.
Eleven additional invalid-range tests refused before touching unmapped memory.
Each paired execution compares the complete 66,280 bytes after each span.

The QEMU test extends the existing CPU trace grammar in a private module.
It verifies the original first-IRQ chain, then inserts the observer entry and
return after RF capture on every later IRQ. The original full IRQ, paired
physical dump and QMP checks run on the unfiltered saved records. The extra
checks cover the observer's five arguments, callee-saved registers, stack
pointers and full return value. Saved verification uses the original output
directory and performs no new guest execution.

Two local runs of QEMU 10.0.13 produced the following observations. Counts
depend on the host timing. Each row includes two stopped observations, four
physical dumps and subsequent saved verification.

| Run | Board | IRQs | HIA observations | Stopped generations |
| --- | --- | ---: | ---: | --- |
| 1 | PC | 56 | 55 | 47, 56 |
| 1 | Q35 | 32 | 31 | 12, 32 |
| 2 | PC | 53 | 52 | 44, 53 |
| 2 | Q35 | 98 | 97 | 85, 98 |

The ELF32 image SHA-256 was
`89e49adfd16745c4a081f7056604407a99db7e591d1edff84111e3c0fdf6a0c4`.
The builder binds the observer's exact raw object. Its native frames are
144, 2,896 and 672 bytes plus three saved RBP/return pairs, totalling 3,760
bytes. With the raw frame and dispatch saves the observer path uses 3,952
bytes. This is a local path calculation. The previous complete stack
certificate applies only to its original image. The default boot graph and
Linux acceptance remain unchanged. The figures above summarize local runs.
The commands regenerate the raw evidence in the chosen output directory.

## Additional checks and retained refusals

An independent Q35 observation first failed the frozen trace reader. A
stopped and retried IRQ-switch block had the same complete architectural
state, but the reader included the following hardware interrupt banner in
the second CPU record. The private reader now binds exactly one vector
0x51 service banner to the immediately following interrupt header. The
original CPU equality checks still run and no raw message is removed.
Rechecking the original run confirmed 70 PC and 49 Q35 interrupts. Run
`python3 tests/test_x86_owner_deferred_observe_controls.py --output build/deferred-irq`
on an existing successful capture to test a stopped/retried switch and
20 negative controls covering the banner, retry state, entry and return.

A separate Q35 boot emitted debug byte A before registration. The frozen
PIT calibration abort showed twice the long count at 2,515,052, above
five times the short count at 2,355,735. The original calibration bound
remains in force. This boot provides zero observer execution credit.

Another Q35 boot aborted during the first PIT window. The measured native
elapsed count was 764,695, above the existing 25% overhead bound of 728,291.
It also supplies zero observer execution credit. A fresh run with the same
binary and unchanged checks passed 71 PC and 44 Q35 IRQs, then passed the
saved replay and the copied-data controls.
