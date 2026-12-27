# Scheduling two timed jobs inside disk-loaded init

This opt-in image joins the ext2 disk-init path to the same HIA
[ready set](../src/x86_ready_set_v1.hepta), [timed service](../src/x86_smp_user_timed_v1.inc.hepta)
and [ticket waits](../src/x86_smp_user_blocked_v1.inc.hepta) used for AP scheduling.
The default boot target is unchanged. It is an integration test for one
process, one CPU and one page table. There is no thread creation syscall.

## Boot and dispatch

The [test](../tests/test_disk_init_timed_pair.py) verifies the pinned
runtime102 evidence, retains the first 101 objects, and builds the original
disk-init assembly without modification. The base image hash is
`bf6e54b2d58f76bb21683307257cfa5f08bb19613bd854569277b74e3e96c731`.
Recompiling the timer source must reproduce object 044 byte for byte.
The [composer](../tools/compose_disk_init_timed_pair.py) then replaces only
this object with the PIT callback plus HIA scheduling. A 2,304-byte table
uses existing link alignment space at 0x4d1700 after the final data object.
The kernel still ends at 0x4d2000. The executable hash is
`20097334029b552f1e6dbdfa70f88af2cce3ad37cc4f0e7d62a145f493aa5d68`.
The emitted callback's direct call graph and 160-byte gate frame use at
most 12,760 bytes of the 262,144-byte interrupt stack.

The [fixture](../tests/fixtures/disk_init_timed_pair.S) becomes a static
ELF at /bin/init on a read-only 4 MiB ext2 disk. It calls getpid and
requires PID 1. A task tag in R15, a loop instruction boundary and an
exact user stack opt the program into [pair dispatch](../src/disk_init_timed_pair_v1.inc.hepta).
These markers describe a trusted workload and provide no isolation or authentication.
One task runs on 0x40006ff0 and the other on 0x40007ff0. Both increment
R14 and write to their respective stack pages. Both execute at CPL3.

After the existing PIT and PIC checks, EOI and reload, the HIA callback
accounts the interrupted task. On the first grant it prepares A for sleep,
commits its original ticket and claims B. A cannot be claimed while blocked.
The seventh timer delivery wakes A. Both tasks are then selected by
weighted virtual service with a three-grant wait bound. HIA copies the
20-word user frame on each owner change. At change 16 it sets R13 on
the restored A frame. A checks both tasks made progress and calls exit(42).
The final table retains A owned and B runnable for observation. There is
no per-thread stack release or further scheduling after process halt.

## Recorded runs

On PC and Q35 the test performs two positive boots, one candidate boot
with the wrong tag and one identical wrong-tag workload on the base kernel.
Each positive boot delivered 35 IRQ0s, 22 grants for A (weight 1,024)
and 13 for B (weight 110), including six consecutive B samples during
the timed wait. Seven choices enforced the wait bound. Each control
delivered four IRQ0s and left the entire workspace zero. All eight
boots ended in the existing process halt path.

The checker binds original QMP wire data to its decoded journal, verifies
the paused capture, validates every numbered hardware interrupt, and
checks all 288 workspace words against a separate rational scheduling
model and the two last observed user contexts. It checks the raw timer
image, the final register dump, the boot record and the empty fault area.
Sixteen observation mutations per boot must fail. Replay rebuilds the
same binaries and disks and checks observations. It launches no guest.

From a checkout containing the pinned archive in
`validation/fault-controls-runtime-20261226/`, set COMPILER to the pinned
kernel-tlb compiler and QEMU to the qualified QEMU wrapper. Use a fresh
output directory for each run.

```sh
python3 -IB tests/test_disk_init_timed_pair.py --compiler "$COMPILER" \
  --output validation/disk-init-timed-pair-20261226 --replay
python3 -IB tests/test_disk_init_timed_pair.py --compiler "$COMPILER" \
  --qemu "$QEMU" --output build/disk-pair
python3 -IB tests/test_disk_init_timed_pair.py --compiler "$COMPILER" \
  --output build/disk-pair --replay --pack build/disk-pair-pack
```

Instruction counting and the linked layout are pinned. This is a bounded
dispatch path for the specified test ELF. Arbitrary ELF opt-in, simultaneous
processes, address-space switching, a full Linux scheduler and production
boot selection remain open.
