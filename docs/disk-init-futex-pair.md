# An active private futex waiter and waker in disk-init

The [guest](../tests/fixtures/disk_init_futex_pair.S) runs two user contexts
of the same process. The first 35 PIT deliveries use the existing weighted
scheduler. A writes `0x81234567` to the first word of the shared copy page
and issues x86-64 syscall 202 with operation 128, `FUTEX_WAIT_PRIVATE`.
B can run at this point only if A has been descheduled. It checks the
original value, writes `0xfedcba98` and issues operation 129,
`FUTEX_WAKE_PRIVATE`. The return count must be one, then zero on a
second call. B voluntarily yields. A checks the zero wait result and the
new value before terminating the group.

## How the wait works

The [typed HIA adapter](../src/disk_init_futex_route_v1.inc.hepta)
uses the existing 160, 4096 and 122880 byte views. For syscall 202 it
reads four little-endian bytes at offset zero in the copy page and tags
the value with bit 33 for the scheduler. Reading four bytes is safe in
this experiment because the two contexts share one CPU and only the
current context can update the word. It gives no SMP atomicity guarantee.

The [HIA scheduler](../src/disk_init_futex_pair_v1.inc.hepta) accepts
a wait at the first aligned word, `0x600000`, with a null timeout and
the expected value in the low 32 bits. It checks both contexts, the
current owner generation and the absence of a pending timer. A mismatch
returns `-EAGAIN` without changing either ready slot. A match uses the
same park and transfer functions as a [timer wait](disk-init-poll-series.md).

| Task work word | Meaning on this path |
| ---: | --- |
| 106 | Shared word address |
| 107 | Zero throughout, so no poll timer is armed |
| 108 | Parked A ticket |
| 109 | Zero until wake, then the B ticket |
| 110 | Compared value |
| 111 | Zero throughout |

B can request a positive signed 32-bit count. A wake on the adjacent
aligned address returns zero. On a matching request the dispatcher
verifies the parked frame, generation, address and value receipt,
then makes A ready exactly once. B keeps its ticket until the normal
yield. A reclaims its slot with the next generation. Both retire on
the group exit. A B caller with the wrong identity is rejected with
diagnostic 22 while A stays parked.

## Checks

The [host fixture](../tests/fixtures/disk_init_futex_pair.c) links the
same adapter and scheduler objects as the guest, with a stub for the
ordinary yield and group exit service. It exercises each bit position
of the word, zero and all ones. All 34 cases compare equal after a
mismatch, check the adjacent key, verify one wake and a repeated wake,
resume A and retire both tickets. In 2,142 altered calls the dispatcher
must reject the request without changing the measured packet or task
workspace. Guest boots use the original native bridge.

The 46 PC and Q35 boots include all 38 older cases on the extended image.
They captured 2,032 PIT events, 1,052 switches, six new futex parks,
four successful wakes, two mismatches, six zero wake counts and two
identity refusals. Both replay forms rejected all 1,222 altered
observations. The direct call analysis covers 970 entries. The IRQ bound
is 14,360 bytes, with 247,784 bytes left. The scheduler branch is 15,208
bytes. The deepest syscall path is the native bridge at 58,024 bytes
with 204,120 bytes left.

Use the pinned toolchain and the Hepta source checkout from the
[typed adapter](disk-init-native-yield.md).

```sh
set -- python3 -IB tests/test_disk_init_futex_pair.py --hepta "$HEPTA" \
  --bootcall "$BOOTCALL" --compiler "$KERNEL_TLB"
"$@" --output validation/disk-init-futex-pair-20261226 --replay
"$@" --qemu "$QEMU" --output build/futex-pair
"$@" --output build/futex-pair --replay --pack build/futex-pair-pack
"$@" --output build/futex-pair-pack --replay
```

This separate image supports the fixed user call sites, one aligned
private word and one waiter. Blocking with a timeout, shared mappings,
multiple waiting threads, signals, arbitrary addresses and multiprocessor
memory ordering are outside this test. The default profile is unchanged.
