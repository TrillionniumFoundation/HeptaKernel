# Start a shared child through the disk-init syscall path

The [test process](../tests/fixtures/disk_init_clone_pair.S) issues the
x86-64 `clone` syscall before its first scheduling interval. The parent
returns with thread ID 2. Its child returns zero at the same instruction
on a second stack. Both execute the user loop, sharing the same copy page
and the PID 1 process record. Later the parent parks in a
[timed private futex wait](disk-init-futex-timer.md). In one workload
the child notifies the parent and yields. In another it runs until a
timer interrupt returns the parent with `-ETIMEDOUT`. The parent exits
the entire group with status 42.

## Admission

The [HIA entry](../src/disk_init_clone_pair_v1.inc.hepta) handles number
56 at the existing preflight boundary. Other calls follow the previous
path. The supported flags form the single mask `0x50f00` from the
x86-64 Linux UAPI.

| Flag | Value |
| --- | ---: |
| `CLONE_VM` | `0x100` |
| `CLONE_FS` | `0x200` |
| `CLONE_FILES` | `0x400` |
| `CLONE_SIGHAND` | `0x800` |
| `CLONE_THREAD` | `0x10000` |
| `CLONE_SYSVSEM` | `0x40000` |

This is an admission profile. It does not demonstrate independent
filesystem, file table, signal-handler or semaphore operations. No TID
pointers or TLS setup are supported. The caller must be in its initial
stack at `0x40006ff0` and supply the other reserved stack top at
`0x40007ff0`. The preflight checks the caller tag, captured control
registers, user return position, stack and arguments before publishing
any scheduling state.

Every word of the 2,304-byte scheduling workspace must still be zero.
The handler registers and claims the parent and registers the child as
ready. It copies all twenty saved registers to the child slot, changing
only RSP and RAX in that copy. The parent gets the new thread ID and the
active scheduling phase is published last. There is a single CPU and the
preflight is serialized. This path does not support concurrent creation.

The first IRQ sees an already active pair, so it skips the earlier
timer's synthetic second-frame initializer. The child selects its own
tag after observing a zero return. The IRQ trace must show the inherited
flags, call arguments, caller instruction address, two distinct stack
pointers, return values and independent progress. The older disks still
exercise the earlier initializer.

## Checks

The [host fixture](../tests/fixtures/disk_init_clone_pair.c) invokes the
compiled HIA adapter and scheduler. It supplies 64 different preserved
register patterns and compares every byte of both frames and the full
workspace. It requires `-EAGAIN` after each successful creation and for
each of 288 independently occupied workspace words. It also checks 321
argument combinations returning `-EINVAL` and eleven invalid frame or
view inputs returning diagnostic 22. In all 684 rejected cases no job
may be created.


The [guest test](../tests/test_disk_init_clone_pair.py) ran five new
disks on both PC and Q35. The parent first proposes missing VM sharing
or a stack alias in two cases. Both calls return `-EINVAL` and the
parent can retry. On a separate disk the parent immediately requests
another child and receives `-EAGAIN`. Across the ten successful creations
the child wins the timed futex race six times and the PIT expires four
waits. The other 58 launches run all earlier workloads through this same
kernel. Both raw and packed replay checked 68 launches, 2,838 PIT
interrupts, 1,444 changes of owner and 2,164 altered observations.

The linked analysis reached 979 entries. The IRQ path uses at most
17,352 bytes, leaving 244,792 in the reserved stack. The scheduling
branch needs 20,264 bytes and the longer bridge branch needs 58,520
bytes, leaving 203,624. The UAPI numbers were checked against the
build host's `linux/sched.h` and `asm/unistd_64.h`.

Use the pinned toolchain and the Hepta source checkout from the
[typed adapter](disk-init-native-yield.md).

```sh
set -- python3 -IB tests/test_disk_init_clone_pair.py --hepta "$HEPTA" \
  --bootcall "$BOOTCALL" --compiler "$KERNEL_TLB"
"$@" --output validation/disk-init-clone-pair-20261226 --replay
"$@" --qemu "$QEMU" --output build/clone-pair
"$@" --output build/clone-pair --replay --pack build/clone-pair-pack
"$@" --output build/clone-pair-pack --replay
```

The separate disk-init image accepts only the fixed caller sites, two
stacks and one additional thread. It does not provide private address
spaces, a general PID allocator, process cloning, signals or SMP creation.
The default boot profile is unchanged.
