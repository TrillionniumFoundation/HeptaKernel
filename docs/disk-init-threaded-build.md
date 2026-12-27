# Build a threaded disk-init image directly

The [builder](../tools/build_disk_init_threaded.py) produces a bootable
[three-thread timer image](disk-init-trio-timeout.md) and a read-only
ext2 disk with one selected `/bin/init`. It composes the HIA scheduler
and its typed syscall adapter from source before compiling each unit
once. It links one kernel. It does not build or boot the earlier
scheduler images.

## Build

Use the kernel-tlb compiler, Hepta checkout and bootcall seed from
the [native yield adapter](disk-init-native-yield.md). The output
directory must be new.

```sh
python3 -IB tools/build_disk_init_threaded.py \
  --compiler "$KERNEL_TLB" --bootcall "$BOOTCALL" --hepta "$HEPTA" \
  --program maxtrio --output build/threads
```

The first build checks three self-builds of the adapter compiler.
For subsequent builds, pass the generated compiler by itself.
Its SHA-256 identity must match the same pinned compiler.

```sh
python3 -IB tools/build_disk_init_threaded.py \
  --compiler "$KERNEL_TLB" --adapter-compiler build/threads/yieldcall-2 \
  --program leader --output build/threads-leader
```

Use `kernel` as the multiboot image and `ext2.img` as the read-only
virtio disk for the existing PC or Q35 fixture. The builder keeps
`kernel.elf` for symbol inspection, `init.elf` for the on-disk program,
the HIA sources and their native objects. `manifest.json` binds the
template archive, compiler identities and generated outputs without
recording build paths.

| Programs | Behavior |
| --- | --- |
| `triple`, `rotate`, `samepage` | Cooperative handoff and clone retry |
| `once`, `repeatedquanta`, `fullslice` | PIT-driven 4/2/1 time slices |
| `leader`, `secondworker`, `thirdworker` | Exit a group from a live member |
| `parktrio`, `comparetrio`, `wakeagain` | Wait, comparison failure and notification |
| `fasttrio`, `naptrio`, `boundarytrio`, `maxtrio` | Early notification or timer expiry |

## Verify

The [test](../tests/test_disk_init_threaded_build.py) uses the staged
build's independent pins for both HIA units, their raw and renamed
objects, the linker script, runtime assembly, both kernel formats and
all 16 user programs. It compares the two direct builds byte by byte.
It requires rejection of a missing source checkout, incorrect adapter
compiler, unsupported program name and an existing output directory.

```sh
set -- python3 -IB tests/test_disk_init_threaded_build.py \
  --compiler "$KERNEL_TLB" --bootcall "$BOOTCALL" --hepta "$HEPTA"
"$@" --captures validation/disk-init-trio-timeout-20261226 \
  --output build/direct-replay
"$@" --qemu "$QEMU" --output build/direct-boots
```

Replay checks the 32 corresponding observations in the existing
118-boot archive. The fresh command boots the directly linked kernel
on both machine types for every disk. Both modes use the earlier
QMP, register, interrupt, task-state and disagreement checks.

Both modes verified 1,682 interrupts, 920 switches and 6,322 rejected
changes to recorded observations across those same 32 cases.

The builder retains 100 native objects from the pinned runtime archive,
replaces slot 44, and assembles the original boot code and selected
user fixture. It supports the existing 16 programs, a single CPU and
the existing fixed memory layout. It does not rebuild those 100
objects from source, handle arbitrary thread binaries or change the
default boot image.
