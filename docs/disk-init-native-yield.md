# Typed HIA adapter for the disk-init task pair

The experimental disk image links the typed `native_disk_init_yield_adapter`
at the existing bridge call site. Its executable adapter and scheduling bodies
are both HIA. The loader, hardware callback, process bridge and userspace
fixtures are unchanged. The prior assembly adapter stays in its earlier test
and is absent from the link input list here.

## Interface

The adapter checks the three view extents of 160, 4,096 and 122,880 bytes.
It reads the original syscall number as eight little-endian bytes from offset
112 before the normal bridge may change the return register. That bridge runs
once. Its unsigned 32-bit status is widened for the scheduling decision. The
new kernel-tlb `f27` receives the frame address, frame length, syscall number
and status as four 64-bit SysV lanes. It checks the length again before calling
the existing `f23`. The returned status narrows to the original 32-bit ABI.
The view contract assumes valid, disjoint memory from the existing caller.

The separate `yieldcall` compiler uses the original bootcall seed and the
snapcall effect parser. Only `native_disk_init_usercopy_frame` and
`native_disk_init_yield` may carry the two declared privileged signatures.
The bootcall, userviews and kernel-tlb profiles stay unchanged. The test
rebuilds the new compiler twice from its own source and pins the seed output
and both rebuilds. It also repeats the adapter and scheduler compilations,
checks seven altered imports, and links the adapter to a host-only probe.
That probe overwrites the saved number inside a stand-in bridge and checks
the outgoing status, number, pointers and extents for 35 combinations.
Twelve invalid-length cases must return 22 before any memory access or call.

## Reproduction

Run from this repository with the Hepta source checkout at
`f33d8da316de8fdf27b504371f1a5310997ff548`. The test needs the bootcall
and kernel-tlb compilers, the prior disk-init native inputs, GNU binutils,
a host C compiler and Python 3.11 or newer. Fresh captures use the same
qualified QEMU wrapper as the timed pair.

```sh
set -- python3 -IB tests/test_disk_init_native_yield.py --hepta "$HEPTA" \
  --bootcall "$BOOTCALL" --compiler "$KERNEL_TLB"
"$@" --output validation/disk-init-native-yield-20261226 --replay
"$@" --qemu "$QEMU" --output build/native-yield
"$@" --output build/native-yield --replay --pack build/native-yield-pack
"$@" --output build/native-yield-pack --replay
```

## Evidence and limits

Five disks per machine use PC and Q35. The unchanged prior observer checks
each paused QMP session, the interrupt frames, the scheduler table, process
record and final syscall frame. Ten cold boots give 288 user timer interrupts,
128 timer-driven switches, six voluntary switches, four group exits with
eight ticket retirements, two rejected yield attempts and four earlier
profile controls. All 190 altered observations fail verification.

For the pinned linked image the direct-call analysis visits 954 distinct
function entries, adds every page-sized stack probe and accounts for the
paired flags push and pop. The timer path uses at most 12,760 bytes.
From entry through the adapter the dispatch branch uses 9,112 bytes and the
existing bridge branch 57,304 bytes. These bounds include the 160-byte IRQ
or 224-byte syscall prefix. The two independent 262,144-byte stacks retain
249,384 and 204,840 bytes respectively. This analysis applies to the
specified non-nesting paths in this image.

This is a one-CPU, one-process experiment with two fixed jobs. It has no
clone operation or separate thread teardown. The default boot artifact is
unchanged and Linux-wide qualification remains open.
