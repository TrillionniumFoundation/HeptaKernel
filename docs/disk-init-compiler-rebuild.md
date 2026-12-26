# Rebuild the two disk-init compiler profiles

The [device activation](disk-init-device-activate.md) caller uses Boot-call
contract 6. The user-copy frame uses userviews contract 4. To reproduce
both compiler binaries on x86-64 Linux, point HEPTA at a checkout of
`TrillionniumFoundation/Hepta` commit
`f33d8da316de8fdf27b504371f1a5310997ff548`, or a directory containing the
34 files listed under `hepta` in
`compatibility/disk-init-compiler-inputs.json`. Their paths and file bytes
must match. The builder only imports staged copies of the pinned inputs.
It needs Python 3.11 or later, a locked kernel-tlb compiler and a fresh
output path on an executable filesystem.

```sh
python3 -I -S -B tools/restore_disk_init_toolchain.py --output build/qualified
KERNEL=build/qualified/qualified-tools/kernel/compiler-rebuilt-2
python3 -I -S -B tools/rebuild_disk_init_compilers.py \
  --root "$HEPTA" --kernel-compiler "$KERNEL" --output build/profiles
python3 -I -S -B tools/rebuild_disk_init_compilers.py \
  --root "$HEPTA" --kernel-compiler "$KERNEL" --output build/profiles --verify
python3 -I -S -B tests/test_rebuild_disk_init_compilers.py \
  --root "$HEPTA" --kernel-compiler "$KERNEL" --output build/profiles
BOOTCALL=build/profiles/bootcall/compiler-rebuilt-2
USERVIEWS=build/profiles/userviews/compiler-rebuilt-2
```

The two profiles build concurrently. Each starts with the kernel-tlb
compiler, emits a compiler-only bridge, rebuilds that bridge and then
produces four identical target binaries in succession. Every source and
executable is checked against its profile lock. For each final compiler
the seventh native invocation compiles an original runtime102 provider.

| Profile | Retained source | Expected object |
|---|---|---|
| bootcall | `src/disk_init_paging_activate.hepta` | 093-paging-activate.o |
| userviews | `src/disk_init_usercopy_frame.hepta` | 075-usercopy-frame.o |

The output tree contains the checked stage inputs, compilers, both
reference objects and a deterministic receipt. The builder publishes it by
renaming a temporary directory only after validating the inputs again.
Verification rereads the inventory, digests, executable bits and receipt
without invoking any compilers. The controls mutate every upstream file,
the kernel producer and every output on temporary copies. They also check
missing execute permission, a symlink, an unexpected file and attempted
output reuse.

This reproduces pinned binaries for the opt-in runtime builders. Neither
this receipt nor a partial source snapshot represents a clean upstream
checkout qualification. The original full profile bootstrap and acceptance
suites remain separate.

## Optional Timer-call compiler

Add `--with-timer` to both rebuild commands and the control suite to also
produce `build/profiles/timercall/compiler-rebuilt-2`. The additional pinned
inputs are the Timer-call overlay, its contract 10 lock and
`src/disk_init_timer_activate.hepta`. The reference output must match
runtime102 object 098-timer-activate.o. This mode performs 21 native
invocations, then checks all three profiles again. Existing two-profile
outputs use the original verification command without the flag.

## Optional Anon-call compiler

Add `--with-anon` to the rebuild, verification and control commands for
`build/profiles/anoncall/compiler-rebuilt-2`. This option checks the
Anon-call overlay, its contract 5 lock and the original
`src/disk_init_anon_start.hepta` probe against archived object
085-anon-start.o. It works with or without `--with-timer`. With both
options enabled the four profiles make 28 native invocations and the
control suite checks 84 input, output and inventory changes.
