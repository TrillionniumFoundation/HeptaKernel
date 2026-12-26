# HIA delivery of the syscall frame

The optional `--framecall-compiler` adds a single HIA caller around
the selected user-copy provider and the callback exit coordinator.
It requires `--callback-compiler` and `--core-compiler`. Omitting it
retains the previous transport. Launch and fault capture remain
independently selectable.

```sh
python3 -I -S -B tools/rebuild_disk_init_compilers.py \
  --root "$HEPTA" --kernel-compiler "$KERNEL_TLB" --output build/callers \
  --with-timer --with-anon --with-loader --with-snapcall --with-launchcall --with-framecall
frame=build/callers/framecall/compiler-rebuilt-2
python3 -I -S -B tests/test_disk_init_callback_frame.py \
  --framecall-compiler "$frame" --callback-compiler "$DISJOINT" --core-compiler "$CORE"
python3 -I -S -B tools/build_disk_init_boot_observe.py --output build/frame \
  --compiler "$KERNEL_TLB" --framecall-compiler "$frame" \
  --callback-compiler "$DISJOINT" --core-compiler "$CORE"
```

## Contract and stack

Frame-call contract 14 uses `.hia.fabi` with magic `HIAFRW01`. It permits
one privileged import, the existing user-copy bridge with three writable
views and a 32-bit result. The builder checks the declared signature of
both providers, the selected object 075 digest, both call relocations and
the resulting loaded bytes in each ELF. The callback exit import is
ordinary. The prior callback exit admission remains unchanged.

The adapter receives the live 160-byte syscall frame, the 4,096-byte
user window and a 126,864-byte workspace. Before user copy it checks all
lengths and the observed frame and stack addresses. It lends the last
122,880 workspace bytes to user copy. Once this loan ends, the caller
passes the zero-extended bridge result, a read-only frame and the first
83,296 workspace bytes to callback exit. The outer guard checks the full
64-bit action on return. The callback stack proof includes 1,408 additional
bytes for both active caller frames across the user-copy call.

## Verification

The pinned rebuild completed 56 native runs and passed offline verification.
The 475 host checks replace only privileged user copy. They compare results
and whole buffers against the original dispatch, finish and publication
chain and exercise all single-bit changes to the three sizes and two
observations. Five malformed privileged imports must fail compilation.

The combined profile with the archived bridge and user-copy implementations
has 114 native objects, 154 external calls and 12 assembly calls. The measured
bounds are 20,176 bytes for boot, 4,000 for fault handling and 57,600 for
both syscall and callback. This requires 176,896 of the reserved 262,144
syscall stack bytes under the existing margin rule.

PC and Q35 passed 20 fresh boots, replay of 526 calls and 841 negative
checks. The traces cover the bridge arguments and return, the normal
`getpid` result and subsequent exit publication. The previous callback
profile also passed its 514-call replay. This covers the qualified
single-process guest only. Full Linux acceptance remains on hold.
