# Bootflow export with a read-only view vector

Use `--bootvector-compiler` in place of `--bootflow-compiler` on a build
with `--boot-arguments` and its usual dependencies. The two compilers
implement different public calling conventions for the same HIA body.

```sh
python3 -I -S -B tools/rebuild_disk_init_compilers.py \
  --root "$HEPTA_INPUT" --kernel-compiler "$KERNEL_COMPILER" \
  --output "$OUTPUT" --with-bootvector
python3 -I -S -B tests/test_disk_init_bootflow.py \
  --bootvector-compiler "$OUTPUT/bootvector/compiler-rebuilt-2" \
  --early-compiler "$EARLY" --image-compiler "$IMAGE" --entry-compiler "$ENTRY"
```

## Compiler and caller

Contract 24 in `.hia.oabi` retains the HIA signature with two read-only
and six mutable views. Its native export takes one pointer in RDI. This
points at 16 consecutive 64-bit words, a pointer and a byte count per
view. The bootstrap binds that array in read-only storage. The compiler
loads each word and stores it in the export frame before the private call.
The private body and all three provider relocations remain unchanged.

The initial argument setup falls from 33 to seven bytes. An explicit
direct call still targets the HIA export. The caller no longer copies
128 bytes, pops six registers or removes 80 bytes of stack arguments
after the call. The existing status check and failure branch remain.
Boot stack use fell from 18,992 to 18,912 bytes. The required capacity
including reserves fell to 60,832 bytes of the configured 65,536.

## Verification

The native compiler rebuilt through the bridge and three successor
generations. Host tests passed 36,872 cases, including guard pages on
both sides of the vector and rejection of the old calling convention.
The ordinary compiler passed its 36,869 cases.

Both linked images must have the matching metadata, each exact load and
store, a reachable direct call and zero stack argument debt. After user
entry, QMP compares the 16 words at the source and in the live private
argument area. The integrated build passed 20 fresh PC and Q35 boots,
1,322 replayed native calls, two exception entries and 11,350 rejection
checks. The previous profile passed replay and 11,305 rejection checks.
Full Linux acceptance remains on hold.
