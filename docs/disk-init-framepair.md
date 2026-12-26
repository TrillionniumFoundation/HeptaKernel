# Paired HIA callback result

Use `--framepair-compiler` in place of `--framevector-compiler`.
The existing `--framecall-compiler` provider selection is unchanged. This
profile requires the observed callback, its read-only argument vector
and `--boot-records`. Both stop conventions remain available.

```sh
python3 -I -S -B tools/rebuild_disk_init_compilers.py \
  --root "$HEPTA_INPUT" --kernel-compiler "$KERNEL_COMPILER" \
  --output "$OUTPUT" --with-framepair
python3 -I -S -B tests/test_disk_init_callback_frame.py --frame-observe \
  --framecall-compiler "$FRAME" --core-compiler "$CORE" \
  --callback-compiler "$DISJOINT" \
  --framepair-compiler "$OUTPUT/framepair/compiler-rebuilt-2"
```

## Return convention

The first HIA function explicitly returns two u64 values. Contract
27 in `.hia.2abi` records both result types in the low and high 32-bit
halves of the export result field. The private result area has one
16-byte slot per value. The native compiler returns the first through
RAX and the second through RDX. Only the first function may declare
this pair. Private calls to that function are rejected to protect the
single-result call areas of other functions.

A zero action returns the checked frame address through RAX. A nonzero
action returns its complete value through both registers, including
when the value itself equals the frame address. The assembly checks
the full RDX for terminal action 16 and for refusal. The architectural
return receives the checked frame directly. The observer still writes
its receipt. The previous seven-byte slot reload is gone.

## Evidence

The native host test passed 526 cases. Four previous callback profiles
passed 515, 514, 480 and 475 cases. The compiler rebuild ran 21 native
stages and checked the saved receipt. The new frame source validates
lengths and scalar roots in one block. The syscall and callback stack
bounds both fell from 57,520 to 57,504 bytes, or 176,608 with reserves.

On PC and Q35, 20 fresh boots and replay verified 1,344 native calls
and two traps. The resume path checks RAX and RDX at the return and
again immediately before the saved registers are restored. On exit
QMP checks both private result words. Controls rejected 11,825
invalid cases. The previous stop-vector guest passed replay and 11,778
rejections. Full Linux acceptance remains on hold.
