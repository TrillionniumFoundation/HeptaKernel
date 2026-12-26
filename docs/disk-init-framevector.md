# Register and vector transport for the HIA syscall callback

Select `--framevector-compiler` in place of `--ingress-compiler` on an
observed callback build with `--boot-records`. The callback still calls
the selected usercopy, dispatch, finish and publication providers.
The ordinary callback and the previous two-word ingress remain available.

```sh
python3 -I -S -B tools/rebuild_disk_init_compilers.py \
  --root "$HEPTA_INPUT" --kernel-compiler "$KERNEL_COMPILER" \
  --output "$OUTPUT" --with-framevector
python3 -I -S -B tests/test_disk_init_entry_vectors.py --bootstrap-compiler "$DISJOINT"
python3 -I -S -B tests/test_disk_init_callback_frame.py \
  --frame-observe --framecall-compiler "$FRAME" --core-compiler "$CORE" \
  --callback-compiler "$DISJOINT" \
  --framevector-compiler "$OUTPUT/framevector/compiler-rebuilt-2"
```

## Native export

Contract 25 in `.hia.cabi` carries the three mutable views and both
scalar observations of the previous HIA source. RDI holds the frame
pointer. RSI points at the five words generated in HIA for the frame
size, user window and callback context. RDX and RCX carry the incoming
frame address and live stack address as explicit 64-bit scalars.
The compiler maps those inputs to the existing private ABI. The caller
still performs a direct call and checks the complete 64-bit result.

Argument preparation and cleanup fell from 34 bytes to 13. Removing
the two scalar pushes and the matching release reduced the live
caller depth from 240 to 224 bytes. Both the syscall and callback
bounds fell from 57,536 to 57,520 bytes, or 176,656 with reserves.

## Checks

The build binds the generated table and compiler output in both ELF
images. It proves all five table reads are reachable. The host probe
passed 515 cases with guarded, read-only tables. The three older
callback profiles passed 514, 480 and 475 cases respectively. The
table constructor passed two guarded writes and 128 extent refusals.

PC and Q35 passed 20 fresh boots. The CPU trace replayed 1,328 native
calls and two trap entries. The extra six calls cover the private HIA
callback on exit and the resume-then-exit path. QMP reads both the
read-only vector and the live argument slots left in the wrapper at
process halt. Controls rejected 11,560 mutations or invalid cases.
The prior image passed replay and 11,350 rejection checks. Full Linux
acceptance remains on hold.
