# Fixed views at the shared HIA stop entry

Use `--stopvector-compiler` in place of `--faultcall-compiler` with
both `--bootvector-compiler` and `--framevector-compiler`. Retain the
original fault and stop compilers. The new export replaces object 91.
No host table generator enters the guest. Earlier profiles retain
their original calling conventions.

```sh
python3 -I -S -B tools/rebuild_disk_init_compilers.py \
  --root "$HEPTA_INPUT" --kernel-compiler "$KERNEL_COMPILER" \
  --output "$OUTPUT" --with-stopvector
python3 -I -S -B tests/test_disk_init_entry_vectors.py \
  --bootstrap-compiler "$DISJOINT" --stop
python3 -I -S -B tests/test_disk_init_faultcall.py \
  --stopvector-compiler "$OUTPUT/stopvector/compiler-rebuilt-2"
```

## Calling convention and stack

Contract 26 in `.hia.habi` takes the four words of two views from
a read-only table at RDI. The HIA generator emits the runtime
address and 512-byte extent followed by the stop receipt address
and 16-byte extent. RSI carries the full diagnostic. RDX carries
the return tag, ordinary fatal tag or address of the normalized
exception frame. Both nested calls retain their original providers.

The boot, callback and exception proofs check aligned boundaries
with 0, 224 and 208 bytes live respectively. The shared path can
call directly with no R12 save, realignment or restoration. The
range from the argument site to the halt loop shrank from 46 to
18 bytes, including the direct call. The exception maximum fell
from 4,016 to 4,000 bytes, or 16,096 with reserves. Boot remains at
18,912 bytes and both syscall paths remain at 57,520 bytes.

## Validation

The host suite passed 15,379 cases and the older convention passed
15,376 cases. Each table constructor passed two guarded writes and
128 extent refusals. Both ELF images bind the generated words and
the relocated export. The CPU trace checks the new private entry
and return around the original fault capture and stop reporter.

PC and Q35 passed 20 fresh boots. Replay checked 1,344 native calls
and two trap entries. QMP checked the four table words in guest
memory. Controls rejected 11,778 invalid cases, including changes
to every byte in the public wrapper, argument transport, table and
halt loop. The previous frame-vector image passed replay and 11,560
rejection checks. Full Linux acceptance remains on hold.
