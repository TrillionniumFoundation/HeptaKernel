# Pinned Linux open-name error ordering

This checkpoint corrects the bounded native HIA open owner and its real syscall
transport to match Linux 7.3.4 commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. The target captures a pathname error,
checks descriptor capacity, and consumes the captured error only after capacity
admission. Operation 13 owns that ordering; the existing operation 12 remains
byte-compatible. No failed preflight changes canonical state.

## Observed results

- 5,088 native checks and eight compiled source mutation controls passed.
- 360 operation-12 comparisons against the prior native owner preserved every
  return, reply and canonical-state byte.
- The complete six-component native-return VFS campaign passed 136 real QEMU
  runs on PC and Q35: 124 component runs and 12 return/fault controls.
- O_TRUNC issued all 89 raw Linux calls. The actual Linux 6.18.64 host matched
  86; its three full-FD-table pathname errors follow the older name-first order.
  Those three results are stored as differences, not matches. The native HIA
  target always requires the pinned FD-first order.
- All 105 source inputs from the campaign and native observer were rehashed
  against the final implementation before packaging.

The independent review checked the fixed Linux `fs/open.c` and
`include/linux/file.h`, request bounds and reserved fields, canonical-state
validation, deferred-error handling, syscall bridge argument clearing, and
absence of canonical writes during admission. The exact Linux file blob IDs
and source links are in `checkpoint.json`.

## Original evidence

`originals.tar.xz` contains 1,650 original build files, including reports,
compiled objects, ELF images, full-register observations, GDB traces, commands,
stdout/stderr, compiler identities and copied source inputs. Its contents keep
the build-relative paths used by the reports. `artifact-index.json` records
the SHA-256 and size of each original file. The native-return report is
`build/open-name-order-vfs-return-r1/report.json` inside the archive. The smaller
native and operation-12 reports are also available directly here.

The native-return report's pre-existing
`actual_original_vfs_linux_oracles_unchanged` field describes execution of
unchanged component scripts *during this campaign*. It does not assert byte
identity with the December 5 O_TRUNC oracle, which this change corrects.
The original report has been preserved without rewriting that field.

The earlier exploratory runs are not part of the qualified result. The
standalone 22-run O_TRUNC campaign repeats cases covered by the 136-run
campaign and is not counted as an additional disjoint test set.

## Reproduce

Use the exact Core, kernel-tlb and user-frame compiler identities in
`checkpoint.json` and the original reports, plus pinned QEMU 10.0.13. Run:

```sh
python -I -S -B tests/test_guest_open_otrunc_native.py "$HEPTA_COMPILER"
python -I -S -B tests/test_guest_native_vfs_return.py \
  --compiler "$HEPTA_COMPILER" \
  --kernel-compiler-dir "$HEPTA_KERNEL_COMPILER_DIR" \
  --return-compiler-dir "$HEPTA_USER_FRAME_COMPILER_DIR" \
  --qemu "$QEMU" --output build/open-name-order-vfs-return
```

The implementation remains limited to eight FDs/OFDs, two flat regular-file
names, a copied 4 KiB user page and a 64-byte pathname scan. Bootstrap, raw
syscall capture, coordination and observation still contain assembly. Full
Linux acceptance remains **HOLD**.
