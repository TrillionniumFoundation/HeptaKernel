# Building disk-init admission gates in HIA

The native gate linker emits the ELF64 shared library for the locked 24-object
and 32-object HIA view admission profiles. The core compiler still consumes
the existing HIA gate source. Both profiles export `f0` and carry a single
150,807-byte text body. Their output lengths are 256 and 320 bytes respectively.
Both use the original 65,536-byte workspace.

The disjoint compiler builds `src/disk_init_gate_link.hepta` as a static host
program. It reads the relocatable gate directly, checks section and symbol
geometry and writes a shared object with an ELF hash table and dynamic entry.
The caller compiles and links twice with an empty search path. It verifies
the pinned compiler and gate against the profile lock and checks the memory
of the loaded function against the entire original text body.

## Replay

Set the compiler and directory variables to absolute paths. Use a saved
disk-init image directory with its original gate bundles and observations.

```sh
PATH="" "$PYTHON" -ISB tests/test_disk_init_gate_link.py \
  --image "$IMAGE" --core-compiler "$CORE" --disjoint-compiler "$DISJOINT"
```

The 125-provider kernel-link run had nine admissions across the two
profiles. The test reproduced all 592,192 bytes of results and workspace.
It exercises the existing gate functions with their own profile sizes.
The compiler locks, admission input format, object order, and kernel
executable layout are unchanged.

## Integration

The disk-init builder passes the native implementation to each provider
group when `--kernel-link` is enabled. Other callers retain the existing
admission implementation. The native path uses the same sealed snapshots,
profile selection, ABI checks and complete linked-code observer. It records
the executable and each compiled gate, input bundle, result and workspace.
Matrix and guest replay check those files against the build receipt.

The integrated image keeps both kernel ELF files and the complete host
provider library byte-for-byte identical to the preceding kernel-link
build. The separate host links for the nine provider groups and the
compatibility library still use the system linker in this build.
