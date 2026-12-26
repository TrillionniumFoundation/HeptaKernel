# Anonymous ELF UAPI integer field values

Scope is deliberately restricted to supplied unsigned fixed-width values, not to an ELF file, parser, loader, linker, relocation application, dispatch, or kernel operation.

The fixed Linux revision is `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. The whole original public header `include/uapi/linux/elf.h` has Git blob `ee30dcd80901fc1fca274339466caf9dcf9f3b85`. The test verifies the whole header identity, extracts the ten named macro definitions verbatim, and confirms that the original does not define the ST_INFO/R_INFO packing macros. No packing or execution behavior is inferred.

The three unique native HIA exports accept exact-length little-endian fixture buffers and write:
- `native_linux_elf_st_macro_values_v1`: one unsigned byte, two output bytes (binding then type). The four ELF32/ELF64 bind/type macro aliases are one shared contract, not four extra HIA exports.
- `native_linux_elf_r32_macro_values_v1`: four unsigned input bytes, two output u32 fields (symbol then type).
- `native_linux_elf_r64_macro_values_v1`: eight unsigned input bytes, two output u32 fields (symbol then type). The field values inferred from the unsigned C expressions fit u32.

All other buffer lengths return -EINVAL with no writes. Signed operands, differently typed expressions, arbitrary-sized integers, object data, and any runtime semantics are outside this contract.

In each two-provider cold stage, original-macro LP64 C and actual i386 C under the pinned user-mode emulator were independently compiled O0/O2, tested on all 256 unsigned byte values and 1,127/1,191 distinct uint32/uint64 operands, plus one deliberately wrong expected result per C ABI. HIA output matched the independent integer-divmod model, 36 length guards passed, and four separately compiled wrong-field/selector mutants failed the intended witness. The final two independently built stages produced byte-identical receipts. Wrong original-header, native-compiler and emulator identities were each separately rejected before executing a fixture. Physical target HIA remains unverified: the native HIA object is an ordinary x64 numerical implementation.

Replay with the fixed original public header available from the Linux object tree:
```
python3 -B tests/test_linux_elf_macro_values_v1_native.py \
  --header /path/to/pinned/linux/include/uapi/linux/elf.h \
  --build /path/to/new/empty/replay \
  --compiler /path/to/pinned/disjoint/compiler \
  --qemu-i386 /path/to/pinned/qemu-i386
```

See `compatibility/linux-elf-macro-values-v1-source-lock.json` and `compatibility/linux-elf-macro-values-v1-local-receipt.json`. The source lock includes the whole original header identity, exact macro-line fragment identity, generator/test/source identities, and actual tool identities. No change to default dispatch or live integration is made. This independent unit is not yet a successor to the fixed 170-export historical aggregate.
