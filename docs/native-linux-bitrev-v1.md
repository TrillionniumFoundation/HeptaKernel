# Native HIA generic Linux bit reversal

`src/linux_bitrev_v1.hepta` implements four scalar exports corresponding to
`bitrev8`, `bitrev16`, `bitrev32` and `bitrev8x4` at Linux commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.

| HIA export | Input interpretation | Result |
| --- | --- | --- |
| `native_linux_bitrev8_v1` | Low 8 bits of raw u64 | Reversed byte, zero extended |
| `native_linux_bitrev16_v1` | Low 16 bits of raw u64 | Reversed halfword, zero extended |
| `native_linux_bitrev32_v1` | Low 32 bits of raw u64 | Reversed word, zero extended |
| `native_linux_bitrev8x4_v1` | Low 32 bits of raw u64 | Four reversed bytes in their original lanes |

The HIA functions exchange adjacent bit groups with fixed masks and checked
constant shifts. They use one scalar register argument, return a full u64,
have no external imports and perform no buffer access. The disjoint compiler
builds the exact source twice. Existing native admission verifies its ELF ABI,
complete linked text and every export's stack requirement under the unchanged
65,536-byte policy.

## Independent qualification

The original `include/linux/bitrev.h`, generic `__bitrev.h` and `lib/bitrev.c`
are retained byte for byte with their upstream notices. The source lock binds
their upstream Git blobs, sizes and SHA-256 values. A host-only C wrapper
compiles the generic table path and the constant-macro path separately.
Host shims provide integer types, compile-time attributes, module declarations
and the compiler's 32-bit byte-swap intrinsic for the `bitrev8x4` macro.

The independent Python oracle moves individual bits to their defined output
positions. It does not use the HIA mask-exchange algorithm or Linux's table.
The fixed campaign covers both complete 8-bit and 16-bit input domains, every
byte value in each `bitrev8x4` lane, all 64 raw input bits and their complements,
raw-u64 narrowing patterns and 2,048 deterministic full-u64 samples per export.
Each case invokes actual HIA machine code and both original-C paths.

Four separately compiled incorrect HIA modules exercise skipped pair exchange,
nonzero high return bits, skipped halfword exchange and incorrect byte-lane
reordering. The observations retain raw arguments and exact full-width returns.
Saved replay checks the complete ordered catalog, module and source identities,
stack evidence and the recorded incorrect-module detections.

```sh
make -f tools/linux_bitrev_v1.mk check-native-linux-bitrev-v1
LC_ALL=C LANG=C make -f tools/linux_bitrev_v1.mk native-linux-bitrev-v1 \
  PYTHON=/usr/bin/python3 \
  HIA_CORE_COMPILER=/absolute/path/to/core/native-compiler-rebuilt-2 \
  HIA_DISJOINT_COMPILER_DIR=/absolute/path/to/disjoint \
  BITREV_OUTPUT=/absolute/fresh/bitrev-campaign
make -f tools/linux_bitrev_v1.mk verify-native-linux-bitrev-v1 \
  PYTHON=/usr/bin/python3 BITREV_OUTPUT=/absolute/fresh/bitrev-campaign
```

This component qualifies generic scalar semantics on x86-64. Default runtime
adoption, architecture-specific bit-reversal implementations and guest caller
integration require their own evidence. Whole-Linux acceptance remains `HOLD`.
