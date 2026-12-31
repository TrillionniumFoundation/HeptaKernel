# Native HIA Linux CRC32

This component implements the three public buffer functions in Linux
`lib/crc/crc32-main.c` at commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. It has three ordinary closed HIA
exports and no default-kernel caller integration.

## Original source and exact semantics

The original translation unit, public header, polynomial header, table generator
and Makefile are retained unchanged under
`tests/linux_reference/crc32_v1_locked/`. Their byte counts, SHA-256 values and
Git blob identities are bound by
`compatibility/native-linux-crc32-v1-linux-source-lock.json`.

| Original file | Git blob |
|---|---|
| [lib/crc/crc32-main.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/crc/crc32-main.c) | `fbb90c9006e5e4aa85260ffe152722859ac85869` |
| [include/linux/crc32.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/crc32.h) | `da78b215ff2e9365188cf6318c111163c0c7af32` |
| [include/linux/crc32poly.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/crc32poly.h) | `ccab711295fab8d78f9c1dae81dc553dad9ce3a9` |
| [lib/crc/gen_crc32table.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/crc/gen_crc32table.c) | `9a7f31658e3554f386ccc2b90fb99694203469d4` |
| [lib/crc/Makefile](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/crc/Makefile) | `386e9c1752632015fb22357c00828774e338f555` |

| HIA export | Original C | Direction | Feedback polynomial |
|---|---|---|---|
| `native_linux_crc32_le_v1` | `crc32_le` | Least significant bit first | `0xEDB88320` |
| `native_linux_crc32_be_v1` | `crc32_be` | Most significant bit first | `0x04C11DB7` |
| `native_linux_crc32c_v1` | `crc32c` | Least significant bit first | `0x82F63B78` |

All three functions take the original unsigned 32-bit seed and add **no initial
or final inversion**. Callers needing inversion must perform it themselves.
Empty input returns the exact original `u32` seed. The HIA bit recurrences
preserve unsigned 32-bit wrap behavior; the original C and saved reader use
the independently generated original lookup tables.

Both the complete original C and original table generator are compiled twice.
Each generator execution must produce the retained 9,648-byte generated header,
containing three 256-entry tables. Both complete generator ELF files and both
complete reference libraries must match byte for byte. Every compiled table
is checked in the actual read-only ELF section, including cacheline alignment.
All compiler dependencies and the original bytes used by the compiler are saved.

`CONFIG_CRC32_ARCH` remains undefined. The original generator's relative
`include/generated/autoconf.h` dependency is supplied by an explicitly labelled
host-generated generic configuration. Its source identity, destination identity
and actual compiler dependency are retained. That configuration is not an
upstream tracked file. Host shims otherwise provide types, alignment and module
metadata; none implements CRC arithmetic. The complete public header is retained
but its Ethernet macros are not expanded by this three-function reference.

## Native ABI and refusal boundary

Each export accepts `(data:readbuf, nbytes:u64, raw_seed:u64)` and returns `u64`.
The native ABI occupies four machine words: pointer, captured length, count and
raw seed. The complete raw seed is narrowed to its low 32 bits. Input byte count
and captured view length retain all 64 bits and have no arbitrary policy cap.

Success returns a zero-extended CRC in `[0, 2^32 - 1]`. A count exceeding the
captured length returns unsigned 64-bit `-22`, outside that success domain,
before any memory access. Thus a valid CRC whose low bits equal `-22` remains
distinguishable from refusal. The complete input owner remains unchanged.
Byte alignment suffices. A zero count returns the normalized seed without
reading memory, including when the supplied pointer is inaccessible.

The original C has no separate captured-length argument. Invalid metadata
therefore tests only the HIA refusal contract and is never forwarded as an
out-of-bounds original-C call.

## Native and saved-reader schedule

The harness uses the existing pinned Core/disjoint compiler admission, sealed
object linker, full-text identity and original stack policy. It compares every
admitted ordinary call with both an actual original-C return and an original
table-based result. Its fixed schedule includes:

- Every byte value with 135 full-width raw seed carriers for each algorithm:
  zero, all ones, fixed mixed patterns, all 64 single bits and their complements.
  Two further complete 16-bit windows per algorithm vary the low and high halves
  of the original `u32` seed while retaining nonzero upper carrier bits. This
  gives 496,896 one-byte calls per implementation across the three algorithms.
- Offsets, exact extents and prefixes through 4,096 bytes; all 135 seed carriers
  with zero counts and captured lengths reaching `u64` maximum; counts exceeding
  their view lengths by ordinary, 32-bit and 63-bit boundaries.
- Twenty-one streams, each passing actual prior HIA and C returns independently
  across eight chunks, including empty chunks, followed by a whole-buffer call.
- Complete owner comparisons immediately after each HIA and C call. Forked
  tests use inaccessible empty/refused inputs and read-only valid buffers ending
  exactly before an inaccessible following page. Separate HIA and C fault
  witnesses establish that protections actually apply.
- Five actually compiled incorrect variants: wrong polynomials, incorrect
  extent comparison, 16-bit seed truncation, unwanted initial/final inversion,
  and wrong byte alignment. Each variant is called through all three exports.

The native campaign captures complete loaded HIA text, C text and all three
compiled C tables before and after execution. Saved replay validates every
scheduled observation, complete owner, retained state chain, protected return
and fault, negative control, source binding and artifact identity. It executes
no native subject, original C, generator or compiler; the existing qualification
reader may invoke object-inspection tools.

This is finite qualification, not exhaustive enumeration of all 32-bit states
or arbitrary buffers. Deliberate protection faults are counted separately from
completed returns. Source checks and workflow definitions alone do not establish
native functional success.

## Commands and scope

Use a system Python with memfd sealing and an output outside the checkout:

```sh
make -f tools/linux_crc32_v1.mk native-linux-crc32-v1 \
  PYTHON=/usr/bin/python3 \
  HIA_CORE_COMPILER=/path/to/core/native-compiler-rebuilt-2 \
  HIA_DISJOINT_COMPILER_DIR=/path/to/runtime-v1/profiles/disjoint \
  CRC32_OUTPUT=/path/outside-checkout/crc32-native

make -f tools/linux_crc32_v1.mk replay-linux-crc32-v1 \
  PYTHON=/usr/bin/python3 CRC32_OUTPUT=/path/outside-checkout/crc32-native
```

The harness accepts `--native-build-report` and `--reference-report` to reuse
fully verified builds. Retain their complete directories with the campaign.
Reports keep their original absolute paths; saved replay does not silently
relocate artifacts or substitute a compiler. CI should retain complete outputs
and executable modes on success and failure.

Ethernet helper macros, runtime optimization detection, architecture-specific
acceleration, actual kernel callers, guest execution and default-runtime adoption
remain outside this component's qualification. The shared compatibility ledger
is unchanged, and full Linux acceptance remains **HOLD**.
