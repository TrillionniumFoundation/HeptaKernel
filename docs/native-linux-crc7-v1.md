# Native HIA Linux CRC7

This component implements the exact `crc7_be` update semantics from Linux
commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. It is an ordinary, closed HIA
component with two exports. It has no default-kernel caller integration.

## Original source and representation

The unmodified upstream files are retained under
`tests/linux_reference/crc7_v1_locked/` and bound by byte count, SHA-256 and Git
blob identity in `compatibility/native-linux-crc7-v1-linux-source-lock.json`.

- `lib/crc/crc7.c`: Git blob `46b95d7ac6ce0a3ce85392f4793393d29dde2c98`.
- `include/linux/crc7.h`: Git blob `61d34749e437ddebb819278409569ba736999270`.
- Upstream repository: <https://github.com/gregkh/linux>.

Linux keeps the CRC7 value left-aligned in an eight-bit byte. Each nonempty
update uses `crc7_be_syndrome_table[crc ^ byte]`. The polynomial is
`x^7 + x^3 + 1`; the HIA bit recurrence uses its left-aligned feedback value
`0x12`. The author checks all 256 original table entries against that recurrence.

An empty buffer returns the complete input `u8` seed. This includes odd seeds:
clearing the low bit before processing would change Linux behavior. A nonempty
update produces a value whose low bit is zero. There is no final right shift,
initial XOR or final XOR added by this adapter.

| HIA export | Arguments | Meaning |
|---|---|---|
| `native_linux_crc7_be_v1` | `readbuf data, u64 nbytes, u64 raw_crc` | Original bulk update over the requested prefix |
| `native_linux_crc7_be_byte_v1` | `u64 raw_crc, u64 raw_byte` | Original bulk function applied to one narrowed byte |

Seeds and scalar input bytes are narrowed to their low eight bits. The bulk
adapter preserves the full 64-bit count and captured view length. It returns
unsigned 64-bit `-22` when `nbytes` exceeds the view length, before accessing
memory. This extent check is an adapter contract; original Linux C has no
separate captured-length argument. Invalid extents are therefore tested only
against the HIA refusal contract, without making an out-of-bounds C call.

## Native and original-C evidence

`tools/author_linux_crc7_v1.py` deterministically authors the HIA source and ABI.
`tests/linux_crc7_v1_reference.py` compiles the complete unchanged Linux C file
twice through four small host ABI/type/module-metadata adapter files. It retains
the compiler commands, all compiler dependencies and their original bytes,
requires identical complete shared libraries, and checks the original 256-byte
table in the compiled read-only section. No host shim implements CRC logic.

The native campaign uses the existing pinned Core/disjoint compiler admission,
sealed-object linker and full-text binding. Its required schedule includes:

- Every one of the 65,536 original seed/byte pairs through both the HIA scalar
  and one-byte buffer exports, with actual original-C calls for both forms.
- Full-width scalar narrowing cases; all 256 seeds with zero lengths; offsets,
  exact-fit inputs, oversized counts and full-width empty-view metadata.
- Complete owner and guard comparisons immediately after HIA and C calls.
- Four actual retained-state streams, including empty chunks, independently
  passed onward through HIA and C, followed by whole-buffer comparisons.
- Forked `PROT_NONE` zero-length/refusal cases, read-only valid inputs, and
  separate genuine HIA/C protection-fault witnesses.
- Compiled incorrect-polynomial, incorrect-extent, cleared-low-bit-seed and
  right-aligned-result controls.

Loaded HIA text, C text and the original C table are captured before and after
execution. Saved replay validates the exact complete schedule, all saved owners,
the retained state chains, protected cases, unique control inventory, and the
complete artifact identities. It executes no CRC7 subject or original-C call.

## Commands

Use a system Python with memfd sealing support and an output outside the source
checkout. Existing qualified compilers are supplied explicitly; they are not
rebuilt by this target.

```sh
make -f tools/linux_crc7_v1.mk native-linux-crc7-v1 \
  PYTHON=/usr/bin/python3 \
  HIA_CORE_COMPILER=/path/to/core/native-compiler-rebuilt-2 \
  HIA_DISJOINT_COMPILER_DIR=/path/to/runtime-v1/profiles/disjoint \
  CRC7_OUTPUT=/path/outside-checkout/crc7-native

make -f tools/linux_crc7_v1.mk replay-linux-crc7-v1 \
  PYTHON=/usr/bin/python3 CRC7_OUTPUT=/path/outside-checkout/crc7-native
```

`--native-build-report` and `--reference-report` allow the harness to reuse
already validated builds. When using those options, retain those complete build
directories with the campaign. Reports preserve their original absolute paths;
the saved reader does not silently relocate them.

This qualification covers ordinary x86-64 native calls and the bounded adapter
contract. It establishes neither MMC/SD driver integration nor a guest boot,
other-architecture support, default-runtime adoption or full Linux acceptance.
