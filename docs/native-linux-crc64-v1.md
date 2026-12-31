# Native HIA Linux CRC64

This component implements both public CRC64 functions from Linux commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. The two ordinary HIA exports use
full 64-bit state and a separate result buffer. They have no default-kernel
caller integration.

## Locked original semantics

The complete original translation unit, public header, table generator and
Makefile are retained byte for byte under
`tests/linux_reference/crc64_v1_locked/`. Their sizes, SHA-256 values and Git
blob identities are locked in
`compatibility/native-linux-crc64-v1-linux-source-lock.json`.

| Original file | Git blob |
|---|---|
| [lib/crc/crc64-main.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/crc/crc64-main.c) | `1337036010fe04b32e406ba93913589358afa182` |
| [include/linux/crc64.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/crc64.h) | `fc0c06ab1993c39bf90fac1ce6b461dc8aa82fef` |
| [lib/crc/gen_crc64table.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/crc/gen_crc64table.c) | `f2be9f62bab716bea0f445b5df78d951502e6f0a` |
| [lib/crc/Makefile](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/crc/Makefile) | `386e9c1752632015fb22357c00828774e338f555` |

The original source selects the generic implementations when
`CONFIG_CRC64_ARCH` is undefined. That is the reference configuration here.
The original generator is compiled and executed twice; its complete outputs
must equal the retained 12,512-byte generated header. Both resulting tables
are checked against their actual compiled read-only ELF bytes and alignment.
The host shims supply types, alignment and module metadata only.

`crc64_be` uses the ECMA-182 polynomial `0x42F0E1EBA9EA3693` with most
significant bits first, without initial or final inversion. `crc64_nvme` uses
the reflected polynomial `0x9A6C9329AC4BC9B5`, with full 64-bit inversion before
and after processing. Both functions return the exact original seed for an
empty buffer. The HIA implementation uses bit recurrences; the original C and
saved reader use the original generated lookup tables.

## Native ABI and ownership

| HIA export | Original function |
|---|---|
| `native_linux_crc64_be_v1` | `crc64_be` |
| `native_linux_crc64_nvme_v1` | `crc64_nvme` |

Both accept `(data:readbuf, result8:mutbuf, nbytes:u64, seed:u64)` and return a
status. The native ABI occupies six machine words: input pointer and captured
length, result pointer and captured length, byte count, seed.

Success returns zero and writes the full CRC into exactly eight bytes in little
endian order. This preserves every valid CRC value, including the unsigned
representation of `-22`. Refusal returns unsigned 64-bit `-22` and changes
neither owner. The result captured length must be exactly eight, and `nbytes`
must not exceed the full input captured length. Both checks precede every
memory access. Seeds, counts and captured lengths are not narrowed to 32 bits.
There is no arbitrary count cap.

The input and result are distinct owners. The result needs exclusive mutable
access; overlapping owners and concurrent access are outside this contract.
Byte alignment suffices. Empty input still publishes the exact seed into the
result, without loading the input. The adapter's refusal checks have no
captured-length equivalent in the original C API, so invalid C calls are
deliberately absent from the comparison schedule.

## Qualification schedule

The native harness compiles and calls the HIA exports through the existing
pinned Core/disjoint admission, sealed-object linker and full-text binding.
It compares every admitted invocation with an actual original-C return and
an independently evaluated original table recurrence.

- For each algorithm, every byte value is exercised with 135 full-width seeds:
  zero, all ones, the refusal-bit pattern, fixed mixed patterns, all 64 single
  bits and their complements. Two further complete 16-bit seed windows vary
  bits 0–15 and 48–63 while retaining fixed other bits. These schedules yield
  331,264 one-byte calls per implementation across both algorithms.
- Bulk cases cover offsets, short and long inputs through 4,096 bytes, exact
  fits, full-width empty-view metadata, oversized counts, and malformed result
  shapes including values above 32 and 63 bits. Every ordinary call checks the
  complete input owner and complete result owner immediately after HIA and C.
- Fourteen actual state streams retain independent HIA output-buffer values
  and C return values across eight chunks, including empty chunks. Each stream
  is compared with a whole-buffer call, with the result owner reused in place.
- Forked protected cases use two-page mappings. Empty/refusal inputs are
  inaccessible; refusal results are inaccessible too. Valid inputs are read
  only and end at an inaccessible following page; output ends eight bytes
  before its own inaccessible following page. Separate HIA input, C input and
  HIA output fault witnesses establish that protections really apply.
- Six actually compiled incorrect variants cover wrong polynomials, incorrect
  extent comparison, missing NVMe initial/final inversion, 32-bit seed
  truncation, and accepting an incorrectly sized result. Ten native control
  invocations must disagree with the original contract.

Loaded HIA text, original C text and both original C tables are captured before
and after execution. Saved replay checks the complete fixed schedule, whole
owners, independently retained state chains, normal returns, separate fatal
fault witnesses, source closure and every artifact identity. It executes no
CRC64 subject, C oracle, table generator or compiler. The original native
qualification reader may invoke its existing object-inspection tools.

This is finite native qualification, not exhaustive coverage of all possible
64-bit seeds or all buffers. The report's completed-return totals exclude
deliberate protection faults. A source check or an unexecuted workflow is not
reported as native success.

## Commands

Use a system Python with memfd sealing support and an output directory outside
the checkout. Existing qualified compilers are supplied explicitly and are
not restored by this target.

```sh
make -f tools/linux_crc64_v1.mk native-linux-crc64-v1 \
  PYTHON=/usr/bin/python3 \
  HIA_CORE_COMPILER=/path/to/core/native-compiler-rebuilt-2 \
  HIA_DISJOINT_COMPILER_DIR=/path/to/runtime-v1/profiles/disjoint \
  CRC64_OUTPUT=/path/outside-checkout/crc64-native

make -f tools/linux_crc64_v1.mk replay-linux-crc64-v1 \
  PYTHON=/usr/bin/python3 CRC64_OUTPUT=/path/outside-checkout/crc64-native
```

The native harness also accepts `--native-build-report` and `--reference-report`
to reuse fully verified builds. Retain those complete build directories with
the campaign. The saved reader retains the original absolute artifact paths
and does not silently relocate them. A CI job should restore the qualified
compilers, run both native and saved-reader commands, and retain all source,
build, campaign and log files in a mode-preserving archive even on failure.

Architecture acceleration, guest execution, storage-driver callers,
default-runtime adoption and full Linux acceptance remain outside this
component qualification. The default runtime and compatibility ledger are
unchanged by these files.
