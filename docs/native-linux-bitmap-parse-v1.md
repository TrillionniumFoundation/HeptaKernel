# Bounded native Linux bitmap parser

This additive component provides `native_linux_bitmap_parse64_v1`, a bounded HIA translation of the pinned Linux hexadecimal bitmap parser. It preserves the original parser's state after success and after parse errors. The source reuses byte-exact HIA definitions of `native_linux_hex_to_bin_v1` and `native_linux_bitmap_clear64_v1`; their parent modules remain unchanged.

This document defines the qualification procedure. A model test, source check or generated source is not native qualification. Completed build, execution and replay receipts belong in a separate validation directory so that the source-bound documentation remains immutable during a campaign. Default runtime adoption, guest execution and whole-Linux replacement remain outside this component. Full Linux acceptance is **HOLD**.

## ABI and admission

The exported HIA signature is:

```text
native_linux_bitmap_parse64_v1(text: readbuf, bitmap: mutbuf,
                              raw_buflen: u64, raw_nmaskbits: u64) -> u64
```

The disjoint native ABI has six physical words: text address, text extent, bitmap address, bitmap extent, raw buffer length and raw mask-bit count. The return is zero, unsigned-64 encoding of `-EINVAL` (`-22`), or unsigned-64 encoding of `-EOVERFLOW` (`-75`). Input and output must be distinct owned roots. HIA allows byte-aligned views.

Both scalar inputs are normalized to their low 32 bits. The bounded profile accepts mask-bit counts from 0 through 32,768 and bitmap extents up to 4,096 bytes. It requires every complete original 64-bit word implied by the normalized bit count: `ceil(nmaskbits / 64) * 8` bytes. The text extent must be at most `INT64_MAX`.

Before any bitmap write, the source scan requires either the first normalized `buflen` bytes to lie in the text view or an earlier NUL/newline within the view. Metadata and source-capture refusals return `-EINVAL` and preserve all input/output bytes. These bounded refusals are separate from errors produced by an admitted original parser call.

## Original parsing behavior

The source is pinned to Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. The ABI and author retain the exact source identities. The parser scans forward to its first NUL or newline, then parses right-to-left in chunks of at most eight hexadecimal digits. Each parsed chunk writes one little-endian u32, beginning at the lowest bitmap chunk.

Commas and original Linux whitespace are separators, including byte `0xA0`. A newline terminates the initial source scan. Repeated, leading and trailing separators are accepted. The original ninth-character rule is retained: after eight hex digits, a preceding nonseparator hexadecimal character causes overflow, while a preceding nonhexadecimal byte is consumed without being rejected at that step. Earlier invalid bytes are still parsed and rejected.

| Input and bit count | Result and state |
| --- | --- |
| `2,1`, 64 bits | Success; low u32 is 1 and next u32 is 2 |
| `1`, 64 bits | Success; low u32 is 1 and the remaining requested high bits are cleared |
| `g,1`, 64 bits | `-EINVAL`; the low u32 already written as 1 remains written |
| `1,2,3`, 64 bits | `-EOVERFLOW`; the low chunks already written as 3 and 2 remain written |
| `f`, 1 bit | `-EOVERFLOW` after writing the full low u32 as 15 |
| `g12345678`, 32 bits | Success under the original consumed-ninth-byte rule |
| Empty input, 65 bits | Success; only the requested 65 bits are cleared |

Successful short input clears the range from the first unparsed 32-bit chunk to `nmaskbits`, preserving higher padding bits. If all required chunks were parsed, the original high-bit overflow check runs after the last u32 store. Refusal-before-write and admitted-partial-error behavior must therefore be tested separately.

## Original C reference

`tests/linux_bitmap_parse_v1_reference.py` provides `build`, file-only `verify`, `source_paths` and `c_signatures`. Its source lock binds the original parser, original dependencies and explicit little-endian LP64 host bridge. The reference exports `oracle_bitmap_parse`, which invokes the unchanged original C entry.

| Argument/result | Original C type | Recorded transport |
| --- | --- | --- |
| Text | `const char *` | A real pointer with at least one preceding byte in the same owner |
| Buffer length | `unsigned int` | Explicit low-32-bit value passed through `ctypes.c_uint32` |
| Bitmap | `unsigned long *` | Eight-byte aligned pointer into a separate complete owner |
| Mask-bit count | `int` | Explicit signed-32-bit conversion; actual calls require the admitted nonnegative range |
| Return | `int` | Actual signed-32-bit value, explicitly widened to the HIA unsigned-64 result domain |

The original parser forms `start - 1`, including for empty input or zero count. Every C text allocation therefore contains an explicit preceding byte; even a zero-count call uses a real non-null input pointer. Original C is called for admitted parse errors and its partial writes are observed. It is skipped for HIA metadata/source refusals and for all synthetic both-null cases.

The C source keeps the original aliasing and signed arithmetic configuration through `-fno-strict-aliasing` and `-fno-strict-overflow`. The reference build retains its exact generated translation unit, original regions, compiler/dependency identities and ELF checks. Two C compilations are required to produce identical files and complete text. No handwritten parser replaces the original C semantics.

## Native memory transport

The harness reuses the unchanged qualified sealed-library loader, allocation helper, original prelink/gate and stack analyzer. Both complete HIA roots and both complete C roots are retained around every call. All four backing spans must be mutually disjoint. Read-only text views do not authorize output aliasing.

The C text owner has one explicit inner prefix byte. Its bitmap owner has seven reserved alignment bytes, split into a recorded zero-to-seven-byte prefix and the remaining suffix so that the effective bitmap view is aligned. Unaligned HIA calls use explicitly labeled aligned C projections. The complete prefix, padding, enclosing canaries and unused root bytes are checked before and after each call.

Protected cases run in a separate child with read-only text mappings, writable bitmap mappings and surrounding `PROT_NONE` pages. HIA logical roots end at the upper guard. The C text logical root also ends there; the C bitmap's complete padded owner ends there, while its logical root may have accessible suffix padding. The report counts the actual C logical bitmap ends that meet the guard. Padded projections are not reported as identical guard placement.

The synthetic raw cases pass both addresses as zero. Only proven metadata-refusal or no-load/no-store paths are generated. Their full-width declared lengths are argument probes, not resident arrays. They allocate no fake backing bytes and never enter original C.

## Campaign, retained state and wrong implementations

The current catalog includes 6,163 ordinary cases, 103 protected allocated cases, 500 both-null metadata cases, a ten-call retained sequence and six deliberate incorrect witnesses. Plan counts are derived again from the frozen catalog before execution; these prospective counts do not assert a completed native run.

The ordinary catalog covers all 256 input-byte values in five positions and three bit capacities, delimiters and termination, every bit position in selected top chunks, complete-word and source boundaries, offsets, high carrier bits, maximum 4,096-byte output owners and 32,768-bit masks. Maximum resident masks and long token strings are actually allocated. Synthetic metadata cases remain separately labeled.

The retained sequence keeps the same physical HIA and C roots across success, partial parse errors, source and destination refusals, caller input changes and later clears. Replay checks complete previous-after plus declared caller-byte assignments equals next-before on both sides, including calls where C was skipped. Allocation generations, addresses, padding and enclosing bytes remain fixed.

Seven subject modules are built: the correct source and six wrong variants. The wrong variants omit nonbreaking whitespace, reject the consumed ninth nonhex byte, overwrite the first chunk, ignore final high bits, retain unnormalized mask-bit counts, or skip the tail clear. Each has an actual safe native witness with an independently specified wrong return/state. The complete exported call graph of every module must pass the unchanged 65,536-byte stack policy.

The native journal records every planned case, full argument list, actual return, complete roots, pointer geometry, library/text binding and exact FFI attempt/return events. C and HIA have distinct actual argument shapes. Negative C return values are never read as unsigned machine-register contents.

## Audited saved replay

Saved verification reconstructs the exact frozen plan and checks every byte, argument, allocation generation, event and retained transition. Both part reports must bind the same campaign build and C reference, and all paths must be the expected campaign-local paths. Saved-record controls change returns, sign extension, partial-error writes, source/output bytes, prefixes, padding, alignment, normalized and full-width arguments, root disjointness, C eligibility, sealed text and retained state. They are separate from compiled wrong subjects.

The unchanged replay audit permits only the original full-text static decoder. Seven libraries are checked three times across the campaign and two parts, requiring exactly 21 admitted static decoder processes. Replay must have zero rejected attempts, a completed/inactive guard and zero new subject calls, original-C calls, target library loads, compilers or guests. Entry guards run before live memory inspection. The original-C saved verifier remains file-only.

## Commands and retained evidence

Use fresh output directories and the original qualified compiler paths:

```sh
/usr/bin/python3 -I -S -B tools/author_linux_bitmap_parse_v1.py
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_parse_v1_cases.py
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_parse_v1_reference.py
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_parse_v1_native.py --build --core-compiler CORE --disjoint-compiler-dir DISJOINT --output BUILD
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_parse_v1_native.py --run BUILD/report.json --output NATIVE
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_parse_v1_native.py --replay NATIVE/report.json --output REPLAY
```

The workflow `.github/workflows/native-linux-bitmap-parse-v1.yml` restores the pinned compiler capsule, checks source/model/reference inputs, builds all variants, executes native/protected cases, performs audited replay and uploads complete success or failure outputs. No source/helper bytes may change after qualification begins without a fresh build and campaign.

A completed evidence bundle must retain every bound source, all builds, original tool restoration and capsule identities, exact C reference/dependencies, actual call observations, child process receipts, saved audit and full member mode/byte readback. Host runtime and external tool paths must remain explicit. Retention alone does not demonstrate fresh-location restoration. This component does not establish native access-order equivalence, output alias support, default integration or whole-kernel completion.
