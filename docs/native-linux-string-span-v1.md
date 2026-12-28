# Native Linux byte search, string length and character spans

`src/linux_string_span_v1.hepta` implements six closed HIA entries with actual
native execution and independent pinned Linux C comparisons. The entries
operate on stable read-only borrowed views, including aliased views, and use
byte offsets in place of C pointers.

| Entry | Result | Production calls | Required stack |
| --- | --- | ---: | ---: |
| `native_linux_memchr_v1` | First matching byte offset | 4,993 | 10,672 |
| `native_linux_strlen_v1` | First NUL offset | 619 | 10,576 |
| `native_linux_strnchr_v1` | First matching byte before count or NUL | 4,993 | 10,672 |
| `native_linux_strspn_v1` | Prefix entirely contained in the character set | 2,154 | 12,256 |
| `native_linux_strcspn_v1` | Prefix containing no character from the set | 2,154 | 12,256 |
| `native_linux_strpbrk_v1` | First source offset matching the character set | 2,154 | 12,256 |

All six entries fit the unchanged 65,536-byte stack policy. The machine-code
analyzer derives complete call paths from the actual linked ELF and applies
`3 × (body + 8) + 4096`. The six-export object has 6,878 bytes of native text,
no imports, and no external relocations. Two native subject compilations are
byte-identical; the ordinary native prelink gate admits all six ABI records.

## Byte semantics and admission

`memchr` and `strnchr` take `(root, value, count)`. Their character is the low
eight bits of the full `u64` carrier, and count retains all 64 bits. Zero count
returns not-found without reading payload, after validating the view extent.
`strlen` takes one view. The span entries take `(source, characters)`.

Search entries return `UINT64_MAX` for Linux's NULL result. A required read
outside a declared view returns the separate sign-extended `-256` admission
result. Every declared root must have extent at most `INT64_MAX` before any
payload access. The character-set entries allow source and set to refer to the
same underlying bytes.

The implementation checks each byte before loading it and returns as soon as
the answer is determined. A first match, source NUL, or span boundary can
therefore finish without reading an unused suffix. Reaching the declared end
while another byte is required produces `-256`. `strlen` must find a NUL.
`strnchr` compares the current byte with the target before testing NUL, so
searching for zero returns the terminator's offset. `memchr` continues across
zero bytes until count or a match. The character-set operations stop the set
scan at its first NUL; NUL itself is not part of a source prefix.

These rules match the earlier search/compare entries' offset, error and
short-circuit conventions. They support synchronous accessible memory;
concurrent mutation and MMIO are outside this read-only borrowed-view ABI.

## Independent execution

The final 2026-12-28 campaign records **17,067 production HIA calls** and
**15,125 independent Linux C calls**, including **297 actual aliased-view
calls**. Every complete allocation and its prefix/suffix guards is compared.
The independent Python byte-sequence model has no dependency on generated HIA
control flow. Its fixed catalog covers all byte values, character narrowing,
64-bit count values, embedded NULs, exact extents, missing terminators, empty
sets, early matched/nonmatched prefixes, every byte alignment, and buffers up
to 65,536 bytes.

The C oracle compiles the exact generic `memchr`, `strlen`, `strnchr`, `strspn`,
`strcspn`, `strpbrk`, and supporting `strchr` definitions from Linux commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. The complete source is checked against
the existing lock before extraction. Host builtin substitution is disabled,
and symbol binding keeps those calls within the extracted oracle library.
Calls requiring an out-of-view access are checked as HIA admission refusals
without executing the unbounded C function on that invalid input.

A separate process makes **830 protected-memory calls**. Its source and set
pages are genuinely read-only, with `PROT_NONE` pages immediately beyond their
logical ends. It includes aliased mappings and NULL-pointer shape refusals.
Complete mapping hashes, payloads and guards are retained and reconstructed
by saved replay.

Four separately compiled incorrect implementations execute one call each:
wrong character conversion, ignoring the `strnchr` NUL stop, inverted accepted
span membership, and a false `strpbrk` match at the source terminator. All four
are detected by their actual return values and unchanged complete roots. These
four calls remain outside the production count.

## Reproduction

From the repository root, use fresh output paths:

```sh
make -f tools/linux_string_span_v1.mk test-linux-string-span-v1-native \
  PYTHON=python3 \
  HIA_PRIMITIVES_CORE_COMPILER=/absolute/tools/profiles/core/native-compiler-rebuilt-2 \
  HIA_PRIMITIVES_DISJOINT_DIR=/absolute/tools/profiles/disjoint \
  LINUX_STRING_SPAN_NATIVE_OUTPUT=/absolute/fresh/string-span-native
make -f tools/linux_string_span_v1.mk verify-linux-string-span-v1-native \
  PYTHON=python3 LINUX_STRING_SPAN_NATIVE_OUTPUT=/absolute/fresh/string-span-native
make -f tools/linux_string_span_v1.mk test-linux-string-span-v1-replay \
  PYTHON=python3 LINUX_STRING_SPAN_NATIVE_OUTPUT=/absolute/fresh/string-span-native
```

Saved replay reconstructs all 17,067 complete observations, the protected
mapping catalog, original oracle inputs, actual mutations, and linked stack
bounds. It performs no subject compilation, loading or invocation. Twelve
replay tests check the original record and reject changes to totals, alias
counts, scope, root observations and compiled-control attribution.

These entries are available for native HIA callers. The campaign includes no
guest boots and does not select a new default image. Global Linux acceptance
remains `HOLD`; runtime caller integration retains its own evidence.
