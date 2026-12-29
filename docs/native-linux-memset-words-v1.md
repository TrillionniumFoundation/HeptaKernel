# Native HIA Linux 16-, 32- and 64-bit word fills

`src/linux_memset_words_v1.hepta` implements generic Linux `memset16`,
`memset32` and `memset64` over an exclusive mutable byte view. The object has
5,689 text bytes, three exports, no imports and no external relocations.
Two original disjoint-view compiler invocations produce identical objects;
the original native prelink gate admits the three records.

| Entry | Ordinary calls | Complete required stack |
| --- | ---: | ---: |
| `native_linux_memset16_v1` | 1,073 | 8,416 bytes |
| `native_linux_memset32_v1` | 1,909 | 8,992 bytes |
| `native_linux_memset64_v1` | 3,477 | 10,144 bytes |

All entries retain the 65,536-byte budget and original
`3 × (body + 8) + 4096` policy. Stack bounds come from linked machine code.

## Element count and memory semantics

The ABI is `(root:mutbuf, byte_offset:u64, value:u64, element_count:u64)`.
Each operation stores the low 16, 32 or 64 value bits in little-endian order.
Count retains all 64 bits and denotes elements. Zero indicates success,
representing the original C destination-pointer result.

Before storing, HIA checks `extent <= INT64_MAX`, `offset <= extent`, and
`count <= (extent - offset) >> log2(element_bytes)`. This avoids byte-count
multiplication overflow and count truncation. Refusal returns sign-extended
`-256` and preserves the complete view. A zero count touches no payload
after shape/offset admission, including an offset at the view end. Byte-aligned
offsets are supported. Stores are ordinary and non-atomic; the contract
requires exclusive mutable memory and excludes MMIO or concurrent writers.

## Actual execution

The selected recovered-r1 campaign passes **6,459 ordinary HIA calls**, **4,369 pinned
Linux C comparisons**, and **503 separate protected-memory/shape calls**.
The C oracle checks the locked `lib/string.c` identity and extracts the exact
three definitions, with builtin substitution disabled and naturally aligned
typed destinations. Every oracle return and complete allocation is saved;
every HIA destination and both guard regions are compared independently.

Cases cover every byte value in each word lane, width conversion, all byte
alignments, exact capacity, zero counts, invalid offsets, full-width counts
at `2^32`, `2^63` and `UINT64_MAX`, and payloads through 65,536 bytes.
The protected child uses real `PROT_NONE` boundaries and NULL-backed shape
refusals; complete accessible-mapping observations are retained.

Four separately compiled incorrect implementations change byte order, word
stride, destination offset or exact-capacity acceptance. Their four calls
produce the independently predicted incorrect return and complete destination.
They are detected and counted separately from production calls.

Saved replay reconstructs all ordinary, C-oracle and protected observations
without loading or invoking the subject. Thirteen controls pass, including
changed subject/oracle bytes with freshly recomputed journal identities and
changed incorrect-implementation output. Earlier temporary attempts were lost during an executor reset; the selected
recovery campaign is retained in the [evidence capsule](../validation/native-linux-memset-words-v1-20261228/README.md).

## Reproduction

Use a fresh output directory and the existing qualified compiler pair:

```sh
make test-linux-memset-words-v1-native \
  HIA_PRIMITIVES_CORE_COMPILER=/absolute/tools/profiles/core/native-compiler-rebuilt-2 \
  HIA_PRIMITIVES_DISJOINT_DIR=/absolute/tools/profiles/disjoint \
  LINUX_MEMSET_WORDS_NATIVE_OUTPUT=/absolute/fresh/word-fills
make verify-linux-memset-words-v1-native test-linux-memset-words-v1-replay \
  LINUX_MEMSET_WORDS_NATIVE_OUTPUT=/absolute/fresh/word-fills
```

The dedicated GitHub workflow restores the original compiler pair and runs
the same campaigns. These entries are available for ordinary HIA callers.
Default-kernel caller adoption is a separate integration step; whole-Linux
acceptance remains `HOLD`.
