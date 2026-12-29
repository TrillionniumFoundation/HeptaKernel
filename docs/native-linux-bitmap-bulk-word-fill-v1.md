# Bounded Linux bitmap operations using HIA word-fill providers

`src/linux_bitmap_bulk_word_fill_v1.hepta` integrates the qualified
`native_linux_memset32_v1` and `native_linux_memset64_v1` providers into the four
32/64-bit bitmap zero/fill entries. The resulting ordinary native library has
two separately compiled HIA objects and four direct cross-object calls. The
32/64-bit copy functions remain byte-identical to the frozen original owner in
`src/linux_bitmap_bulk_v1.hepta`.

The original owner and `src/linux_memset_words_v1.hepta` remain unchanged. The
new owner preserves all six original exported names and parameter conventions.
The complete provider object is retained, including its unused memset16 export.

## Behavior preserved

| Property | Contract |
| --- | --- |
| Numeric bitmap word profiles | 32 bits and 64 bits |
| `raw_nbits` | Full `u64` carrier, narrowed to unsigned-int low 32 bits |
| Destination and copy-source admission | Each complete root must be at most 4096 bytes |
| Nonzero bit count | At most 32768 bits |
| Required destination extent | `ceil(nbits / word_bits) * (word_bits / 8)` |
| Final partial word | The complete final word is written; tail bits are not masked |
| Zero bit count | Shape checks first; then success without payload access or a provider call |
| Success | Raw `u64` zero |
| Refusal | Raw `u64(-22)` and unchanged complete roots |
| Copy | Distinct resident source/destination roots; read-only source |
| Word-fill delegation | Whole admitted root, byte offset zero, zero/all-ones value, rounded **element** count |
| Host byte order and alignment | Little endian; byte-aligned HIA destinations supported |

The retained bitmap admission proves that each delegated word-fill request is
valid under the provider's wider bounds. Therefore provider `-256` is
unreachable for the selected production graph. The bitmap owner continues to
return its original `-22` on invalid bitmap requests. The author checks exact
original/provider source hashes and preserves both copy bodies byte for byte.

## Native build and binding

`tests/linux_bitmap_bulk_word_fill_v1_build.py` invokes the qualified disjoint
compiler twice for each object with an empty `PATH`. Both real compiler outputs,
source snapshots, complete objects, ABI records, and diagnostics are retained.
Python does not generate the subject implementation or its machine code.

The locked native 24-object prelink gate admits the two-object bundle before
linking. Its result must contain two objects, eleven ABI records, four
relocations, and provider-before-caller order `[1, 0]`. Linux sealed memfds hold
exactly the admitted bytes through the real `ld` link.

The verifier reconstructs every call displacement from the original objects and
checks every byte of the linked `.text`, every public export, and all HIA
metadata. Any alignment gap must consist entirely of recognized linker NOPs.
It validates loader-visible ELF metadata and compares the entire loaded text
before and after execution. Saved replay repeats these structural checks without
loading or invoking the subject.

The stack analyzer follows the complete linked call graph under the unchanged
65536-byte policy. The largest measured required capacity is **13936 bytes**
for the two 64-bit zero/fill entries. No stack limit was increased.

## Complete original catalog and independent references

The qualification retains all **3006** original bitmap cases, their raw
64-bit counts, labels, complete initial roots and duplicates. It runs each at
all eight byte alignments:

| Execution family | Actual observations |
| --- | ---: |
| Two-object candidate | 24048 |
| Separately compiled frozen original HIA owner | 24048 |
| Admitted requests against pinned Linux C bodies | 9616 |
| Guard-page cases per HIA implementation | 420 |
| NULL-backed zero-count / invalid-shape cases per HIA implementation | 102 |
| Separately built incorrect two-object graphs | 4 |

The existing immutable byte model and a second model using independent integer
division and byte updates agree on the complete original catalog. Each ordinary
observation retains actual return words and complete allocations, including
prefix/suffix canaries, for the candidate, original owner and admitted C oracle.
Rejected inputs remain real HIA calls; the C oracle only receives admitted
requests.

The C oracle extracts the locked Linux bitmap functions, size macros,
`small_const_nbits`, and generic `memset`/`memcpy` definitions at upstream commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. To execute both numeric word profiles in
one x86-64 process, only `unsigned long` signature types are specialized to
`uint32_t` or `uint64_t`; function bodies and helper macros remain exact pinned
text. The oracle uses naturally aligned independent allocations. This is an
ordinary C comparison, not a 32-bit Linux guest execution.

The protected subprocess places each logical root's end immediately before a
real `PROT_NONE` page. Copy sources are read-only. Both HIA implementations run
all protected cases, and the journal retains the full initial/observed
accessible mappings. Extra pointer-only cases prove that zero-count admission
and refusal paths do not dereference NULL-backed views.

Four actual incorrect graphs exercise integration-specific mistakes: passing a
byte count to an element-count provider, calling the wrong word-width provider,
using a byte fill value as a full word, and changing the provider's stride. Each
is compiled twice per object, admitted, linked, executed, and checked against an
exact independent model of its incorrect complete result.

## Running and saved replay

```sh
make -f tools/linux_bitmap_bulk_word_fill_v1.mk \
  test-linux-bitmap-bulk-word-fill-v1-native \
  HIA_PRIMITIVES_CORE_COMPILER=/absolute/path/to/core/native-compiler-rebuilt-2 \
  HIA_PRIMITIVES_DISJOINT_DIR=/absolute/path/to/disjoint \
  LINUX_BITMAP_WORD_FILL_OUTPUT=/tmp/new-bitmap-word-fill-run

make -f tools/linux_bitmap_bulk_word_fill_v1.mk \
  verify-linux-bitmap-bulk-word-fill-v1-native \
  test-linux-bitmap-bulk-word-fill-v1-replay \
  LINUX_BITMAP_WORD_FILL_OUTPUT=/tmp/new-bitmap-word-fill-run
```

All **27 saved-replay tests pass**. The saved verifier reconstructs all expected observations from the full catalog,
checks complete original-owner/C/candidate bytes, rebuilds stack and relocation
bindings from ELF, and verifies exact incorrect-control results. Replay controls
also mutate rehashed evidence, call displacements, stack records, compiler
receipts, gate order, protected mappings, and raw count/type representations.
They block compiler and library-loading entry points during replay.

The dedicated workflow restores the qualified compilers, executes the campaign,
runs saved replay and its refusal controls, and uploads original evidence.
Retained local evidence is under
`validation/native-linux-bitmap-bulk-word-fill-v1-20261228/`.

## Scope

This qualification closes the ordinary two-object caller/provider integration
for these bounded bitmap entries. It does not establish kernel boot selection,
atomic word writes, concurrent access, MMIO access or full Linux acceptance.
`default_runtime_integrated=false`, guest executions remain zero, and
`full_linux_acceptance=HOLD`.
