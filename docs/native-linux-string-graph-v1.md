# Pinned generic Linux lib/string.c ordinary linked graph

The exact original at Linux v7.3.4, revision
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, is retained with SHA-256 and Git
blob identity. `compatibility/native-linux-string-v1-coverage.json` is generated
from the original function definitions, EXPORT_SYMBOL occurrences, and the
actual native HIA export set, not from a count of new files.

The source contains 35 function **definitions**: 33 have EXPORT_SYMBOL, one
non-exported global is strnchrnul, and one static helper is check_bytes8.
All 34 global function semantics have ordinary checked HIA candidates.
check_bytes8 is a private semantic helper covered by the memchr_inv scan,
not a separate HIA export. sized_strscpy has two explicit ordinary profiles
(scalar and aligned-word), so the resulting graph contains 35 HIA exports.
**No production kernel C symbol has been replaced** and no kernel call-site
or architecture acceptance is implied.

The full graph test recompiles all 13 exact source modules twice with the
pinned HIA compiler and checks every object hash against the individual
prior verified report. It checks the actual ELF export and import ABI,
matching effect/type signatures and every PLT32 relocation to its provider.
All 13 HIA objects form one ordinary symbolic static-linked shared image.
Two actual links are byte-identical; there are no undefined symbols, dynamic
dependencies, or remaining relocations, and all 35 expected exports exist.
Removing any imported provider module fails linkage.

Every prior valid corpus is then rerun **through that one linked image**
against the original C references and independent guarded byte/state models.
The graph must reproduce each individual prior result-stream hash and
row count. All 35 actual export entry points additionally execute a
malformed/no-access boundary case in the linked image. Previously retained
per-module tests include the full separate malformed controls, C-valid
profile controls and compiled negative mutations, including actual
wrong-provider substitutions for composed native operations.

```sh
python3 -B tests/linux_string_graph_native_v1.py --compiler /path/to/compiler-rebuilt-2 --report /path/to/report-graph.json
```

The retained graph report records 13 native modules, 35 exports and 12
resolved import relocations, 1,294,621 valid rows/sequence steps,
3,856,033 original C comparisons, and identical previously retained
valid result streams from all 12 suites. The graph is an ordinary
x86-64 user-space semantic replay. It does not qualify the complete Linux
source family, kernel C ABI/pointer ownership, FORTIFY, architecture
overrides, 32-bit or big-endian behavior, sized_strscpy DCACHE/efficient
unaligned page crossing, kernel warning/BUG effects, performance, or
production dispatch. Full Linux acceptance remains HOLD.
