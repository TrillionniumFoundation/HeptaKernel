# Native HIA sorting of 64-bit integer words

The two exports in `src/linux_sort_words_v1.hepta` sort a bounded region of a resident mutable byte view in place. The implementation is nonrecursive HIA, with no imported functions. It specializes the bottom-up heapsort and two-maximum extraction order in Linux `lib/sort.c` at commit [7595a62d45ee1a2297eafa5f2ef5d0a45142d84d](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/sort.c) for 8-byte integer elements.

## Contract

| Export | Order |
| --- | --- |
| `native_linux_sort_u64_v1` | Unsigned 64-bit ascending |
| `native_linux_sort_i64_v1` | Signed two's-complement 64-bit ascending |

Both accept `(root:mutbuf, offset:u64, count:u64)`. The mutable view occupies two machine register words; the complete exported call uses four. Words are little endian and may start at any byte alignment. The caller owns a stable resident allocation with exclusive access for the complete call.

Before any data access, the implementation requires a view length below 2^63, `offset <= length`, and `count <= (length-offset)/8`. An invalid shape returns the repository's `HIA_BAD_SHAPE` value, 18446744073709551360, and preserves the allocation. This is an HIA boundary status; Linux's original `sort` returns void. A valid call returns zero. Counts zero and one perform no loads or stores. All bytes outside `[offset, offset+8*count)` remain unchanged.

The admission bounds imply `count <= 2^60-1`. Child-index arithmetic stays below 2^61, and a word is accessed only after an index is known to be within the current heap. Multiplication by eight and addition of the admitted base therefore remain within the admitted byte region. Signed comparison flips the sign bit before the unsigned comparison, preserving the ordering of all 64-bit two's-complement values.

The canonical ABI is `compatibility/native-linux-sort-words-v1-abi.json`. The deterministic author reconstructs the complete source and ABI and fails on any difference.

## Actual native qualification

The recorded acquisition used the qualified disjoint profile and the original capacity-24 HIA prelink gate. Each source, including each incorrect implementation control, was compiled twice. The ordinary ELF loader and the existing complete call-graph stack checker verified each object, closed link, ABI and loaded text. Both production exports have a 7,400-byte body peak plus the 8-byte entry word: 7,408 bytes. The unchanged stack policy requires `3*7408+4096 = 26320` bytes within the 65,536-byte budget.

| Observation | Actual calls |
| --- | ---: |
| Ordinary production cases | 4,336 |
| Production cases against inaccessible page boundaries | 32 |
| Complete production total | 4,368 |
| Original Linux C reference on admitted ordinary cases | 4,112 |
| Compiled incorrect implementation controls | 3 |

Each of the two exports received 2,168 ordinary cases. The corpus includes every array of lengths zero through five over four sign-boundary values, structured and seeded arrays through 8,192 elements, all physical byte alignments, nonzero subrange offsets, duplicate and full-width keys, invalid extents, and overflowing offsets or counts. Every observation preserves the whole allocation before and after the call, including prefix, suffix and guard bytes.

The protected subprocess records 16 calls with a pointer in a `PROT_NONE` page and 16 valid arrays ending exactly at an inaccessible page. The first group covers rejected shapes and admitted zero/one-element early returns. Its claimed artificial extents are only early-return probes; they are not valid resident allocations for sorting. The complete accessible mapping is checked for every case.

The three incorrect HIA controls are actually compiled, admitted, linked, loaded and called. They respectively treat signed values as unsigned, truncate keys to 32 bits, and omit the final two-element correction. Each produces the independently predicted wrong whole buffer and is distinguishable from the correct result.

## Fixed Linux reference

`compatibility/native-linux-sort-words-v1-linux-source-lock.json` records full byte counts, SHA-256 and Git blob identities for the upstream `lib/sort.c`, `include/linux/sort.h` and `include/linux/types.h`. The first two are compiled unchanged for the host reference. The full upstream types header is retained to check the four exact callback typedef declarations; the separately identified host shim supplies only the compiler environment and callback types.

The host wrapper calls the original Linux `sort` with 8-byte elements and explicit full-width signed or unsigned comparison. The reference library is linked without a C runtime dependency. Its entire loaded text is compared with its ELF text before and after the campaign. The reference remains a host test oracle and is not linked into the HIA implementation.

The independent Python model uses integer ordering and `sorted`, not the HIA heapsort's control flow. HIA and Linux outputs must both agree with this model for every admitted ordinary case.

## Run and replay

Run these commands from the repository root. Every output directory and author report must be fresh.

```sh
make -f tools/linux_sort_words_v1.mk check-native-linux-sort-words-v1 \
  SORT_WORDS_AUTHOR_REPORT=/absolute/fresh/author.json

make -f tools/linux_sort_words_v1.mk native-linux-sort-words-v1 \
  HIA_CORE_COMPILER=/absolute/qualified/core/native-compiler-rebuilt-2 \
  HIA_DISJOINT_COMPILER_DIR=/absolute/qualified/disjoint \
  SORT_WORDS_OUTPUT=/absolute/fresh/native-run
```

An already qualified production build can be supplied with `SORT_WORDS_BUILD_REPORT=/absolute/build/report.json`. Its source, exports and complete original build verification are checked before use. This option does not skip the three independently compiled incorrect controls.

```sh
make -f tools/linux_sort_words_v1.mk verify-native-linux-sort-words-v1 \
  SORT_WORDS_SAVED_REPORT=/absolute/native-run/report.json \
  SORT_WORDS_REPLAY_OUTPUT=/absolute/fresh/replay
```

Saved replay checks every ordinary and protected record, every incorrect-control observation, the full source closure, all recorded acquisition artifacts, the unchanged Linux sources, complete loaded-text records and the original production/control build proofs. The original four static decoder runs are retained. The public entry point uses the separate replay driver. An audit guard blocks new target library loads and process execution except for the pinned static decoder with its exact option layout. It checks both the subprocess event and its paired POSIX spawn event. Four actual refusal probes cover a target library, a Python subprocess, a direct Python spawn and unexpected decoder options. Saved replay performs zero new subject, Linux-reference or compiler calls.

The first saved replay attempt is retained as a failure: its original guard accepted the decoder subprocess event but rejected Python 3.14's paired POSIX spawn event. The separate driver corrects this event accounting while calling the unchanged full acquisition verifier. Use the public Make target or the separate replay driver; the historical acquisition script's original replay branch remains frozen with that failed attempt.

Reports bind the original absolute source, compiler and acquisition paths. Keep those qualified inputs available when replaying this acquisition. A fresh checkout can run a new acquisition with its own qualified compiler paths; copying only a JSON report does not recreate the original environment.

## Integration status

This batch provides ordinary resident-buffer integer sorting and a reproducible qualification entry point. General Linux raw-pointer comparator callbacks, arbitrary records, caller-supplied swaps, scheduling, concurrent callers and default-kernel adoption are separate work. Guest calls are zero and full Linux rewrite acceptance remains **HOLD**.
