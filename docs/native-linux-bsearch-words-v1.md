# Readonly HIA search of 64-bit integer arrays

## Contract

`src/linux_bsearch_words_v1.hepta` specializes the fixed Linux `bsearch`
pivot sequence for stable resident arrays of little-endian 64-bit integers.
The two ordinary exports are:

| Export | Comparison order |
| --- | --- |
| `native_linux_bsearch_u64_v1` | Unsigned ascending |
| `native_linux_bsearch_i64_v1` | Signed two's-complement ascending |

Both accept `key:u64, root:readbuf, offset:u64, count:u64`. The view expands
to address and length, so the native ABI uses five register words. The caller
supplies an already sorted subrange beginning at the byte offset. Keys retain
all 64 bits; the signed export interprets those bits as a signed integer.

A found result is an element index relative to that subrange. An absent key
returns `2^64 - 1`. An invalid shape returns `HIA_BAD_SHAPE = 2^64 - 256`.
The shape sentinel is specific to this view ABI; Linux's general interface
returns a pointer or NULL.

Before any data access, the implementation requires:

- `root.length < 2^63`.
- `offset <= root.length`.
- `count <= floor((root.length - offset) / 8)`.

The subtraction is used together with the independent offset check, and no
word access occurs on the rejected branch. Admitted count zero returns
not-found without dereferencing the root. Count one performs a comparison.
Neither export writes to the root. The stable-view precondition excludes
concurrent modification and unmapping.

Duplicate keys follow the retained Linux pivot sequence. The general search
contract permits any matching index; this qualification additionally checks
that the actual HIA result equals the actual fixed Linux implementation's
result for each admitted test.

The ABI and deterministic author are
`compatibility/native-linux-bsearch-words-v1-abi.json` and
`tools/author_linux_bsearch_words_v1.py`. The original 4,033-byte source,
five functions, author and successful original build remain unchanged.

## Two different result checks

The C reference compiles the complete retained
[Linux bsearch.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/bsearch.c)
and
[bsearch.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/bsearch.h)
at `gregkh/linux` commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.
The complete upstream types header is also retained. Separately identified
host shims supply declarations and no-op export annotations; the wrapper
actually calls the compiled original `bsearch`. Source SHA256, Git blob
identities, compiler identity, exact argv, compile streams, ELF and actual
loaded text are bound in the report.

The independent Python model converts signed values arithmetically, then
uses `bisect_left` and `bisect_right` to obtain the full legal equal-index
interval. It does not reproduce the pivot loop. Each observed HIA and C result
must belong to that interval, or both must report absence. The two actual
results must also be identical. Thirteen fixed literal model checks cover
empty/singleton input, full-width distinctions, signed extremes, duplicates
and shape rejection.

## Completed ordinary native qualification

The frozen `native-r1/report.json` records these actual calls:

| Calls | Count |
| --- | ---: |
| Correct HIA, ordinary buffers | 10,168 |
| Correct HIA, readonly protection-page subprocess | 147 |
| Incorrect HIA implementations, separately compiled/admitted/loaded | 3 |
| Compiled Linux C reference, including protected and control observations | 8,962 |

The correct subject total is 10,315. The three incorrect implementation calls
are separate; total observed HIA search invocations are 10,318.

The ordinary schedule includes all eight root alignments crossed with all
eight subrange offsets, empty and single-element arrays, odd/even pivot sizes,
duplicate runs, every small multiset in its declared three-value alphabet,
full-width/sign boundaries, long arrays through 8,192 elements, and 1,344
overflow/shape refusals. The full ordered schedule is public in
`tests/linux_bsearch_words_v1_cases.py`; no cases are sampled away.

Every ordinary record stores the key, declared shape, case order and label,
actual HIA return, full allocation bytes before and after, and the actual C
return plus its separate full allocation when admitted. Allocations include
the complete root and resident prefix/suffix guards. These bytes come from
the allocations, then are compared with the fixture and readonly contract.

The 147 protection-page calls run in a subprocess. Accessible pages are
`PROT_READ`, with the array ending immediately before `PROT_NONE`; the
complete accessible mapping before and after is retained for HIA and for each
admitted C call. Additional inaccessible-pointer cases exercise admitted
count zero and shape refusal before reading. Bytes inside inaccessible pages
are not claimed to have been read or saved. The subprocess's exact argv,
exit status and separate complete stdout/stderr are retained.

Actual loaded complete text is saved before and after the original HIA
calls, each incorrect implementation, the parent C reference and both child
loads. Saved bytes are compared with the corresponding ELF text.

### Real incorrect implementation controls

Each variant is generated by the already frozen author, compiled twice with
the pinned compiler, admitted by the original capacity-24 prelink gate,
linked, checked as ordinary ELF, subjected to the unchanged stack gate,
loaded and called once.

| Variant | Input and key | Actual incorrect result | Correct result |
| --- | --- | --- | --- |
| Signed compared as unsigned | Signed `[MIN, -1, 0, 1]`, key `MIN` | Not-found | Index 0 |
| Truncate values/key to 32 bits | Unsigned `[2^32 + 1]`, key 1 | Index 0 | Not-found |
| Skip singleton | Unsigned `[9]`, key 9 | Not-found | Index 0 |

The raw incorrect returns, actual C results, roots/guards, variant source,
both compiler streams, admission outputs, object, library and loaded text
are retained. These are observed faulty implementations, not synthetic
success counters.

## Static stack and ordinary-object boundary

The original source has no external imports. Both exported paths have
4,456 bytes in the reconstructed body bound. Including the outer return
address gives a 4,464-byte peak. The unchanged policy requires

`3 * 4464 + 4096 = 17488 <= 65536`.

This is the standalone exported-path bound. Future callers must account for
their own composed path; this result does not qualify an arbitrary caller.
All four original/incorrect builds retain double compilation, prelink
receipt, complete ELF/ABI checks and stack reconstruction.

This is an ordinary resident-memory foundation library. It does not execute
a guest, access physical memory, change a terminal transition or adopt a
default runtime. General heterogeneous callbacks and Linux's raw-pointer
return ABI remain outside this specialization. Full Linux acceptance remains
`HOLD`.

## Public commands

Run from the repository root. Each output/report destination must be new.

```sh
make -f tools/linux_bsearch_words_v1.mk check-native-linux-bsearch-words-v1 \
  PYTHON=/usr/bin/python3.14 \
  BSEARCH_WORDS_AUTHOR_REPORT=/new/output/author.json

make -f tools/linux_bsearch_words_v1.mk native-linux-bsearch-words-v1 \
  PYTHON=/usr/bin/python3.14 \
  HIA_CORE_COMPILER=/qualified/core/native-compiler-rebuilt-2 \
  HIA_DISJOINT_COMPILER_DIR=/qualified/disjoint \
  BSEARCH_WORDS_BUILD_REPORT=/existing/qualified-build/report.json \
  BSEARCH_WORDS_OUTPUT=/new/output/native

make -f tools/linux_bsearch_words_v1.mk verify-native-linux-bsearch-words-v1 \
  PYTHON=/usr/bin/python3.14 \
  BSEARCH_WORDS_SAVED_REPORT=/existing/native/report.json \
  BSEARCH_WORDS_REPLAY_OUTPUT=/new/output/replay
```

Omitting `BSEARCH_WORDS_BUILD_REPORT` requests a new qualified original
build. The completed acquisition reused the already successful original
`build-r1/report.json`.

## Saved verification and retained evidence

The public Make saved replay has completed successfully. Its driver is
`tests/replay_linux_bsearch_words_v1.py`. It checks every original case in
order, all actual returns, complete roots/guards, source closure, artifact
inventory, reference compilation/loaded text and all three incorrect
observations.

It reconstructs all four static build proofs. The only allowed subprocesses
are four executions of the pinned GNU objdump, with exact fixed options and
input bytes bound to those four saved ELF text sections. On the qualified
Python 3.14 profile, every decoder subprocess must have an exactly paired
`os.posix_spawn` event. Target library loads, target invocation and other
process execution are blocked. Four refusal probes exercise target loading,
target subprocess execution, direct spawning and incorrect decoder options.

Twenty malformed saved-record controls reject altered returns, a matching
pair of wrong HIA/C answers outside the independent interval, root/guard
changes, changed key/shape/order, missing C evidence, changed protection
claims and a falsified incorrect-implementation discrepancy. The malformed
records and observed refusal reasons are retained. Saved verification
executes zero search targets, zero C reference calls and zero compilers.

`tools/retain_linux_bsearch_words_v1.py` retains the complete owned evidence
and source dependencies by content, including compiler profiles, all original
compile/link/admission logs and raw outputs, original process observations,
native and saved reports. Its read-only archive verifier checks every member
and exact payload identity. The package identifies system tools separately
as pinned prerequisites. Original evidence paths are retained; automatic
extraction or relocation is not part of this package's qualification.

The frozen native source SHA256 is
`4f12232152d24955737729757ba6f28951fab0f9eab122f93c2a9804cf9faae7`.
The original build report SHA256 is
`2e318cb81b635ea46a43a071ee10c03926005e776dba4d7bc6f8330e69410748`.
The native report SHA256 is
`0046c33bf1cc171233d250b6611c5d9197ad3a114b2fe7db6dadcdbcac56d5a3`.
