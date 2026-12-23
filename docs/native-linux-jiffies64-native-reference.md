# Original-C reference for the jiffies64 native corpus

The recovery rerun compiled the five exact pinned Linux macro definitions
and matched **all 7,488 original named goldens**. The adapter preserves their
original order, complete unsigned64 arguments and distinct case IDs. Six
adapter controls passed. These results provide the independent C reference and
stable corpus interface for the parent's ordinary HIA native campaign.

## Source boundary

The Linux source is pinned to commit
[`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`](https://github.com/torvalds/linux/tree/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d).
The complete local originals and their existing source lock are:

| Original | Retained local file | Bytes | SHA-256 |
| --- | --- | ---: | --- |
| `include/linux/jiffies.h` | `tests/linux_reference/jiffies64_locked/include/linux/jiffies.h` | 21,834 | `71daf643d8911ef1e9eddd08deef497055a75699905336c59d59c77e2f27a650` |
| `include/linux/typecheck.h` | `tests/linux_reference/jiffies64_locked/include/linux/typecheck.h` | 782 | `a456610ba55e62234f7c830d6017d3bd17b3c97397b9e5eb009b758da13aa878` |
| `include/uapi/asm-generic/int-ll64.h` | `tests/linux_reference/jiffies64_locked/include/uapi/asm-generic/int-ll64.h` | 879 | `faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc` |

`compatibility/native-linux-jiffies64-v1-linux-source-lock.json` binds these
complete headers. The qualification independently verifies their lengths,
SHA-256 values and Git blob identities against fixed pins, then retains the
complete bytes and modes under its `inputs/` directory.

The translation unit contains byte-for-byte extracts of all five macro
definitions, the original GNU `typecheck` definition, and the two original GNU
`__s64` / `__u64` typedef lines. Continuation backslashes, whitespace and final
newlines remain unchanged. Each definition is also retained separately, with
its original header offset and its position in the generated C source.

| Definition | Header byte offset | Bytes | SHA-256 |
| --- | ---: | ---: | --- |
| `time_after64` | 6,063 | 110 | `9645236b60f5239da89dc9fa7e1f3c357a686c5007277673cc70bddaf13ee66e` |
| `time_before64` | 6,472 | 45 | `da4860639a084a10ed7b15a80f40051922c598a7197034d31462439f39d766b7` |
| `time_after_eq64` | 6,847 | 114 | `a5f9e354b4977542fa3ea4ba3d1db7462ceceef99de49ad9a8066c4878bf6b51` |
| `time_before_eq64` | 7,293 | 51 | `bf341a3855d3b5c1b72878b8e002e9f4f0015c088c19fa35ac825a2cc0155964` |
| `time_in_range64` | 7,567 | 90 | `ed9cd3134ca365a3c54fd9472ce4f821939466584f26bb58e5abda9fc92ed71c` |
| `typecheck` | 236 | 113 | `5fc125ab18aa264e21ee79c1ce3de89134daa6f120436950643e21ab5c10789d` |
| GNU `__s64` typedef | 627 | 50 | `3c1ee01ae97aed660202832898833e95f1d6eebf626b0bd10481aee2a34c3f59` |
| GNU `__u64` typedef | 677 | 48 | `52b4ac05d2051b9bdad279741fece1b8d871d84f691437eaa168736b2ef40b33` |

The C runner uses GNU C11 because the original `typecheck` uses `typeof` and
statement expressions. Independent static assertions require eight-bit bytes,
LP64, 32-bit `int`, the exact signed and unsigned `long long` Linux types,
two's-complement integer ranges, unsigned subtraction wrapping, and the
unsigned-to-signed conversion at `2^63 - 1`, `2^63` and `2^64 - 1`.
Additional assertions establish C logical/comparison result type `int`,
canonical truth values and the result type of each original macro. The runner
records the unmodified C `int` result; it never masks a result or coerces an
unexpected nonzero value to true.

This is a selected scalar-macro translation unit using the exact original
definitions and a checked host type environment. It does not include the full
kernel header dependency graph or read `jiffies`, `jiffies_64` or
`get_jiffies_64()`.

## Stable adapter API

`tests/linux_jiffies64_native_cases.py` imports only the existing independent
reference and corpus modules. Its public interface is:

```python
EXPORTS
ENTRY_TO_OPERATION
OPERATION_TO_ENTRY
evaluate(entry, *args) -> int
clone_args(args) -> tuple[int, ...]
selected_cases() -> iterator[dict]
expected(case) -> tuple[int, tuple[int, ...]]
corpus_summary() -> dict
```

Each selected case has exactly these fields:

```python
{
    "id": original["name"],
    "entry": "native_linux_" + original["operation"] + "_v1",
    "args": tuple(original["arguments"]),
    "output_index": None,
}
```

Every expected result comes from
`linux_jiffies64_v1_reference.evaluate(operation, *args)`. Conversion from that
existing boolean reference to integer `0` or `1` only supplies the parent API's
required scalar representation. The adapter checks the original stored golden
against the same reference and rejects disagreement. It performs no truncation,
argument normalization, result masking, case filtering or vector deduplication.

| Frozen input | SHA-256 |
| --- | --- |
| `tests/linux_jiffies64_v1_reference.py` | `38df1be479a70e02667e7901a02986eeace3f2bb315371e8626d204be53b1fe6` |
| `tests/linux_jiffies64_v1_cases.py` | `6112493d5db4d16e477d71d09856c3f54809f5b90adfea04fce4ad2a5f06bd09` |
| `tests/linux_jiffies64_native_cases.py` | `7bcf0f9a66deca3393613db876caf89ce7bd6608761fd3a6e7209f818d8d0846` |
| Original corpus canonical JSON | `2ca75378a13cc20b696edecc33f7b859f607248503e5e2af4e500436bad745fd` |

The corpus JSON pin uses `json.dumps(original_cases.cases(), sort_keys=True,
separators=(",", ":")).encode()`. It binds all original names, ordering,
operations, full arguments, boolean goldens and categories.

There are **7,488 unique case IDs** and **7,456 unique export/argument
combinations**. The 32 additional named observations are intentional and must
remain in the parent campaign. All 19,328 supplied parameter words survive
unchanged. The existing HIA ABI declares parameter code `1`, result code `5`
(`bool`), metadata contract `1`, no effects, and the ordinary Disjoint profile.

The parent can use this module for both its cases and its export-aware scalar
reference facade. The existing original reference module uses Linux macro
names and has no native `EXPORTS` constant. Parent integration must therefore
select this adapter explicitly. It must admit the existing boolean result
metadata while observing the complete normalized return word and requiring
exactly `0` or `1`. No shared native harness, metadata reader, source author,
HIA file, existing model, original corpus or ABI is modified by this sidecar.

The adapter defines **7,488 calls** for the separate native campaign, one per
named case, with `alignments=[0]` and zero captured buffer-root bytes. Those
are integration requirements; this reference report supplies no HIA compiler
or HIA subject results. The parent's actual native qualification is reported
separately.

## Observed original-C results

| Original macro | Attempted | Returned | Matched | True | False |
| --- | ---: | ---: | ---: | ---: | ---: |
| `time_after64` | 784 | 784 | 784 | 405 | 379 |
| `time_before64` | 784 | 784 | 784 | 387 | 397 |
| `time_after_eq64` | 784 | 784 | 784 | 397 | 387 |
| `time_before_eq64` | 784 | 784 | 784 | 379 | 405 |
| `time_in_range64` | 4,352 | 4,352 | 4,352 | 1,037 | 3,315 |
| **Total** | **7,488** | **7,488** | **7,488** | **2,605** | **4,883** |

The campaign checked all 19,328 input words against both the original corpus
and the C `__u64` variables. It also checked 22,464 recorded unsigned
subtractions and corresponding signed casts. Each top-level observation emits
three diagnostic subtraction/cast pairs; the third is diagnostic padding for
two-argument predicates and does not create another predicate call.

The four recorded commands were compiler version, compiler target, one
instrumented C compilation, and one C runner process. All exited zero.
Compilation used `-std=gnu11 -O2 -Wall -Wextra -Werror
-fsanitize=undefined -fno-sanitize-recover=all`. The execution stderr matched
the complete 7,488-item attempt sequence and final return count exactly, with
no undefined-behavior diagnostic. The reference campaign's ten source inputs
remained byte- and mode-identical.

The six adapter controls cover original ID/order retention, full-word parameter
preservation, export mapping, canonical expected values, independent cloning,
model-domain rejection, scalar output shape, and correspondence with the
existing boolean ABI. They checked all 7,488 cases and ran with an audit hook
rejecting subprocess or ctypes execution. No forbidden execution event
occurred, and their five input files remained unchanged.

## Half-period semantics and chronological scope

The 64 explicitly named half-period cases cover 16 ordered argument pairs.
For every pair with `(a - b) mod 2^64 == 2^63`, the compiled original macros
returned:

| Predicate | Result |
| --- | ---: |
| `time_after64(a, b)` | 1 |
| `time_before64(a, b)` | 1 |
| `time_after_eq64(a, b)` | 0 |
| `time_before_eq64(a, b)` | 0 |

These are ordinary predicate results on valid supplied words. They are neither
errno values nor a total chronological ordering. A chronological interpretation
requires comparison separations strictly shorter than half a period; a
transitive chronological window must place all compared points inside such a
window. The interval interpretation for `time_in_range64(a,b,c)` agrees with
the inclusive forward interval when `(c - b) mod 2^64 < 2^63`.

Of the 4,352 range cases, 2,235 satisfy that bounded-interval condition and
2,117 have an antipodal or longer span. Every case in both groups was retained
and compared with the exact original macro result. The latter group uses the
original conjunction of inclusive predicates and receives no unrestricted
forward-interval or total-order interpretation.

## Reproduction and retained evidence

### Prior evidence loss and fresh recovery

The executor restart erased the original temporary evidence archive
`/tmp/heptakernel-jiffies-reference-sidecar-iycswj9c-evidence.tar.xz`.
Its previously reported SHA-256 prefix was `5ff2c`; the complete prior digest
and archive bytes were unavailable during recovery. That archive is **lost**.
No earlier log, binary or observation was reconstructed or presented as retained.

On **2026-12-23 at 08:53 UTC**, both frozen qualification scripts were executed
again from the existing checkout. The six adapter controls and all 7,488 exact
Linux C comparisons passed. This document's observed results are supported by
that genuine fresh rerun. The parent's native PASS/replay and its separate
source/model controls receive no credit in this C/reference report.

The durable recovery directory is:

```text
/workspace/scratch/1bc290c9ba72/heptakernel-work/jiffies-reference-recovered-r1
```

It contains `evidence.tar.xz`, its complete digest in
`evidence.tar.xz.sha256`, `archive-manifest.json`, `archive-verification.json`,
`summary.json`, and byte-exact copies of the adapter and C qualification
reports. The archive root is `evidence/`; the respective qualification
directories are `adapter-controls/` and `linux-c-reference/`.

Archive verification compares every retained member and a fresh extraction
with the complete original staging bytes and file/directory modes. The
manifest excludes its own bytes to avoid self-reference; the archive digest
and verification receipt cover the complete archive. Absolute temporary paths
inside the original invocation records identify the actual execution locations
and are intentionally preserved.

The rerun generated C source is 4,890 bytes, SHA-256
`db7eea62782cc0c5c4503d66233f6cd0fad3234bbb1c7dfb1410580f5aeaf633`.
The executed UBSan C binary is 17,048 bytes, SHA-256
`ef4b7cdccbc37130632698e6f3a91e23e857eb007b3895c7524e9cc1701210e1`.
The recorded compiler is Debian GCC 14.2.0-19, targeting
`x86_64-linux-gnu`. All source-lock checks and all eight exact extracted
macro/typedef checks passed again. The three owned Python files stayed frozen.

### Commands and evidence contents

Run these commands from the repository with fresh absolute output paths:

```sh
python3 -I -S -B tests/test_linux_jiffies64_native_models.py \
  --output /tmp/heptakernel-jiffies-reference-models-fresh
python3 -I -S -B tests/test_linux_jiffies64_linux_reference.py \
  --output /tmp/heptakernel-jiffies-reference-c-fresh
```

The C command accepts `--cc` for an explicit C compiler. Output paths must be
resolved, absolute, outside the checkout and nonexistent. Each attempt creates
its own directory; failures retain their input snapshots and completed command
logs, and subsequent attempts use a new path.

The C evidence includes:

- `report.json`: source and executable identities, macro/typedef offsets,
  observations counted by operation, command statuses, and artifact manifest.
- `inputs/`: complete pinned originals, source lock, unchanged reference/corpus,
  adapter, qualification scripts and ABI bytes with original modes.
- `original-definitions/`: eight byte-exact macro and typedef extracts.
- `reference.c` and `reference`: the generated C translation unit and executed
  reference binary.
- `original-cases.json`, `native-cases.json`, `vectors.txt` and
  `corpus-summary.json`: all original names and complete input words.
- `observations.jsonl`: one record for every original case ID, raw arguments,
  converted C arguments, signed/unsigned diagnostic pairs and actual C result.
- `commands/`: each command's JSON and NUL-delimited argv, working directory,
  complete stdin/stdout/stderr, restricted environment and authoritative exit.

The recovery handoff additionally retains complete launcher argv/stdin/stdout/
stderr and exit records, the six adapter-control results, before/after
identities for the 13 protected existing jiffies files, and original/final
snapshots of the four owned files. The fresh adapter and C attempts both
passed; there was no failed qualification attempt in this recovery rerun.
Additional before/after identities guard the shared native harness, Makefile,
CI files and existing other-worker files. Only this owned documentation was
updated in the checkout.

This work supplies **zero HIA compilations, zero HIA native calls, zero guest
runs, and zero live clock or kernel-syscall qualification**. Compiler admission,
actual bool metadata, full-word normalized native results, linked objects,
stack checks and host/guest integration belong to the parent's separate native
campaign and are outside this report.
`full_linux_acceptance` stays `HOLD`.
