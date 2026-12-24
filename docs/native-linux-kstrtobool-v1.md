# Linux kstrtobool: captured prefix source slice

This candidate implements the ordinary supplied-byte `kstrtobool` helper from
gregkh/linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.
The fixed implementation is in `lib/kstrtox.c`; its public declaration,
`bool` definition, explicit `false = 0` / `true = 1`, and errno definitions
are retained as complete pinned files. The lock selects these semantic files;
it does not claim a preprocessed complete Linux include closure.

## Public contract

`native_linux_kstrtobool_v1(captured:readbuf, output:mutbuf) -> u64`
uses the existing ordinary Disjoint profile. The two views occupy four
flattened ABI words, with result code 1, parameter codes [6, 7], effect mask
14, contract 1, no imports and one export. Its expected metadata is
`32 + 320 * 1 = 352` bytes. The existing toolchain lock and capacities are
unchanged.

The output view must have exactly one byte. Success returns the integer word
0 and writes one canonical byte, 0 or 1. Failure returns the raw unsigned
word representing -EINVAL, 18446744073709551594, and preserves the complete
input and output roots. This is an explicit value encoding, not an exposure
of the host C `_Bool` object ABI.

The order is exact output shape, nonempty capture, first-byte classification,
and (only for o/O) a check that a second captured byte exists before loading
it. The function reads at most two bytes. It neither scans for NUL nor imposes
an upper capture length, and it performs no allocation, import, helper call
or loop.

| Inspected prefix | Published byte |
| --- | --- |
| e, E, y, Y, t, T, 1 | 1 |
| d, D, n, N, f, F, 0 | 0 |
| o/O followed by n/N | 1 |
| o/O followed by f/F | 0 |
| Any other prefix | Refuse without a store |

Letters are compared case-insensitively, but the raw digit bytes 0x30 and
0x31 are compared before folding letters. Control bytes 0x10 and 0x11 remain
invalid. Complete words are not required: `of`, `offanything`, `enabled`,
`yes!`, and `only` retain the upstream prefix behavior. Bytes after the
inspected prefix are ignored, even when they contain NUL, newlines or
non-ASCII data. A single o/O has no second captured byte and is explicitly
refused by this typed wrapper. An empty view is likewise a wrapper refusal;
neither case claims to model an invalid C pointer dereference.

The caller supplies stable resident views and an exclusively mutable output
that is physically disjoint from input. The ordinary lock does not add a
runtime physical-alias detector. These source controls model separate Python
allocation owners and full guards; they are not a physical memory ownership
or fault-handling proof.

## Source and independent checks

The candidate HIA has one function, 18 blocks and 65 instructions, with 86
distinct function-wide SSA names. The deterministic author binds its complete
HIA, canonical ABI, source lock and ten data pins: eight full Linux files,
the unchanged ordinary Disjoint toolchain lock and one complete typed
interpreter parent fixture. The nine core source/document paths plus ten
pins form nineteen declared input paths. Actual reads and modules require
the future external execution audit; nineteen is a declaration, not a
runtime measurement.

The oracle uses explicit byte sets and a four-entry second-byte table.
It does not inspect the HIA, use the typed parser or generate expectations
from the candidate's branches. The corpus preserves all 256 one-byte and
65,536 two-byte prefixes, 55 hard-coded literal facts, 168 suffix examples,
36 invalid output-shape cases and one empty input: 66,052 rows in total.
The planned source corpus uses offset 0. Separate controls exhaust all
first bytes and all o/O second bytes at offsets 0 through 7, run all 55
literals at these eight offsets, and exercise all invalid shapes at all
offsets. This does not claim that every two-byte pair runs at every offset.

The typed interpreter is derived from the complete reviewed kstrtoull VM
`62f83a92a418104e354504fdd6a48ee9caddffc3` through twelve explicit,
position-bound whole-file substitutions. The parent is stored as inert
`.py.txt` data and never imported. The parser retains typed edges, effects,
function-global SSA, bounded source and exact signature checks. The new
call-free graph has one interpreter frame, a 128-instruction fuel limit and
32-block limit. Full forward and reverse transformations are checked,
including the deleted parent digit-loop trace block by position.

Sixteen planned controls check the full corpus, whole input/output roots,
source identities and modes, exact metadata structure, minimal byte-load
sequences, zero-store errors, canonical one-store successes, 24 actual HIA
semantic mutants and 18 malformed parser inputs. Python return values,
offsets, store fields and frame counts require exact integer types; booleans
cannot pass by comparing equal to 0 or 1. The ten corrupted-observation
controls exercise this distinction explicitly. The source suite retains six
complete original JSONL streams, all nineteen input snapshots, and the
unittest stdout/stderr and report.

An eventual reviewed source-only invocation is:

```text
python3 -I -S -B tests/test_linux_kstrtobool_v1.py --output /absolute/canonical/fresh/output
```

The output must be outside the source checkout. This command is a proposed
entry, not a record of execution. The candidate, parser, controls and author
have not been run. No compiler, decoder, gate, native load or call, guest,
workflow operation, syscall dispatcher integration or default runtime change
is included. Full Linux acceptance remains HOLD.

## Fixed primary sources

- https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/kstrtox.c
- https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/kstrtox.h
- https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/types.h
- https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/stddef.h

The source-lock JSON carries the exact complete-file Git, SHA256, byte count
and mode for these files and the four errno headers. Original upstream
license notices remain inside every complete retained source file.
