# Native copied total-reserve-pages proposal

This independently qualified pure HIA value proposal is source-locked
to Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.
It models the original `calculate_totalreserve_pages` calculation
for a finite copied list of online-node slots. No actual pgdat,
zone, global reserve, trace event, allocator, or CPU/node state is
read or written; no production path is selected. The original C
function executes only on disposable private local fixture arrays
with a non-emitting trace macro and fixture first/next routines.
Two profiles compile the original enum (2 zone types, or 5 with
DMA, DMA32 and DEVICE).

The caller consumes an exact little-endian readbuf. Five u64 header
words: mode (0 global, 1 node, 2 zone, 3/4/5 corresponding validity
statuses), types (2 or 5), node slots (1–17), selected node index,
selected zone index. Global requires both indices zero; node mode
requires zone index zero; indices otherwise must be in bounds.
Each slot holds a u64 presence word followed by types zone records
of 8 u64 words: managed pages, high mark, boost, and five lowmem
reserve values in increasing index order. Presence 0 is the first
NULL iterator terminator; subsequent unused slot capacity is ignored
even if not readable, and a selected node must precede the terminator.
Missing terminator, malformed presence or shape is refused. The
fixture bounds 16 actual nodes, not full production topology.
Validity modes distinguish a legitimate all-ones result from refusal.

For each relevant zone i, the original reverse scan selects the
first nonzero lowmem reserve at j>i, not a mathematical maximum.
In actual kernel state this relies on the upstream reserve
monotonicity invariant. The copied-value tests also deliberately
include nonmonotone reserve bit patterns to preserve exact source
behavior outside that invariant. The original unsigned high+boost
and reserve addition wrap modulo 2^64; assignment into signed long
on the source-locked x86-64 Gnu C fixture preserves the low bits,
and min_t(unsigned long, reserve, managed) compares those unsigned
bits. The original unsigned node and global sums also wrap.
The C fixture's per-zone test zeroes other private managed values
before running the complete original body so its original node total
equals that zone's contribution. No live source object is touched.

Reproduce:
```sh
python3 -I -S -B tests/linux_totalreserve_pages_v1_run.py \
  --core-compiler "$QUALIFIED_CORE" --compiler-dir "$QUALIFIED_DISJOINT_DIR" \
  --upstream-dir "$ORIGINAL_LINUX_FILES" --output "$NEW_ABSOLUTE_OUTPUT"
```

[Actual evidence](evidence/native-linux-totalreserve-pages-v1.json):
three complete source blobs and eleven exact excerpts including the
original min_t macro chain and node iterator macro. Actual typed gate24
admitted one native object, one ABI record, zero relocations.
16,788 HIA calls matched 4,496 original two-zone C, 12,262 original
five-zone C, and 30 adapter-only refusals. Twelve admitted compiled
semantic mutants were detected; two invalid graph cases left the
output canary untouched. Twenty-two actual guarded mapping calls
include two inaccessible trailing-node probes after a sentinel.
A real 16KiB protected host pthread replayed all 16,788 rows with a
verified 4KiB caller reserve and two actual guard faults.

Raw stack 7080 bytes gives the unchanged conservative bound
25360 bytes, which **fails** the 16384-byte gate. The candidate is
therefore **HOLD** for actual kernel/IRQ/deployment integration,
despite isolated host-thread observation and source behavior.
