# Linux ktime scalar helpers: source and model evidence

This capsule preserves the frozen source/model result for nine caller-supplied
64-bit word operations. It contains no machine object or native execution claim.

The original pure-control job was 1a2a27e65bc-d253-1246a, with authoritative exit 0,
no cancellation or timeout, outer stdout/stderr 405/0 bytes and inner streams
0/1967 bytes. All 14 controls passed. Its 14,092 unique corpus rows consist of
four unary exports with 223 rows each and five binary exports with 2,640 rows
each. The complete 3,945,488-byte oracle-vectors.jsonl retains every original
argument and return word.

The bounded text interpreter recorded 14,114 calls and returns: the original
14,092 rows, 14 literal-golden calls and 8 semantic-mutant probes. Its counters
record 19 parses and 49,370 interpreted instructions. Ten structural/refusal
mutants and exact source/ABI/lock/input checks also passed. These counters refer
to Python source interpretation, not machine execution.

All 22 declared project inputs were actually read. Full original bytes and
modes, the complete physical inventory and all 22 input snapshots were unchanged.
The original report records 87 loaded Python modules, four of them project
modules, with no forbidden event or path refusal. HIA compiler, decoder, gate,
subject load/call, guest and privileged counts remain zero.

The complete 2,164-byte HIA has nine functions, nine blocks and 26 instructions,
without blank function separators. All public parameters and results are u64
metadata code 1; effects are zero and no imports or buffer roots exist. The
nine functions implement the two identity conversions, microsecond/millisecond
construction, four scaled additions/subtractions and ktime_add_unsafe.

The fixed Linux selection is x86-64 LP64 at commit
7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. Construction and unit-delta operands are
unsigned 64-bit values, so the selected C expressions use modulo-2^64 arithmetic
under the usual arithmetic conversions. The ABI explicitly preserves the entire
two's-complement word of unsigned-to-ktime conversion on that target. A high-bit
result is time data, not an errno or saturation signal. This is not a claim
about portable ISO C conversion on every architecture.

The independent model uses unbounded Python arithmetic followed by a Euclidean
remainder. The separate interpreter uses total per-instruction wrapping. Finite
boundary vectors supplement the algebraic argument; they do not enumerate all
possible input tuples. Shared case names, args/output_index=None and source-lock
local_path metadata are already supplied, but no generic registry or native
admission has been changed by this source qualification.

The archive retains all 22 original inputs, their full snapshots, original
preparation and audit files, both original durable job directories, complete
request/start/authority/stream records, the complete vector file, and the
independent read-only review 5d3591fde3808672fedb0ef7ef1bf339d21eee80. Fixed
compiler .py.txt fixtures are included as data and were not executed by this
packager. The nine complete Linux files reuse existing shared source paths.

Every member was read back with its exact bytes and mode. Every original file
was then reread unchanged. No original source file or frozen document was
edited. Preparation documents and source documentation describing tests as
proposed or pending retain their historical wording; this README and the
original PASS report state the observed result. Packaging performs only
file/hash/archive I/O and does not repeat a source control, interpreter call or
native operation. Root alone publishes the candidate rows.
