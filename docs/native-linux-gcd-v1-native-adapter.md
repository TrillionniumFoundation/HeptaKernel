# Linux GCD: ordinary native adapter candidate

## Status and retained qualification

This is an independent source candidate for the two supplied-word GCD profiles.
The original 35 sources are byte-for-byte unchanged. Their actual SOURCE20
qualification is published under commit 4708b8cb8c19be9642f2ea01569e10ad82aea689;
the original outer report is 7f9d50fc6bf60c21170009c37edcf7e984137a12 and
35-file manifest is e7a3c94e1e3a14c254907b6e12a43200f9e125cf. Those original
20 tests and the typed interpreter are not rerun by this candidate.

The new adapter, private runner fixture and sixteen data controls have not been
executed. No compiler, decoder, gate, library load, native call, guest or workflow
result is claimed. The eventual native source/tool closure must be measured in a
separate ordinary preparation; the 47-path source-control inventory is not that
native closure.

## Exact data interface

The public exports remain native_linux_gcd32_v1 and native_linux_gcd64_v1 in
that order. Each accepts two raw u64 words, returns one u64 word, has effect mask8
and metadata contract1. The unchanged ABI requires two records and672 metadata
bytes:32+320*2. There are no imports, buffers or state.

The first profile normalizes each input to its low32 bits before the original
zero and GCD behavior. The second preserves both complete64-bit words.
Both use the same future u64 machine carrier; the32-bit numeric profile is not
an executed32-bit platform ABI. Results including0,2^63 and2^64-1 are data,
not errno, Boolean status or partially observed results.

The adapter calls the unchanged independent division/remainder oracle directly.
It accepts only an exact dict with output_index=None, an exact recognized string
entry, and an exact tuple of two exact ints in0..2^64-1. It checks the oracle's
exact int type and selected result range. Neither input is narrowed by the
adapter. The original id, entry, args, output_index, row order and duplicate
stimuli remain intact; each new row only adds an origin field.

All14,880 original rows are retained:7,216 for gcd32 and7,664 for gcd64.
The only planned offset is0. These scalar exports have no allocation roots, so
the future campaign is14,880 calls with zero root-span bytes, not an eight-offset
multiplication. The112 fixed literal tuples are additional data-control checks;
they are not inserted into the native corpus.

## Fixed author dependencies

All26 author data pins are checked with complete bytes, SHA256, Git identity and
mode. This includes the18 explicit Linux local paths and all8 compiler,
toolchain-lock, parent and literal data dependencies. Linux files are selected
by the unchanged source lock's explicit local_path rows; no repository-field
heuristic drops other author dependencies.

The source lock remains fixed to Linux7595a62d45ee1a2297eafa5f2ef5d0a45142d84d.
The pin reader is a whole-function copy of the previously qualified reader.
An unrelated component returns an empty set before any root conversion or I/O.

## Private ordinary runner proposal

The exact private parent is the published shared25 runner
d27f800650dd034e4e6888026b83e18863344709. This is a private fixture, not a change
to tests/linux_time64_native.py. The proposal has three positioned insertions:
the gcd component, its adapter-backed corpus/reference pair, and the component's
author-data branch in source_paths. All25 old registry entries remain exact.

Only source_paths changes among the38 top-level functions. The other37 complete
function bodies and GuardedRoot are identical to the parent. In particular the
strict validate_observation, campaign_alignments, build, loader, observer and
saved replay behavior remain unchanged. The fixed static helper stays
8ee2dcae191015a71a8301a4559e853da09a16a6.

The two pure data functions extracted from that static helper preserve the
existing ordinary u64 record checks. Their use does not qualify a new machine
object or widen the compiler/gate/profile. A refusal uses parameter code5,
which is invalid for this ordinary parameter set: replacing two scalar words
with one view parameter code6 would also occupy two words and would not be
a valid negative witness for the existing generic record checker.

## Sixteen independent data controls

The new controls retain all complete parent helper bodies except the explicit
component paths, literal loader and result writer differences. They validate
the full adapter, controls and private-runner inverses without importing any
parent fixture or complete native/static module. Exactly eight named pure
native functions and two named pure static functions are extracted under the
separate outer execution barrier. The original author and typed interpreter
are never imported.

The planned retained journals are:

| Journal | Rows | Meaning |
| --- | ---: | --- |
| observations.jsonl |14880| Every original case, synthetic scalar observation |
| goldens.jsonl |112| Existing fixed literal tuples, complete u64 round-trip |
| refusals.jsonl |83| Invalid carrier, original row, oracle result, ABI or pin |
| domain.jsonl |600|88 strict-observer refusals plus512 independent small-pair properties |

The strict-observer matrix independently rejects bool and float values in both
argument positions and the result; wrong full words, ids, entries and alignment;
invented roots; empty dict/string roots; non-list or malformed encoded arguments.
No preceding Python dict-equality filter can collapse False with0 or True with1.
All22 variants are checked for each export at inputs(0,0) and(1,1).

The small-pair checks derive a common divisor by direct finite enumeration,
verify symmetry and divisibility, and check zero pairs. Separate literal
boundaries distinguish low32 normalization from complete64-bit results and
exercise both argument positions. The independent division oracle remains
unchanged.

The83 refusals comprise39 carrier/domain checks,16 original-row/corpus checks,
14 oracle-result checks,8 ordinary record checks and6 fixed-pin checks.
Each complete original list and its order must be preserved in actual output;
the four exact counts are only planned until the root-started stage runs.

## Review and execution boundary

The complete source inventory contains35 original files plus12 new paths:
adapter, controls, this guide, six complete data fixtures and three full inverse
proofs. The original source reports are review evidence outside that47-path
source-control inventory.

Preparation must independently check all47 bytes/modes, the whole inverses,
all16 fully qualified method names and the actual112-entry LITERALS assignment
before it can produce an executable source request. All outputs must use fresh
private roots. Root is the sole process starter and main writer. Separate
ordinary PREP, BUILD, HOST and SAVED evidence is required before any GCD native
qualification. No existing source or native qualification is inherited by this
unexecuted adapter.
