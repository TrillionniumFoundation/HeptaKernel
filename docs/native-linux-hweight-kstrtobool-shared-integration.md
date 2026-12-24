# Shared Hweight and Boolean ordinary native test integration

This frozen candidate extends the published shared25 test harness to 27 components.
It registers `hweight` and `kstrtobool` without changing the existing 25 entries,
the static admission helper, the 36 machine functions, or GuardedRoot.
The parent commit is `fb50257fde6996eadb76a4e875bb69d26220eb4f`.

## Qualification boundaries

The existing private Hweight qualification has 79,700 ordinary calls at offset 0
and 79,700 saved readbacks. Its four scalar exports return full u64 counts in
0..8, 0..16, 0..32, 0..64; scalar repetitions are not memory-alignment evidence.
The private Boolean qualification has 528,416 ordinary calls from 66,052 original
cases at all eight offsets,74,093,008 complete root/guard bytes compared, and
528,416 saved readbacks with zero new execution. Both old qualifications remain
bound to their original private runner/build tuples. They do not qualify this
new shared source tuple.

The Boolean result ABI stays u64 status with one canonical output byte.
No bool-result admission rule is added. Every captured suffix byte, complete
output allocation, guard and refused output remain observable. The current
shared25 strict JSON schema is retained unchanged, including exact list/dict/int
types and rejection of boolean or floating-point root indices.

## Source tests and launcher

The new shared control campaign is a candidate, not an executed result.
It retains 256 prior tests: 253 methods are byte-identical and 3 explicitly
restore the complete hash-bound shared25 parent for historical checks.
New current tests read the actual27-component files and cover the current
versions of those three invariants. No global mock substitutes historical files.

The future bounded source launcher includes all 32 Hweight declared paths,
including the document required by the original author check, and 18 Boolean
paths (49 distinct paths, 48 new pins). All 314 old pins and 17 old component
configurations remain intact. The original Hweight SOURCE16 report records
32 actual suite-read paths including that document; the earlier 31-path
candidate excluded it and was never executed. Hweight's original setUpClass
performs its own parse, corpus and 96 literal initialization; the launcher only
binds its output and verifies the five original modules/HIA identities.
Boolean initialization follows the original main's module order and parses
the exact HIA once. Neither original main nor author file writer is invoked.
All original source16 methods, five/six original observation lists, and actual
interpreter counters are retained without resetting refusal deltas.

These future launcher executions are distinct from the old source qualification.
Boolean's current author and source lock include the previously reviewed
same-value commit alias:17 of the historical 19 files are unchanged and 2
metadata files differ by complete recorded inverses. This candidate does not
claim the old source16 ran against the alias tuple.

## Planned ordinary routes

Hweight uses four [1] records, one flattened word, u64 results, effect 8,
1,312 metadata bytes and no roots. Boolean uses one [6,7] record, four flattened
words, u64 status, effect 14 and 352 metadata bytes. Only Boolean receives
offsets 0..7; Hweight uses the existing scalar offset 0 behavior.

The existing logged Make macro, independent ordinary build/run/saved targets,
and CI steps are retained. Each event keeps its original path list and adds
the same 18 new relevant patterns. The component matrix becomes 27.
No process, workflow, compiler, decoder, gate, load, native call or guest
execution has been performed for this shared candidate. Main publication and
all future execution require the separate reviewed exact requests.
