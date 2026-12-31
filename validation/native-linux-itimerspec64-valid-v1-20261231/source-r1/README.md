# itimerspec64_valid: completed source qualification

The HIA implementation, exact original-C provenance and focused source tests passed their first execution. The next qualification stage is native compilation and original-C/HIA machine-code comparison.

| Check | Actual result |
| --- | --- |
| Author check | SOURCE_BOUND; exit 0; 2 functions, 12 blocks, 51 instructions |
| Original-C provenance tests | 16 passed; 0 failures/errors |
| Focused case and text-VM tests | 13 passed; 0 failures/errors |
| Bounded HIA text invocations | 224 checked and returned |
| Source IR steps | 59,124; bound 1,024 per invocation |
| Actual source byte loads/stores | 3,984 / 0 |
| Complete owner comparisons | 180 |
| Retained-owner steps/transitions | 12 / 11 |
| Deliberately wrong implementation witnesses | 12 exercised |
| New native HIA/C calls, compilers, decoders, library loads, guests | 0 |
| Old test suite invocations | 0 |

All 20 explicit source inputs (205,361 bytes) were materialized in a fresh worktree with their frozen byte and mode identities. The test reports record unchanged source bytes after execution. Preparation and independent review are preserved as history; they are not substituted for these completed results.

## Kernel semantics

The public HIA entry takes a read-only captured view and returns a complete u64 status. It accepts exactly 32 resident bytes. Every other capture length returns encoded -EINVAL before any source byte read. For the admitted shape, the four signed64 fields are read in little-endian order: interval seconds/nanoseconds, then value seconds/nanoseconds. Seconds must be nonnegative and nanoseconds must be below one billion after the original unsigned-long64 conversion.

The length branch dominates every helper call. Each helper reads eight consecutive bytes and shifts only by 0 through 56, reconstructing its field word without an out-of-range access under the admitted resident-view precondition. A signed64 seconds value is nonnegative exactly when its raw word is below 2^63; the original nanoseconds check is exactly a raw unsigned word comparison against 1,000,000,000. The resulting source predicate therefore equals the conjunction of the two original normal timespec-validity predicates. No strict or settod ceiling is added.

The executed source checks include field boundaries, negative seconds, negative and wide nanoseconds, every HIA byte phase, refused resident lengths, modeled raw-length metadata, retained owners and twelve returning incorrect variants. Raw metadata above Python's len limit remains a model/source condition until the later native stage.

## Evidence

- [Qualification summary](qualification.json)
- [Original-C provenance test report](reports/reference-source-tests.json)
- [Full bounded text-VM observations](reports/cases-source-tests.json)
- [Author output](captures/author/stdout)
- [Author process record](captures/author/process.json)
- [Provenance-test process record](captures/reference-tests/process.json)
- [Case-test process record](captures/cases-tests/process.json)
- [Frozen source manifest](preparation/source-preparation-manifest.json)
- [Complete preparation and review history](preparation/source-history.json)
- [Exact materialization record](preparation/materialization-receipt.json)

The six original Linux files, nine exact definition regions and genuine bool C wrapper are retained. The source-only phase made no C compilation or call. Physically read-only mappings, aligned native C pointers, sealed machine text, protected children, native rejection controls and saved native replay remain the next stage. Default kernel adoption remains false and full Linux acceptance remains HOLD.
