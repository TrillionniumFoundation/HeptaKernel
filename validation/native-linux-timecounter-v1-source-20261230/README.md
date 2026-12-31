# Linux timecounter v1: reviewed source increment

This delivery publishes the HIA source, original-C comparison fixture and
independent source checks for init, read and cyc2time. **Native qualification is
pending.** It records zero HIA interpreter calls, zero HIA/C compilations, zero
native/original-C target calls and zero guest boots.

## Delivered implementation

The 26 source files total 167,531 bytes. The three HIA exports use the existing
disjoint-view ABI and preserve unsigned 64-bit arithmetic, fractional carry and
the original strict half-cycle comparison. Timestamp data uses a separate
full-width result owner. The [component contract](../../docs/native-linux-timecounter-v1.md)
describes ownership, canonical state and pre-load refusal.

The C fixture retains fifteen complete files from gregkh/linux commit
7595a62d45ee1a2297eafa5f2ef5d0a45142d84d (38,603 bytes) and thirteen original
regions (2,300 bytes). Its real original C structures and signatures remain
intact. A real callback records its actual invocation count and returned sample.
Read/query C returns are separate from the independently retained result owner.

The C wrapper reconstructs local C structures from each side's actual
serialized owner on every call. This delivery does not claim persistent
original C structure addresses, hardware sampling or atomic publication.
The C build contract includes -fvisibility=hidden and still requires the first
real builds and exact ELF verification.

## Completed source checks

The [first preflight report](first-preflight/report.json) retains the actual two
Python test processes: ten original-source checks and twelve independent-model,
owner and source-structure checks. Their complete stdout, stderr, process
records and 26-file before/after identities are retained. All source bytes and
modes remained equal.

The [independent peer review](independent-review/peer-source-review.json) is
CLEAR_SOURCE. The [root algorithm review](independent-review/source-algorithm-review.md)
and [upstream source proof](independent-review/original-source-proof.json) add
independent complete-byte retrieval and fourteen Git-tree checks binding all
fifteen files to the fixed upstream commit. The thirteen extracted regions
match their original bytes, lines and translation-unit offsets.

The [three boundary witnesses](independent-review/boundary-witnesses.json)
include unsigned backward fractional underflow and the exact half-cycle
boundary. They are analytic expected values, not native observations.

## Planned first native campaign

These figures describe the frozen catalog and are **not execution results**.

| Planned category | HIA calls | Original-C wrapper calls |
| --- | ---: | ---: |
| Ordinary correct cases | 5,421 | 4,960 |
| Twenty retained steps | 20 | 18 |
| Fourteen incorrect-subject witnesses | 14 | 13 |
| Protected allocated cases | 42 | 24 |
| Shape-invalid null-pointer cases | 287 | 0 |
| Total | 5,784 | 5,015 |

The ignored-state-version witness is a HIA canonical-domain control and skips
original C. The future runner must observe each side's actual state, preserve
independent result owners and record actual C callback traces. Original-tool
HIA builds, stack checks, two original-C builds, native/protected acquisition,
incorrect-subject detection and saved observation review remain pending.

## Retained source material and history

The [source archive](timecounter-source-only-r1.tar.xz) is 49,688 bytes with
SHA-256 `1dbb3070c00b96eb8056af4c996ef37a6b71c7cb6b8f322e87e1f316e435fd11`.
Its [complete member and live-file readback](source-archive-readback.json)
records source-only file checks. The [handoff](source-only-handoff.json) retains
the first source results and planned counts.

The [environment recovery history](environment-recovery/source-cache-history.json)
preserves cached source inputs, the first duplicate-variable source correction,
failed file-materialization attempts and recovery after the temporary executor
root disappeared. Recovery reproduced source text and matched recorded
identities; it did not reconstruct old native or test results.

The default runtime104, the cpumask qualification inputs and the existing whole
Linux acceptance ledger remain unchanged. This source increment carries no
new kernel runtime or whole-system completion credit.
