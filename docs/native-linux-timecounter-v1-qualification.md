# Timecounter native differential qualification candidate

This additive driver qualifies the published sampled-cycle boundary in
`src/linux_timecounter_v1.hepta`. The source-only batch at
`4ea62c7d7876a94abe929f13b4ab69de5dead108` remains unchanged.
This document describes an **unexecuted native qualification candidate**.
It does not upgrade its source-review or model-test evidence into machine
execution evidence. Root coordinates the first run on the existing qualified
desktop; preparing this source does not start it.

## Exact contracts

The three HIA exports consume four, five and five physical words. Init has a
readonly request and an exclusive mutable serialized state. Read exclusively
owns the state and result; cyc2time queries a readonly state and writes its
separate result. Both complete owners are caller-disjoint. Raw scalar arguments
and every observed HIA return remain full unsigned 64-bit values.

A successful HIA call returns status zero. Read and query publish the full
timestamp in eight little-endian result bytes, so every timestamp bit pattern,
including the refusal code, is representable independently of status.

The C reference retains all 13 exact original regions, the two actual original
structures, and the three original function signatures. The fixed upstream is
gregkh/linux at 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d.
The bridge receives actual serialized owner bytes and rebuilds the original C
structures on its stack for each call. Retained identity belongs to the actual
serialized owners; no persistent original-C struct address is claimed.

Init is a genuine void C call. Read/query return unsigned long long, preserved
without masking. The original cyclecounter callback is actually invoked by
init/read. A separate 16-byte C allocation records its actual count and last
returned sample. Query records zero callbacks. Neither the HIA state nor a
model supplies those observations. Every C root and the trace have eight-byte
projection alignment; complete internal padding and external guards are saved.

The original C ABI does not receive the HIA result-owner pointer. That C
fixture owner therefore remains its own unused actual history across retained
calls. The driver never initializes it from a previous HIA result.

## New source roles

| File | Responsibility |
| --- | --- |
| tests/linux_timecounter_v1_native_reference.py | Two fresh GNU C builds, seven actual compiler-driver processes, exact dependency/ELF/file-only review |
| tests/linux_timecounter_v1_native_adapter.py | Typed ABI, physical owners, callback trace, complete saved rows and retained transitions |
| tests/test_linux_timecounter_v1_native.py | Original HIA compilation, sealed loads, actual invocation journals, protected child and audited saved replay |
| tests/test_linux_timecounter_v1_native_contract.py | Explicitly synthetic pure-record contracts; no target allocation or call |
| tests/test_linux_timecounter_v1_native_reference.py | New builder/file-verifier contracts; never an original-C target campaign |

## Planned inventory

The published catalog plans 5,421 ordinary correct cases, 20 retained calls,
14 returning incorrect-source witnesses, 42 protected cases and 287 raw NULL
metadata refusals: 5,784 HIA calls total. The corresponding C plan is 5,015
calls. One wrong-source witness deliberately ignores the state version; its
correct contract rejects the owner and skips C. The other thirteen incorrect
witnesses have admitted original-C comparisons. These are planned counts.

Fifteen HIA modules each retain all three exports. Each uses two original
subject compiler invocations and one original prelink-gate compiler invocation.
The resulting plan is 45 compiler attempts, fifteen native admission gates
and 45 reconstructed export stack proofs. No compiler replacement or weakened
stack budget is introduced. The C campaign builds two fresh complete shared
libraries; version/four helper probes and those two compilations are recorded
separately as seven compiler-driver processes.

The protected worker contains all guard-page and raw metadata calls. Every
reported physical span includes both guard pages. Zero C calls are manufactured
for invalid state or raw NULL cases. The twenty-step retained sequence preserves
each side's actual previous owner bytes plus only explicit caller assignments.

## First execution

The coordinator first stages the complete source closure and the unchanged
qualified core/disjoint tool directories on the original desktop. The runner
does not restore, requalify or execute any unrelated historical campaign.
The 22 previously completed source-only tests are not rerun as new evidence.
Only new native-reference and synthetic native-contract tests belong to the
new preparatory gate. Their stdout/stderr, commands and completion must be kept.

The CLI requires isolated Python without site or bytecode writes:

```sh
python3 -I -S -B tests/test_linux_timecounter_v1_native.py --plan
python3 -I -S -B tests/test_linux_timecounter_v1_native.py --build --core-compiler "$CORE_COMPILER" --disjoint-compiler-dir "$DISJOINT_COMPILER_DIR" --output "$FRESH_BUILD"
python3 -I -S -B tests/test_linux_timecounter_v1_native.py --run "$FRESH_BUILD/report.json" --output "$FRESH_NATIVE"
python3 -I -S -B tests/test_linux_timecounter_v1_native.py --replay "$FRESH_NATIVE/report.json" --output "$FRESH_REPLAY"
```

Each output must be a fresh external directory. The coordinator captures the
outer command, PID, start/terminal state, complete stdout/stderr and cleanup.
The C builder and protected child also persist their own process receipts.
Compilation attempts, completed modules, admission-gate calls, library-load
attempts and successful sealed constructions remain separately attributable.

The optional workflow is manual-only and runs only the two new source-contract
suites and the planned inventory. It does not compile or acquire native targets.
It requires a deliberately configured self-hosted runner; this source does not
claim one is registered. There are no push, pull-request or scheduled triggers
and no token write permission. Native first execution remains the desktop
coordinator's explicit sequence above, with its own outer process captures.

## Saved evidence boundary

Every actual entry records attempt/return events with its real signature and
arguments. Complete serialized roots, the C trace, allocation geometry,
guards, input source identities and sealed file/text bindings are checked
before/after every call. All actual calls, skips, callbacks, retained
transitions and operation totals are reconstructed from those records.

Saved replay uses the unchanged ReplayAudit guard. It allows only the original
static decoder over the fifteen bound HIA shared libraries. The verifier calls
that decoder three times per module, planning 45 decoder attempts. Compilation,
target entries, library loads, buffer allocation and guests are denied.
The C verifier is pure saved-file/ELF parsing. Saved-corruption controls must
reject altered typed events, state/trace bytes, guards, padding, returns,
raw metadata and retained owner histories.

No hardware counter reader, calibration, locking, CLOCK_MONOTONIC syscall,
atomic publication, SMP support or default runtime integration is established
by this boundary. Full Linux acceptance remains HOLD.
