# time64_to_tm native qualification candidate

This additive pipeline prepares native qualification of the exact HIA boundary
in `src/linux_timeconv_v1.hepta`. The frozen 31-file source batch was published at
`91ff8ce92294775d922e83f9351c5f04e864c6a3`. Its first source-only gate passed:
the author reported nine functions, 38 blocks and four public physical words;
12 provenance tests and 19 model/source-VM tests completed, with 124 completed
VM observations, 553,673 VM steps and 2,740 byte stores. That gate recorded zero
HIA or C compilations, native target calls, decoders and guests.

**The new native pipeline described here is a source candidate.** No native
result is claimed by preparing these files. The coordinator owns the first
new contract checks, original-tool build, native acquisition and separate
audited saved replay. The published source gate is retained as earlier evidence.

## ABI and complete output ownership

The HIA export is
`native_linux_time64_to_tm_v1(result:mutbuf, raw_seconds:u64, raw_offset:u64)`.
Its physical words are the output pointer, captured length, complete raw seconds
and complete raw offset. The captured output length must be between 40 and
`INT64_MAX`, inclusive. A refusal returns `2^64 - 22` before any write; success
returns zero. Every observed HIA return is retained as a complete unsigned
64-bit value. A wrong implementation returning `2^32` cannot become success by
masking its result.

The original C call remains
`oracle_time64_to_tm(time64_t seconds, int offset, struct tm *result) -> void`.
The bridge uses the original signed long long `time64_t`, a signed 32-bit `int`,
and the real original structure. The actual ctypes declaration is
`c_longlong, c_int, c_void_p -> None`. Raw seconds are reinterpreted as signed
64-bit; only the low 32 offset bits are interpreted as a signed value. The
saved C arguments are these selected language values. They make no claim about
unused upper hardware-register bits for the C `int` parameter.

There is one exclusive mutable output owner per side. HIA and C owners are
distinct complete allocations. The HIA view may have any byte phase. The C
transport adds exactly seven owned bytes around its logical fixture so the
actual `struct tm *` is aligned to eight bytes; it retains every padding byte
and the original logical bytes. It does not silently substitute an aligned
HIA allocation for the requested HIA geometry.

The original structure has size 40 and alignment 8 in the fixed GNU LP64
profile:

| Field | Byte offset | Width |
| --- | ---: | ---: |
| `tm_sec` | 0 | 4 |
| `tm_min` | 4 | 4 |
| `tm_hour` | 8 | 4 |
| `tm_mday` | 12 | 4 |
| `tm_mon` | 16 | 4 |
| Padding | 20 | 4 |
| `tm_year` | 24 | 8 |
| `tm_wday` | 32 | 4 |
| `tm_yday` | 36 | 4 |

The HIA contract preserves bytes 20 through 23 and all unused captured tail.
The native comparison records and checks the corresponding actual C bytes
under the selected compiler and flags. This is a specific compiled observation
requirement, not a claim that every conforming C compiler must preserve
structure padding. The full eight-byte signed `tm_year` is compared; large
positive and negative years are never reduced to 32 bits.

## Exact original source and C build

The unchanged original provenance lock binds gregkh/linux commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, 18 complete source files totaling
50,184 bytes, and 21 exact regions totaling 4,365 bytes. The complete original
1,238-byte notice is retained. The assembled translation unit is exactly
8,094 bytes, SHA256
`ace605d002d091330450ec4eda493acfc9eb546d9cce31324c951430e5d3ae4d`.

The additive C builder uses the frozen original flags plus explicit native
hardening. `-fvisibility=hidden` keeps the original helper private while
`oracle_time64_to_tm` alone has the intended public visibility. Both complete
shared libraries must be byte-identical, have the exact export inventory, and
pass the existing original ELF/no-import gate. Actual dependency files,
the compiler, its four resolved helpers, the full controlled environment and
every stdout/stderr capture are retained.

The first native `--run` performs one C reference build containing two fresh
compilations. The compiler version probe, four helper-resolution probes and
two compilations are seven separately captured processes. There is no
additional standalone C preflight in this campaign. C reference construction
and its saved verifier make zero C target calls or library loads.

## New source roles

| File | Responsibility |
| --- | --- |
| `tests/linux_timeconv_v1_native_reference.py` | Exact C build, process provenance, dependency and complete saved-file/ELF verification |
| `tests/linux_timeconv_v1_native_adapter.py` | ABI, actual aligned owners, full observations and retained transitions |
| `tests/test_linux_timeconv_v1_native.py` | Original HIA compilation, sealed loads, acquisition journals, protected child and saved replay |
| `tests/test_linux_timeconv_v1_native_reference.py` | 22 new synthetic saved-file contracts with explicit provenance/ELF test doubles |
| `tests/test_linux_timeconv_v1_native_contract.py` | Synthetic ABI, owner, padding, guard and retained-record contracts |

Synthetic fixtures are labeled as such and forbid compiler/process/target
entry. Their handmade records do not count as native observations. The new
checks do not rerun the frozen 12 provenance or 19 model/source-VM tests.

## Planned native inventory

The frozen catalog and ordered-plan assertion establish the following future
invocation budget. These numbers are not native observations:

| Group | HIA calls | Eligible original C calls |
| --- | ---: | ---: |
| Ordinary correct cases | 10,875 | 10,835 |
| Retained steps | 12 | 10 |
| Independent incorrect modules | 11 | 11 |
| Protected captured views | 35 | 14 |
| Raw NULL metadata refusals | 24 | 0 |
| Total | 10,957 | 10,870 |

The correct source and eleven returning wrong sources produce twelve separate
HIA modules. Each module preserves all nine functions and the one public
export. The unchanged original build uses two subject compiler processes and
one original prelink-gate compiler process per module: 36 compiler attempts,
twelve prelink admission checks and twelve complete export stack proofs.
Attempts and completed modules are recorded separately. No stack limit or
compiler is substituted.

The ordinary process loads all twelve sealed HIA libraries and one sealed C
library. The protected child loads only the correct HIA library and the same
frozen original C artifact into its own sealed mapping. Actual successful
loads and load attempts are independently recorded. If the plan completes,
the invocation journal contains 43,654 exact typed attempt/return events.

All 35 guarded calls and all 24 raw NULL cases occur only in the captured
protected child. The raw cases never allocate owners or call C. Captured
refusals retain real before/after C owners but record `called=False`,
`argv=None` and `value=None`; no C argument pointer or event is fabricated.
All physical overlap checks include the full accessible allocation and both
guard pages. Counters distinguish the actual final 40-byte field boundary
at a guard from a larger captured view with an unused tail.

The twelve-step retained sequence keeps each side's actual physical owner
and structure pointer. Every next-before state is checked against that side's
previous-after state plus only the explicit caller assignments. There are
eleven transitions and three caller-update steps, with six assignment
segments totaling fifteen bytes. Two short captures refuse atomically and
retain the preceding bytes. The driver never copies the catalog or HIA
prediction over the C owner. C alignment bytes remain separately observed
throughout the sequence.

## First execution and explicit routes

The coordinator stages the complete frozen source closure and the existing
qualified core/disjoint tool directories on the selected GNU Linux x86_64
LP64 host. The actual interpreter and C compiler identities belong to this
campaign; a new host is never represented as the earlier desktop environment.
The driver does not download, restore or requalify a compiler and does not
invoke any unrelated campaign. The original 31 source files remain frozen.
Only the new synthetic contracts and the planned inventory belong to this
pipeline's preparatory gate; their first actual process captures must be kept.

The CLI requires isolated Python, no site initialization and no bytecode:

```sh
python3 -I -S -B tests/test_linux_timeconv_v1_native.py --plan
python3 -I -S -B tests/test_linux_timeconv_v1_native.py --build --core-compiler "$CORE_COMPILER" --disjoint-compiler-dir "$DISJOINT_COMPILER_DIR" --output "$FRESH_BUILD"
python3 -I -S -B tests/test_linux_timeconv_v1_native.py --run "$FRESH_BUILD/report.json" --output "$FRESH_NATIVE"
python3 -I -S -B tests/test_linux_timeconv_v1_native.py --replay "$FRESH_NATIVE/report.json" --output "$FRESH_REPLAY"
```

Every output path is explicitly selected and fresh. The coordinator retains
the outer argv, PID, elapsed time, real terminal state and both complete
streams. The C builder and protected child additionally preserve their own
process receipts, cancellation events and bounded process-group cleanup.
Failed or interrupted scopes must not be reported as completed acquisition.

The optional workflow has only a manual dispatch and read-only repository
permission. It runs the two new synthetic suites and `--plan`, not native
build/acquisition/replay. It requires the explicitly labeled self-hosted
qualified-desktop runner; this candidate does not assert that such a runner
is registered. It has no push, pull-request or scheduled trigger and no
implicit tool setup. Its per-command stdout/stderr, PID and terminal records
are uploaded even when a source-contract command fails.

## Saved replay and boundaries

Each actual call binds its full source spec, exact signature, actual arguments,
complete before/after owners, real return and complete sealed file/text
identities. Saved replay reconstructs counts, full signed-year observations,
C skips, protected extents and retained history from those records.

Corruption controls require rejection of typed return substitutions, C `void`
changed to an integer, changed selected signed arguments, false C register
high bits, HIA raw-word truncation, altered aligned pointers, guards, internal
projection bytes, structure padding, full-width years, full incorrect HIA
status, retained assignments and raw owner fabrication. They mutate saved
copies of actual observations; none invokes another target. Every corruption
must change the record or event and must produce a recorded rejection.

The unchanged ReplayAudit permits only the original trusted static decoder
over the twelve bound HIA ELF artifacts. The whole campaign verifier checks
the build once, and each of the two part verifiers checks it once more:
36 decoder attempts are required. These are complete library decodes, not
one process per internal helper. New compilers, target calls, library loads,
buffer allocations and guests are denied. The original-C saved verifier
uses file reads and the existing in-process ELF parser only.

This boundary converts an explicit signed seconds value and offset to
calendar fields. It supplies no hardware clock, monotonic clock source,
timezone database, locking, SMP publication or default-kernel integration.
No existing runtime default or qualified component is changed. Full Linux
acceptance remains `HOLD`.
