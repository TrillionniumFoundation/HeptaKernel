# Native qualification of the atomic32 derived and conditional extensions

This campaign qualifies the existing six derived and six conditional HIA
interfaces against retained, unchanged Linux C on an x86-64 LP64 host. The
source interfaces, their ABI manifests, finite plans, original C extractions,
CAS32 provider, and existing build gates are preserved. The new work is the
native transport, the qualification driver, independent saved-data replay, and
the retained evidence capsule.

The complete results and revision history are in
[`validation/native-linux-atomic32-extensions-v1-20270101/`](../validation/native-linux-atomic32-extensions-v1-20270101/).
The ordinary-source ABI files remain the exact original inputs, including
their historical unexecuted-plan fields. Execution results belong to this
campaign's reports.

## Interfaces and original-C binding

| Object | Symbol | Retained Linux interface |
| --- | --- | --- |
| Derived | `f0` | `raw_atomic_inc_return` |
| Derived | `f1` | `raw_atomic_dec_return` |
| Derived | `f2` | `raw_atomic_fetch_inc` |
| Derived | `f3` | `raw_atomic_fetch_dec` |
| Derived | `f4` | `raw_atomic_andnot` |
| Derived | `f5` | `raw_atomic_fetch_andnot` |
| Conditional | `f0` | `raw_atomic_fetch_add_unless` |
| Conditional | `f1` | `raw_atomic_add_unless` |
| Conditional | `f2` | `raw_atomic_inc_not_zero` |
| Conditional | `f3` | `raw_atomic_dec_if_positive` |
| Conditional | `f4` | `raw_atomic_inc_unless_negative` |
| Conditional | `f5` | `raw_atomic_dec_unless_positive` |

The transport includes each existing `original-functions.inc` unchanged and
checks its hash against the corresponding ABI manifest. The retained full
fallback file, x86 atomic header, and six required Linux headers are also
bound by their recorded identities. The existing atomic32 core driver's
explicit userspace shims provide types, compiler definitions, and the locked
coherent-memory environment; they do not replace the selected Linux bodies.

The original C is compiled with `-fwrapv`, `-fno-strict-aliasing`, and the
recorded warning, linking, and pthread options. Static assertions require
four-byte `atomic_t`, four-byte `int`, exact counter layout and alignment,
eight-bit bytes, and the host's LP64 representation. Scalar transport takes
the low 32 bits, transfers signed bit patterns with `memcpy`, and converts
integer results to zero-extended low-32 wire values. The void `andnot`
interface has the declared zero wire result. Original C is never called on
misaligned storage.

## Admission and the r2 correction

Both positive objects were built twice by the fully restored CAS32 r2
provider. The two compiler outputs for each object must be byte-identical.
The existing provider qualification and all 1,793 retained provider files
are admitted with the unchanged validator. The positive derived object has
six actual DWORD locked `cmpxchg` sites and the conditional object has eight;
each site's CAS return normalization is required. The six public exports,
build stages, exact inputs, object streams, linked `.text`, and tool
identities are checked before native calls and again after the worker.

The first native campaign, r1, completed successfully and its two independent
saved-data replays also passed. Its original reports, observations, source
snapshot and every original artifact remain intact. Review identified
specific gaps in the observer's admission and journal closure. Revision r2
adds these checks and reruns the same native plans:

* The reported compiler directory must be absolute and equal to the admitted
  directory. Its compiler path must be exactly `<directory>/compiler`, and
  its actual bytes and recorded identity must equal the qualified provider.
* Both plan sources must match their existing ABI size and SHA-256 pins.
  The derived expanded plan must also match its existing 669,408-byte
  expansion pin. The conditional ABI has a source pin; its expanded-plan
  identity is additionally recorded without inventing a historical ABI pin.
* A journal has exactly one header, and it must be the first record. It binds
  the r2 observer, component, full plan and admitted plan identities.
* A successful terminal must be the final record. No later record is
  accepted, and an earlier `worker_failure` prevents a successful terminal.
  Missing terminal evidence remains incomplete, with unknown final counts.

The r1 PASS records are historical observations of the r1 observer. They are
not rewritten to claim that r1 performed the additional r2 checks.

## Native observations and accounting

Each sequential comparison uses a complete 4,096-byte shared page. Its
counter starts from the declared bit pattern; all other bytes have a
deterministic nonzero pattern. The page is surrounded by two actual
inaccessible pages. The complete writable page is retained before and after
each selected call, and the guard mappings and permissions are recorded and
checked before and after the worker. Boundary cases put the counter at
offsets zero and 4,092.

The parent compiles and admits artifacts. A separate worker loads each HIA
or original-C library from a sealed `memfd`. It saves the loaded RX text,
checks the bytes against ELF `.text`, and binds every invoked function
address to its corresponding ELF symbol. Loaded text is saved and checked
again after execution. Controls receive the same image binding.

| Observation in each completed revision | Derived | Conditional |
| --- | ---: | ---: |
| Planned sequential pairs | 3,290 | 4,424 |
| Added protected-boundary pairs | 12 | 12 |
| Eight-pthread trials per side | 20 | 16 |
| Normal parallel returns per side | 12,400 | 4,096 |
| Correct HIA normal returns | 15,702 | 8,532 |
| Original-C normal returns | 15,702 | 8,532 |
| Incorrect-control HIA normal returns | 2 | 3 |
| Total HIA normal returns | 15,704 | 8,535 |
| Separate expected misalignment SIGILL observations | 18 | 18 |

An HIA return count includes the selected API only after that API actually
returns. It does not count internal CAS attempts, internal calls, planned
calls, or expected SIGILL terminations. There are 24,239 HIA normal returns
and 24,234 original-C normal returns per completed revision. Five of those
HIA returns belong to deliberately incorrect controls. The 36 misalignment
SIGILL observations per revision are separate. No original-C misalignment
call is included.

Each parallel trial creates eight native pthreads. A mutex/condition start
barrier releases them together. Threads call native function pointers
directly. Each thread retains every return value and publishes a count only
after the selected function has returned. Full return arrays and counts are
backed by a shared file, retained separately, and checked against the journal.
The workers join before the full counter page is observed.

The checker verifies final counter and neighbor bytes, the exact return
multiset, and per-thread order against the declared trace. For the derived
distinct-bit `fetch_andnot` case it reconstructs the complete 32-step serial
chain from the observed old values and each thread's individual mask, ending
at zero; it does not infer success from the final counter alone. Conditional
cases retain signed-boundary, exclusion, boolean, zero-addend, and truncation
semantics from their existing plan.

An attempted record is durably written before each call. A returned record
is written after actual return, followed by the full-page observation.
Missing return/observation or a worker without a successful final terminal
does not produce a completed PASS or a fabricated zero count. Reports leave
final native counts unknown and preserve available lower-bound observations.

## Deliberate errors and saved-data controls

Five incorrect HIA implementations are compiled with the same original
builder and fully admitted provider. Each is compiled twice, and all ten
control compiler outputs per revision are retained. No original source is
overwritten. Their real native observations detect:

| Component | Incorrect behavior | Observed witness |
| --- | --- | --- |
| Derived | Return old value for increment-return | Wrong returned scalar |
| Derived | Return the unmasked wide decrement result | Nonzero upper 32 result bits |
| Conditional | Compare an unmasked exclusion operand | Wrong exclusion outcome |
| Conditional | Return false for allowed zero addend | Wrong boolean result |
| Conditional | Test the old sign before decrement | Wrong counter bytes at `INT_MIN` wrap |

All raw incorrect observations remain in the journal as semantic mismatches.
The campaign PASS requires their detection; it does not relabel an incorrect
implementation as correct.

The r2 saved-data control driver performs no subject calls, library loads,
compiler invocations, process launches, or guest execution. It rejects
three altered compiler claims, an altered ABI plan-source pin for each
component, the altered derived expansion pin, and seven journal mutations
per component. The journal mutations remove, duplicate or reorder the
header; move the terminal before observations; append failure after the
terminal; insert failure before it; or remove it. Every mutated journal is
fully retained with a valid recomputed sequence/hash chain, so rejection
tests the stated semantic constraint. The missing-terminal case remains
`INCOMPLETE` with unknown final counts. The originals remain unchanged.

Independent replay reads the exact saved pages, return arrays, traces and
source/provider bindings. An audit hook refuses library loading, symbol
lookup and process execution. Replay adds zero native calls and zero
compilations. Its PASS reports are separate from the original native runs.

## Reproduction and retained scope

The capsule contains the complete two positive builds, all r1/r2 native
artifacts and incorrect-control builds, both revisions' source closures,
the original provider tree, four independent replay reports, and the r2
saved-data mutation inputs and outcomes. Its manifest names every member,
size, SHA-256, mode and original location. The separate archive checker
rereads every payload, verifies original r1 preservation and both immutable
source closures, and cross-checks the retained reports. An archive check
does not execute or replace native semantic replay.

The capsule README gives the exact commands, path restoration requirements
and observed archive identity. Original absolute paths are preserved in raw
records. Replaying r1 requires its saved `source-r1` observer; the current
working observer is r2. Neither set of raw reports is edited to fit a new
path or observer revision.

This closes the finite host-native original-C comparison for these twelve
interfaces under the declared coherent writable-memory and alignment
contracts. It does not establish general LKMM equivalence, fairness or
lock-free progress bounds, pointer lifetime, MMIO behavior, IRQ/NMI safety,
default-runtime adoption, guest integration, or complete Linux replacement.
Those remain separate acceptance obligations; this campaign records zero
guest executions and keeps full Linux acceptance at `HOLD`.
