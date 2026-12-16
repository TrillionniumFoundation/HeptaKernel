# Bounded source-model checks for MM policy metadata

This package records actual Python source-model observations for two frozen HIA
metadata components. The bounded interpreter parses HIA as data and performs
explicit integer, control-flow and bytearray operations. No HIA text is passed
to Python `eval`, `exec` or `compile`. No native component, compiler, linker,
library loader, guest or privileged provider is executed by these checks.

The recorded result is `SOURCE_MODEL_CHECKS_PASS`. It describes the enumerated
inputs under this explicit model. It does not establish native behavior,
compiler correctness, full HIA semantics or a proof for every possible input.

## Fixed analysis sources

`tools/check_mm_policy_source_model.py` contains the parser, interpreter,
independent snapshot oracle and calibration controls. Its frozen Git blob is
`17640f77dd5ccaeb1a67042ca2006145cf1b286d`, 44,786 bytes, SHA256
`df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b`.

`tools/check_mm_policy_source_cases.py` contains a separate high-level ELF and
observations oracle for the 192-byte payload. Its frozen Git blob is
`595e7d86152a18ba4cf63792ba8a0ac47469399e`, 19,422 bytes, SHA256
`6a2bf6bc8fd04afbbd085972e5153ef92f088d8b4ac1e5a5892aa478e81271ba`.
This driver reads the model once, checks its complete byte count, SHA256 and Git
identity, then loads those same verified **Python analysis bytes** directly.
It does not hash one file and subsequently import an unchecked cached module.
The HIA source remains input data for the explicit parser throughout.

Both files are frozen independently. Adding a later component driver does not
change the model or relabel an earlier execution under new analysis bytes.

## Model operations and rejection boundaries

The parser accepts the fixed ASCII `hia-asm.v1` link-views header, explicit
exports, typed functions, block parameters, assignments and terminal
branch/jump/return instructions. It resolves every block-local operand,
internal call signature and edge argument type. Duplicate JSON attributes,
duplicate SSA definitions, missing targets, unknown operations, external
imports, unsupported types/effects and recursive internal call graphs are
refused before the interpreter starts a component call.

The chosen integer model uses unsigned `u8`, `u16`, `u32`, `u64` and 64-bit
`usize`, with a separate Boolean type. Wrapping addition, subtraction,
multiplication and casts truncate to the destination width. Comparisons are
unsigned. Checked shifts require a count smaller than the operand type width;
left shifts then discard high bits and right shifts are logical. Select uses
the explicit condition, true value and false value order.

Each jump evaluates all incoming arguments before replacing the destination
block's local environment. Internal calls use separate model frames. The
interpreter counts function entries, block entries, operations and terminators
against a per-call maximum of 2,000,000 steps and a call-depth maximum of 32.
Source size is capped at 1 MiB, with at most 128 functions, 1,536 blocks and
8,192 statements. These are model limits; they do not change any compiler or
runtime budget.

Views refer only to allocated Python `bytearray` storage with an explicit
bounded start, extent and permission. Byte loads and stores check relative
offsets. Readonly roots may overlap; any overlap involving a mutable root is
rejected as a caller-contract violation before component interpretation. Local
loans track their parent, active state and owning model call frame. Use of an
ended loan, use of a parent while its child is live, overlapping mutable
siblings and returning with a live local loan are refused.

This is deliberately a restricted operational model. Its operation checker is
not complete HIA effect inference: it does not independently establish that
every potentially trapping operation declares `trap`. The frozen components
declare their read/write/trap effects, and released compiler admission remains
a separate obligation. Generic range-loan controls exercise the model's own
bounds and ownership rules; they do not establish that those fixtures are
admitted by the frozen link-views compiler or that native range loans work.
Some model refusals, including conservative treatment of parent access with
live loans, are stricter than a complete language implementation.

The retained compiler authoring source used as a read-only lowering reference
is Git blob `834634b9b6b07982aac32a084620ca3c4ba36b6b`, 112,764 bytes,
SHA256 `a1c1ec408e1213c5b1effbdbca3c174ef8fcf36d984749f9b6d5f3b36c7da1a0`.
The evidence directory binds complete source identity and exact excerpts for
edge temporaries, type-width normalization, unsigned comparisons, shifts,
select, buffer bounds and loans. The reference is never executed in this
review. It supports the chosen source model and does not prove correspondence
between the model and every generated machine instruction.

## Recorded campaigns

| Observation | Snapshot calibration | MM payload |
| --- | ---: | ---: |
| Component export source-model calls | 575 | 1,478 |
| Success returns | 128 | 518 |
| Refusal returns | 447 | 960 |
| Complete output bytes compared | 59,696 | 283,584 |
| Readonly bytes compared | 45,920 | 6,897,411 |
| Guard bytes compared | 69,000 | 177,360 |
| Largest case step count | 4,331 | 10,044 |
| Largest case call depth | 3 | 5 |
| Native component entries | 0 | 0 |
| Compiler/linker/guest invocations | 0 | 0 |

The snapshot calibration additionally runs 44 evaluator controls: 21 accepted
model calculations and 23 explicit model/parser refusals. These check wrapping
arithmetic, the unsigned high bit, shift limits, casts, select, parallel edge
arguments, calls, step/depth budgets, view offsets, readonly aliasing, mutable
alias refusal, loan lifetime and fail-closed syntax. They are counted
separately from the 575 component export model calls.

### Snapshot calibration

The source is the frozen `native_disk_init_data_rlimit_snapshot` component,
Git blob `5f0de1dd78f4189aa21054321212dd1a2181a488`, source SHA256
`58c4dcf6b7065334667b771da213e9be1ebccc1bac2ae7536209bfcac19feaf7`.
Its independent oracle uses Python tuple and byte operations to construct the
entire 104-byte expected record. It does not import the author or invoke the
HIA validator as its expected-result function.

Cases include all 64 bit positions in each of the eight brk words, a Cartesian
set of soft/hard limit boundaries, exact shape refusals, maximum readonly brk
epoch, and overwritten output poison patterns. The status counts are 128
successes, 9 shape refusals, 417 brk-state refusals and 21 limit-pair refusals.
The oracle explicitly distinguishes byte-valued limits from the historical
absolute break-address ceiling, allowing a valid `(0,0)` limit snapshot with
nonzero addresses and current use.

### MM policy payload

The source is the frozen `native_disk_init_mm_policy_payload`, Git blob
`1bac77bc92323f375e7e7fe0fe8924078b16ceb1`, source SHA256
`4ec25ede8ea0310e5cdea856f8c0c10ec143d4f9d0d908721990bb4b92f7acbb`.
The independent oracle decodes ELF headers as structured Python fields,
checks retained ELF admission rules and the fixed two-segment layout, derives
the six-word ELF accounting record and appends the entire 144-byte observation
record. It separately checks the observation relationships without calling any
subject helper to determine the expected result.

Cases vary every bit of all 18 observation words, both full-width limit pairs,
file-backed lengths separately from memory lengths, ELF/header/layout refusal
paths, exact public shapes, and observation-before-ELF error precedence. The
global epoch cases include representable `(anonymous=MAX, heap=1)` and
`(anonymous=1, heap=MAX)` and rejection of a sum exceeding `MAX`. Tests also
retain a maximum page-count observation with zero byte limit, establishing
only correct metadata representation; no locking admission is performed.

The public source-model campaign reaches the public builder and its ordinary
callees. The private 192-byte format validator is not called by that public
entry and receives no execution credit from these 1,478 cases. Its source and
bounds are examined in the separate static review; a later lifecycle caller
requires its own source-model campaign.

## Evidence custody and reproducibility

Every case compares the complete expected output, the complete readonly
inputs and leading/trailing guards around each allocated root. Every ordinary
refusal must also record zero stores; public shape refusals record zero payload
loads and stores. Success cases must assign every output byte. Each case
includes exact input/output identities, the return status, bounded call/step
counts and a hash of the model's byte access event sequence.

The snapshot keeps all detailed case receipts in `cases.json`; the payload
keeps all compact per-case receipts in `cases.jsonl` and aggregate branch and
function observations in its report. These are actual original raw files,
not reconstructed or rounded through JavaScript numeric serialization. The
delivery manifest supplies each file's length, SHA256 and Git blob. All raw
files were preserved as unreferenced blobs and fetched back byte for byte.

The five source-package files and the Python analysis bytes are read again
before the final report. Case output is read back before the success report is
written, and the final report is itself compared byte for byte after writing.
Fresh output directories prevent accidental substitution of a prior result.

From a checkout containing the exact frozen files:

```sh
python3 -I -B tools/check_mm_policy_source_model.py \
  --snapshot-root . --output FRESH_SNAPSHOT_DIRECTORY

python3 -I -B tools/check_mm_policy_source_cases.py \
  --component payload --source-root . --output FRESH_PAYLOAD_DIRECTORY
```

These commands execute Python analysis code and interpreted HIA operations
over Python bytearrays. They do not execute HIA machine code. A new run is a
new source-model observation and must keep its own exact analysis/input
identities; the saved original reports remain unchanged.

## Authority and integration still outside these checks

The payload's numeric relationships do not resolve a real current task, pin a
task or MM lifetime, authenticate executable ownership, acquire a real guard,
or produce authoritative resource-limit, locked-page or default-locking facts.
Readonly stability and exclusive mutable ownership remain caller preconditions.
Private association counters and canonical Boolean fields are data; they are
not credentials or synchronization.

Sequential bytearray stores do not establish atomic publication, physical
mapping effects, kernel stack bounds, architectural return, Linux syscall
behavior or runtime activation. None of these checks restarts the paused native
shared-VM transaction campaign. Full Linux acceptance remains **HOLD**.
