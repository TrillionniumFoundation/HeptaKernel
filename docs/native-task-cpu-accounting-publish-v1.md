# Native ordinary CPU/accounting publication v1

This component connects the supplied-value CPU interval owner to the existing
serialized accounting owner. It is an ordinary-buffer composition. It does
not acquire a clock, authenticate current, implement scheduling, update
runtime108/runtime109, or qualify real process CPU time.

The immutable source ABI keeps source-candidate flags. Actual execution
status belongs to the native report and saved replay for this exact source,
compiler, object graph and input closure.

## Three-root ABI

`native_task_cpu_accounting_publish_v1(request48, cpu_owner128, workspace928)`
returns a complete u64 status. Its readbuf/readbuf/mutbuf signature uses six
SysV AMD64 register words.

request48 consists of six little-endian u64 words:

| Offset | Meaning |
| --- | --- |
| 0 | version 1 |
| 8 | tid, also accounting pid |
| 16 | task incarnation |
| 24 | expected CPU revision |
| 32 | clock incarnation |
| 40 | expected accounting revision |

The first 40 bytes are the exact original CPU snapshot request. The two
revisions remain independent and are never substituted for the clock
incarnation. All supplied handles remain equality values, not authority.

workspace928 has four complete disjoint regions:

| Range | Meaning |
| --- | --- |
| [0,328) | Public accounting owner |
| [328,392) | Private CPU snapshot64 |
| [392,600) | Private publication request208 |
| [600,928) | Private staged owner328 |

The whole 928-byte allocation must exist. An older allocation cannot be
enlarged by changing a declared length. The CPU and request roots must
remain stable, and the mutable allocation must be disjoint from all inputs.
Serialize the entire call and exclude observers of partial publication.
The ordinary module supplies neither physical ownership nor a lock.

## Transaction and complete provider reuse

The graph retains the entire original CPU interval object and entire
accounting-owner object, including every original export and helper. It
imports only the existing CPU snapshot and accounting publish functions.
It does not trim either provider to the functions reached by the new export.

All three exact shapes are checked before payload access. The original CPU
snapshot validates the complete CPU state, version, identity, clock and
revision, and writes only private snapshot64. Its full u64 zero is required
before staging an accounting request. All loans end before branching.

The bridge copies the complete public owner into staged owner328, copies
the current full SELF raw88 and CHILDREN raw88 records into the private
request, and replaces only the own user/system nanoseconds. Original
accounting publish validates the complete staged owner, full SELF/THREAD
equality, identity, revision, headroom and payload headers before its writes.

Only the complete u64 zero returned by that publication authorizes copying
the staged 328 bytes back to public owner. Every nonzero provider result is
returned unchanged. A local shape refusal is 1. These are component status
values, not a new Linux errno policy.

All refusals preserve public owner328. Private bytes may change after a
callee has run, including when a controlled callee writes valid results and
then returns a nonzero status. Read roots always remain unchanged. A shape
refusal preserves the whole workspace. Bytewise final copying is not atomic
publication and does not promise rollback after an arbitrary memory fault.

## CPU mapping and retained fields

| Value | CPU state | Snapshot | Publish request | SELF owner | THREAD owner |
| --- | ---: | ---: | ---: | ---: | ---: |
| user ns | 56 | 0 | 48 | 80 | 256 |
| system ns | 64 | 8 | 56 | 88 | 264 |

The separate IRQ and off-CPU buckets are excluded from those two fields.
All non-CPU own raw88 fields retain their existing complete bytes, and the
entire children raw88 is retained. The original provider copies one complete
own record to both SELF and THREAD. Only public ranges [32,40), [80,96), and
[256,272) may differ on success: revision and the two CPU pairs.

This module does not collect page faults, I/O, memory high-water marks,
context switches, or child accounting. Preserving supplied values does not
qualify their production provenance.

The CPU owner is read-only in this call. Snapshot accepts EXITED and an
exhausted CPU revision without extrapolating time. Accounting revision
increments once on success and cannot wrap past UINT64_MAX. A repeated
publication of the same CPU revision is allowed with the current accounting
revision; there is no deduplication or last-published CPU-revision record.

## Full-width numeric domain

Both CPU words are copied as full u64 nanoseconds without addition,
rounding, saturation or narrowing. A canonical CPU owner proves the
nonwrapping conservation relation across user, system, IRQ and off-CPU.
No new signed-range restriction is introduced here.

The frozen raw-rusage projection interprets each low64 ns word as signed
s64. Values at or above 2^63 can therefore project as negative Linux time.
The qualification includes those values to prove exact transport; it does
not call them nonnegative real CPU time. A production nonnegative-time
claim requires its own producer domain/lifetime proof or a separately
specified bounded policy.

A refused clock conversion or CPU update cannot be repaired by publishing
an older valid-looking record. Future protected transport must check every
stage's complete status and maintain the real task/clock lifetime. The
preceding CPU update and this publication are separate transactions.

## Native qualification

The native runner compiles each complete source twice with an empty PATH
under the locked disjoint compiler, admits all three complete objects with
the unchanged native prelink gate, and links a complete shared image.
The expected complete graph has three objects, seven exports, nine ABI
records (including the two imports), and two external call relocations.

Build replay independently reads compiler qualification and input identities,
all saved source bytes, complete objects, ABI metadata, the sealed gate
receipts, exact linked text with applied relocations and alignment padding,
and all exported call graphs. The unchanged stack policy requires three
times the complete CALL-inclusive bound plus 4096 bytes, within 65536.
The full combined graph is measured; standalone provider bounds are not
added or reused as the bridge's bound.

Every actual target invocation records its status, argument addresses,
declared lengths, seeds, complete before/after allocations and external
guards before the independent mathematical acceptance check. Invalid
length cases use real resident allocations; no invalid-pointer,
protected-page or guest experiment is part of this task.

The new oracle composes the two already independent Python record models
and directly constructs the complete expected byte records. It imports no
author, HIA parser, build support, compiler or native target. The ordinary
bridge cases cover complete-record preservation, both revisions, identity
and clock widths, all CPU phases, every owner-header family, raw headers,
complete SELF/THREAD consistency, zero state, shapes, full-u64 counters
and validation priority.

Two histories retain actual CPU and workspace allocations. One invokes the
original native CPU/accounting initializers, seeds supplied resource values
through original publication, then invokes original CPU updates and the new
bridge through USER, IRQ, KERNEL, OFF_CPU, zero interval and EXITED. The
accounting initializer/publisher receives the real 328-byte prefix of the
same 928-byte allocation; the observer captures all 928 bytes and guards.
Only read-only request/configuration allocations are explicitly replaced.

The second history starts from clearly labeled supplied upper-bound states
and retains their actual allocations while CPU and accounting revisions
exhaust independently. It does not pretend that billions of preceding
updates were executed. Counts distinguish new bridge calls from original
provider-support calls used by these histories.

Four separate controlled graphs change only one selected provider's
success-return constant after its original stores:

| Controlled complete provider | Forced full-u64 status |
| --- | ---: |
| CPU snapshot | 4294967296 |
| CPU snapshot | 4294967304 |
| Accounting publish | 4294967296 |
| Accounting publish | 8589934517 |

All original functions, checks, stores, exports, metadata and unchanged
provider objects are retained and rebound. Controlled graphs have a separate
schema and cannot be passed as a production build. The loaded complete text
is compared before and after execution. These are ordinary status-provider
checks; they contain no privileged, memory-fault or guest execution.

## Commands and saved replay

Build and execute with the already qualified compiler paths:

```sh
python3 -I -S -B tests/test_task_cpu_accounting_publish_v1.py \
  --core-compiler /absolute/path/to/core/native-compiler-rebuilt-2 \
  --disjoint-compiler-dir /absolute/path/to/disjoint \
  --output /absolute/new/output
```

Strict saved replay:

```sh
python3 -I -S -B tests/test_task_cpu_accounting_publish_v1.py \
  --verify-only /absolute/native/output/report.json
```

Saved-record consistency checks:

```sh
python3 -I -S -B tests/test_task_cpu_accounting_publish_v1.py \
  --saved-checks /absolute/native/output/report.json \
  --output /absolute/new/saved-checks-output
```

Saved modes explicitly forbid ctypes.CDLL target loading. They rebuild the
expected histories from their independent fixtures, require the same real
allocation addresses throughout each history, check all captured bytes,
and re-read the complete original object/source/tool chain. No compiler,
native target or guest is invoked by saved replay.

The validation archive must retain all command/stdout/stderr receipts,
original attempts, frozen input closure, complete objects/shared images,
loaded text and raw observations. Member byte/mode/SHA256 readback belongs
to the archive receipt. Neither this source document nor a Python-only
reference pass is native qualification.

## Remaining production integration

This component supplies an ordinary publication transaction only. It leaves
protected current identity, boot-issued clock incarnation, live HPET and
mode hooks, actual non-CPU accounting, physical allocation/mapping, complete
production stack proofs, final syscall/usercopy integration, and guest
qualification to separate composed work. No existing runtime default or
SELF/THREAD ENOSYS behavior is changed here.
