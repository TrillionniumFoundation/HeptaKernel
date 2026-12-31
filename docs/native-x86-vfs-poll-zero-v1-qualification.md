# Native qualification for the bounded VFS poll0 entry

This document specifies a new isolated qualification campaign for
`native_vfs_poll_zero_v1`. It does not report a completed native run. The
source-level preparation, first source gates, later leaf-native campaign, and
production dispatcher integration are distinct records.

The native comparison uses independently written complete-owner vectors and a
Python state model. The retained Linux sources establish semantic provenance;
they do not form a compilable original Linux syscall translation unit. Every
native row therefore has `original_c: null`, and all original-C compilation,
load and target-call counters are zero. This campaign must not be described as
an original-C syscall differential test.

## Public entry and supported domain

| Logical argument | HIA type | Physical words |
| --- | --- | --- |
| request | read-only borrowed view | pointer, unsigned 64-bit byte length |
| user | exclusive mutable borrowed view | pointer, unsigned 64-bit byte length |
| state | read-only borrowed view | pointer, unsigned 64-bit byte length |

The exact physical order is request pointer/length, user pointer/length, state
pointer/length. The six words meet the existing disjoint profile's public ABI
limit. The result is the complete unsigned 64-bit return pattern. A ready count
is 0 through 512. Linux-style negative errors retain all their upper bits;
neither the observation nor the verifier narrows them.

The entry requires captured lengths 128, 4096 and 8992 respectively. Shape
refusal returns -EIO before any payload read. The request must name syscall 7.
The low 32 bits of the timeout must be zero; any other timeout returns -ENOSYS.
The low 32 bits of `nfds` must fit the 512 records in this user-page boundary.
That capacity check is not an implementation of Linux RLIMIT_NOFILE. Empty
polling returns zero before using the user address or FD/OFD state.

For a nonempty admitted request, the complete array must lie in the captured
user-page address interval [0x600000, 0x601000). Bad span returns -EFAULT.
The existing FD/OFD/inode graph invariants are checked before any user write;
invalid graph returns -EIO. A negative signed 32-bit fd is ignored. A closed fd
or fd outside the eight configured descriptor slots receives POLLNVAL. An open
ordinary-file entry receives its 16-bit requested events masked by 0x145.
Duplicate ready records count separately. Only the two revents bytes of each
admitted record are written.

The Linux correspondence is a quiescent zero-time snapshot for the selected
ordinary-file domain. It excludes pending signals, forced interruption,
allocation failure, unsupported file poll handlers, waiting, clock progression,
and Linux resource-limit enforcement. It does not prove native memory-access
order or absence of all stores in the enclosing bridge.

## Frozen sources and additive native files

The leaf remains 21,073 bytes with SHA256
`6345678a7c021d350c8d10f487fece603eb3d2196e47888cd224a5f8fceeb2b7`.
The ABI remains 12,108 bytes with SHA256
`31d75a02ad94072a57e864d223f330caa907d445a5abb7a6479855aefd6e994c`.
The base case catalog, 13 complete upstream Linux files and 21 source regions
remain unchanged.

The additive files are the native adapter, returning-control catalog, native
driver, synthetic adapter contract tests and this document. The driver captures
the complete recursively discovered ordinary native dependency set, exact
qualified support files, toolchain locks and source snapshots with file modes.
The existing production-builder Python file is an opaque pinned source artifact:
the native driver does not import it or recursively invoke its production build
chain. The dispatcher preimage or reviewed candidate is captured as an input,
but this leaf campaign does not compile or invoke that dispatcher.

## Actual owner transport

Each HIA call uses three distinct physical allocations. The request and state
are read-only borrowed views. Ordinary allocations use writable host mappings
with full prefix/suffix canaries; their read-only claim is the HIA type plus
complete before/after byte invariance. Protected allocations physically map the
request and state read-only and keep the user mapping writable.

Every saved memory record includes the actual allocation generation, complete
owner geometry, each captured view address/offset/length, complete owner bytes,
and mapping flags. Protected disjointness includes both inaccessible guard
pages, not only the accessible payload. Three positive guard cases use captures
with no owner tail, so each logical capture ends directly at its guard page.

For specified refusal cases, the adapter applies PROT_NONE to selected entire
accessible payload mappings immediately before the target call and restores
their original permissions before taking the complete after snapshot. It records
each actual mprotect address, byte length, protection, order and return. This
demonstrates no access to the selected denied payload for that observation; it
does not turn a source-level ordering statement into a general native proof.

Raw NULL calls use only shape-invalid length triples and have no fabricated
owner observations. They run only in the protected child. Full-length NULL is
not treated as safe. Every readonly and mutable complete owner is observed;
no C alignment, C pointer or C result is manufactured.

## Planned call and build inventory

These source-derived budgets are not observed results. The first `--plan` and
actual terminal reports must confirm them.

| Inventory | Planned count |
| --- | ---: |
| Ordinary correct rows | 115 |
| Retained rows, one session | 5 |
| Returning wrong-implementation witnesses | 13 |
| Ordinary worker calls | 133 |
| Protected refusal rows | 62 |
| Protected positive rows | 3 |
| Shape-invalid raw NULL rows | 18 |
| Protected worker calls | 83 |
| Total HIA calls | 216 |
| Original-C calls | 0 |
| Actual HIA attempt/return events | 432 |
| Compiled modules, correct plus controls | 14 |
| Original compiler processes, two subject plus one gate per module | 42 |
| Native prelink gates | 14 |
| Audited saved replay whole-library decoder processes | 42 |

Each returning control changes one uniquely identified line within one function
of the fixed eleven-function source. The remaining ten functions are byte
identical. Controls cover shape, selector, timeout/count low32 conversion,
capacity, negative/invalid/closed descriptors, readiness mask, high32 ready
count, revents byte encoding and a one-byte span extension. They execute only
their own ordinary accessible witness. In particular the enlarged-span control
must read a poisoned state and return -EIO; it must not inherit the correct
refusal's PROT_NONE state mapping.

The five retained steps reuse each actual physical owner. Before each step,
only the declared caller assignments are applied to the preceding actual
after-bytes. Repeated polling, closing one shared descriptor, closing the last
reference and reissuing a descriptor preserve request/user/state history.
The verifier reconstructs those transitions from actual saved bytes;
it never resets the mutable owner to a model-generated expected result.

## Build, acquisition and replay interfaces

Use the selected host's Python with `-I -S -B`. It must be GNU Linux x86_64
little-endian LP64. The current interpreter identity and runtime details are
recorded; no old host identity is substituted.

```sh
python3 -I -S -B tests/test_x86_vfs_poll_zero_v1_native.py --plan

python3 -I -S -B tests/test_x86_vfs_poll_zero_v1_native.py \
  --build --core-compiler /absolute/qualified/core-compiler \
  --disjoint-compiler-dir /absolute/qualified/disjoint-bundle \
  --output /absolute/fresh/poll0-build

python3 -I -S -B tests/test_x86_vfs_poll_zero_v1_native.py \
  --run /absolute/fresh/poll0-build/report.json \
  --output /absolute/fresh/poll0-native

python3 -I -S -B tests/test_x86_vfs_poll_zero_v1_native.py \
  --replay /absolute/fresh/poll0-native/report.json \
  --output /absolute/fresh/poll0-replay
```

Every output directory must be fresh. The compiler directory is an explicit
existing qualified disjoint bundle. These commands do not download assets,
bootstrap a compiler, rerun old source tests, update a Git ref, start a guest or
change the default runtime. The driver uses its private `--protected` mode only
through an isolated bounded worker process during `--run`.

The build retains each source variant, two independently produced subject
objects, original gate/prelink reports, complete library bytes and full static
stack proofs through the qualified ordinary support. An audit observer records
actual Popen attempts for the two exact compiler paths separately from completed
module counts. A failed attempt retains its original outputs and is not counted
as a completed module.

Acquisition loads the correct and wrong libraries through the established
sealed-library path. Before and after each call it checks the original library,
sealed memfd and complete loaded text. The ctypes declaration must be the six
physical words above with an unsigned64 result. Each actual call writes a
separate attempt event containing argv and a return event containing the
unmasked value. Complete owner records are saved before verification, so a
semantic rejection retains its observed bytes.

The protected child records its exact command, environment, PID, attempted and
started states, terminal exit, separate stdout/stderr, timeout and bounded
process-group cleanup. Signals are recorded through spawn and cleanup. Capture
failures retain the observed process status and a separate capture error.
A rejected final saved-part check changes the part's own report to FAIL before
propagating failure to the campaign.

## Saved replay and negative record controls

Replay reads the frozen reports, source snapshots, build artifacts, complete
observation journal, typed FFI events and original child receipt. It reconstructs
all case order, allocation generations, retained transitions and counters.
The audit allows only the original static decoder for the exact bound library
texts. The top report and two part verifications each verify all fourteen
libraries, yielding the planned 42 decoder subprocesses. It rejects compilation,
subject loading, allocation and target execution during replay.

Saved corruption controls alter typed values, six physical arguments, library
bindings, complete request/user/state bytes and canaries, view geometry,
readonly flags, guard-page spans, permission event order/returns, NULL metadata
and high32 results. Separate FFI controls reject event changes. A retained
control moves all owner addresses consistently so the single row remains valid,
then requires the history checker to reject the changed owner identities.
The replay report records each actual saved-control rejection and its witness.

Synthetic contract tests use hand-built saved fixtures and prohibit allocation,
FFI and subprocess creation. Their successful execution is a verifier contract
result, not a native call. The first driver execution must retain any failure,
including a verifier or transport failure before the target.

## Production dispatcher boundary

The reviewed production patch appends poll helpers inside the existing
`x86_linux_vfs_dispatch` object. It does not add a 105th default-runtime object,
change its public export ABI or import inventory, or install a new standalone
provider into the image. The builder metadata change advertises the bounded
syscall-7 route and its limitations.

An independent leaf-native PASS proves this entry under the captured-view
contract. Production integration additionally needs the existing VFS builder's
23-object, 53-record, 36-relocation gates, an actual dispatcher syscall-7 call
through its real staging/copy path, and preserved nonpoll syscall regressions.
Those results must be retained separately before claiming that the default104
runtime adopts the new route. This campaign keeps
`default_runtime_adopted: false` and `full_linux_acceptance: HOLD`.
