# Native qualification for the bounded VFS ppoll-zero entry

## Subject and source baseline

The subject is `native_vfs_ppoll_zero_v1` in
`src/x86_vfs_ppoll_zero_v1.hepta`. Its physical ABI contains six words:
three pointer/length pairs for the 128-byte read-only request, 4096-byte
mutable captured user page, and 8992-byte read-only descriptor state.
The return is a complete unsigned 64-bit value, including negative errno
representations.

The first source gate froze 40 inputs / 733,541 bytes, returned SOURCE_BOUND,
and matched every input to the external manifest. The first independent
model execution passed 110 ordinary, 18 raw-pointer metadata, and 9 retained
observations: 137 total. It defines 64 allocated protected cases for the
following native campaign. These are source/model results with zero native
calls. The [source gate record](../validation/native-x86-vfs-ppoll-zero-v1-source-20261231/README.md)
preserves the actual captures, 19 complete Linux originals, 30 exact source
regions, earlier drafts, and two independent source reviews.

The native extension adds separate adapter, controls, driver, synthetic
contracts, and this guide. Its complete frozen manifest must include all
transitive local imports and data dependencies. The dynamic source-path set
must equal that manifest. The author and documentation require external
identity pins; the author's own before/after snapshot does not replace those
expected identities.

The transport derives from the qualified
[poll-zero R2 entry](../validation/native-x86-vfs-poll-zero-v1-20261231/native-r2/README.md).
Preserve the exact earlier adapter/driver and the derivation delta.
Prior poll-zero execution is not execution of the new ppoll subject.

## Supported behavior and order

Syscall number 271 is already normalized in this request. Its array pointer
is at byte 24; nfds uses unsigned low32 at byte 32. The timespec pointer is
RDX at byte 40. The signal-mask pointer is R10 at byte 64. Sigsetsize is R8
at byte 48, and all its bits are ignored only when the mask is NULL.

Exact view lengths precede all payload reads. Number checking precedes
timespec access. A non-NULL native timespec must fit completely in the
captured virtual interval [6291456,6295552) before either field is read.
Both fields retain their full signed64 meaning. Negative seconds or
nanoseconds outside [0,1000000000) return EINVAL before mask/count handling.
There is no compat low32 nanosecond truncation or strict ktime-validity
substitution. S64_MAX seconds are valid but nonzero.

The admitted domain is a valid zero timespec, NULL mask, and at most 512
pollfd records. A NULL timespec, valid nonzero timeout, non-NULL mask, or
over-capacity count returns the declared ENOSYS refusal. The capacity is
not a task RLIMIT_NOFILE implementation.

Zero nfds still reads and validates the timespec. It then returns zero
without dereferencing the arbitrary array pointer or reading descriptor
state. A positive admitted count requires the complete array extent and
whole FD/OFD/inode invariant before the first revents write. Negative
32-bit descriptors yield zero revents; invalid or closed nonnegative
descriptors yield POLLNVAL (0x20), independently of requested events.
Ordinary live files select events with 0x145. Count each nonzero entry,
including duplicates. Write only the two revents bytes of each record.

Timespec and pollfd storage may overlap within the same user owner.
Read time before revents publication; do not perform a later timeout
writeback that erases an overlapping revents byte. Unaligned complete
ranges are admitted. Return comparisons must retain all 64 bits.

## Actual native observations

Use the real owner allocations for the six ABI words, record complete owner
bytes before and after the call, and observe the actual u64 return.
Model-reconstructed allocations are not native observations.

Allocated protected cases use physical read-only request/state mappings
and explicit guard geometry. A language-level read-only view does not
establish physical protection. The user owner remains mutable. Raw-view
and protected cases use the existing isolated child lifecycle, preserving
signals, timeouts, original streams, missing returns, and partial events.

Each no-read declaration must match its exact gate. In particular, a valid
zero-count ppoll reads the user timespec and can exclude only unused state
and pollfd-array access. Do not reuse a poll-zero blanket no-read claim.

Retained sequences preserve the same actual owners across calls. Apply
only listed caller updates, retain their exact byte spans, and derive the
next input from the preceding actual bytes. The source sequence covers
shared aliases, last-reference closure, descriptor reissue, and changing
time/mask values. Resetting every step from a model would lose this check.

Timespec/pollfd overlap stays inside one user owner. Request, user, and state
owners remain disjoint under this compiler profile; broader cross-owner
aliasing is not claimed.

## Public phases

Use isolated Python, an exact frozen checkout, existing qualified compiler
paths, and a fresh output directory for each phase:

```sh
python3 -I -S -B WORKTREE/tests/test_x86_vfs_ppoll_zero_v1_native_contract.py

python3 -I -S -B WORKTREE/tests/test_x86_vfs_ppoll_zero_v1_native.py --plan

python3 -I -S -B WORKTREE/tests/test_x86_vfs_ppoll_zero_v1_native.py \
  --build --core-compiler CORE_COMPILER \
  --disjoint-compiler-dir DISJOINT_COMPILER_DIRECTORY --output FRESH_BUILD

python3 -I -S -B WORKTREE/tests/test_x86_vfs_ppoll_zero_v1_native.py \
  --run FRESH_BUILD/report.json --output FRESH_RUN

python3 -I -S -B WORKTREE/tests/test_x86_vfs_ppoll_zero_v1_native.py \
  --replay FRESH_RUN/report.json --output FRESH_REPLAY
```

The synthetic contract module checks transport and malformed saved evidence.
It is not subject execution. The plan derives its inventory from the final
controls and cases; it is not an execution count. The private `--protected`
mode belongs to the parent-controlled worker, whose terminal receipt and
stream boundaries remain part of the complete run.

Build the real subject and declared incorrect variants with the existing
qualified core/disjoint compilers. Preserve the first compiler attempts,
exact stdin/source, original stdout/stderr, exit outcomes, generated objects,
admission inputs, prelinks, libraries, source snapshots, and tool identities.
Building does not perform ordinary subject fixture calls.

The run uses literal vectors and the model as separate checks, preserving
ordinary, raw, protected, retained, and incorrect-implementation observations.
Every incorrect variant needs its own actual compiled rejection witness.
The retained Linux files establish semantic provenance; they are not a
compilable original ppoll translation unit. Original-C compiler, library,
and subject-call counts remain zero.

Saved replay checks original sources/tools, library bytes, stack analysis,
actual owners, full returns, event order, retained assignments, wrong-variant
witnesses, and the declared corruption controls. The execution audit permits
only the bounded original static-decoder operations. Replay must make zero
new subject calls, compilers, or subject-library loads.

## Preservation and wider integration

Keep every report with its referenced original libraries, objects, generated
sources, observation streams, event journals, process captures, and qualified
tool assets. Verify original byte length and SHA256 before publication and
again after retrieval. A UTF-8 transfer must roundtrip to those original
bytes before its Git identity is accepted.

A byte-only restoration preserves recorded modes, including legitimate
0700 shared libraries from the host umask. It does not import subjects or
rerun qualification. Original absolute report paths remain verbatim; byte
restoration alone is not a relocated native replay.

A failed first phase retains its original source and evidence. Repairs
receive new identities and fresh numbered output directories.

The optional production patch expects the exact repaired poll-zero
dispatcher/builder. It extends the existing VFS object rather than adding
an object. Shared mutable parent views, bounded borrowed subviews, the
23-object bundle, 53 ABI records, 36 relocations, existing routes, outer
request admission, and default-runtime caller require their own qualification.
Standalone success cannot establish those larger behaviors.

Task limits, blocking scheduling, monotonic time acquisition, signal-mask
installation/restoration, pending signals, concurrent faultable usercopy,
additional descriptor classes, and full Linux acceptance remain separate
work. This native guide changes neither the default route nor those gates.
