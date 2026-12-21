# HIA syscall-frame admission and owned TLS execution, 2026-12-21

This batch implements a bounded syscall-158 SET adapter in HIA and executes its
actual six-object native graph. The production default runtime is unchanged.
The full Linux rewrite remains **HOLD** (17 acceptance gates, 422 syscalls and
347 families); these component observations do not close those obligations.

## Implementation

- New ordinary HIA prepare/finish admission validates exact 160/64/1280-byte
  disjoint frame, entry-binding and work roots. It freezes the complete captured
  frame and identity, refuses stale/pending/failed ownership, and preserves the
  original owner generation protocol.
- The new TLS-call wrapper retains every original coordinator function body,
  invokes the original SET body locally, records its actual full-u64 result,
  and only then publishes frame RAX through the ordinary completion gate.
  It preserves the released producer's privileged import rules.
- Only low-32-bit syscall 158 with SET_FS/SET_GS is selected. Other numbers and
  options explicitly delegate without mutation. A valid SET publishes 0;
  the existing planner's explicit out-of-range denial publishes -EPERM.
  Unexpected provider/protocol failure leaves the frame unchanged and the
  transaction unavailable for automatic reuse.
- The six-object native graph contains 23 ABI records and 10 resolved calls.
  The owner, planner, snapshot and SET provider objects remain original complete
  objects. The extended coordinator replaces the old coordinator object; only
  its prior HIA function bodies, not that ELF object, are byte-identical.
- The existing owned-TLS workflow gains one explicit current-component step.
  Existing producer/materialization/host/guest gates and frozen release locks
  remain intact. No historical source pin is changed.

## Actual execution in this batch

| Observation | Completed result |
| --- | --- |
| New HIA compilation | Two identical compiles for each of the two new modules |
| Native prelink | 6 objects, 23 records, 10 resolved calls; sealed original bytes |
| Standalone native stack | 49,168 / 65,536 B under unchanged policy |
| Ordinary host calls | 507: 70 initialize, 285 dispatch, 52 prepare, 100 finish |
| Same-allocation host calls | 211, retaining the complete work root |
| Host full backing / guard comparison | 811,200 / 194,688 B |
| Real normal guests | 2: PC and Q35 |
| Guest HIA entries | 192 |
| Actual applied FS/GS SET observations | 72: 40 FS, 32 GS |
| Explicit delegate calls | 16 |
| Linux range denials | 8 |
| Fail-closed calls / shape refusals | 88 / 24 |
| Hardware before/after states | 384 |
| Guest complete root / guard-and-spare comparison | 577,536 / 110,592 B |
| Frozen entry plus frame-RAX-only completion | 80 |
| Guest stack with fixture | 49,312 / 65,536 B |
| Fresh current-root kernel-TLS prerequisite | 745 ordinary calls; separate from new frame counts |
| Saved replay | Independent host and full guest reread; no additional subject call or boot |

The host graph uses explicitly ordinary snapshot/SET doubles. Original privileged
providers are not loaded into the host process, and the whole linked text is
decoded to reject privileged/system-transition instructions. Full-u64 nonzero
returns, malformed/stale receipts, complete frame/binding mutations, invalid
root lengths, owner states and reuse paths are covered. Ninety-one finish
controls supply independent fixture inputs; they are not actual provider
execution.

The real guests use the actual privileged snapshot and SET objects. They
independently read FS base, inactive GS base, active kernel GS base, selectors,
flags, CS, stack pointer and preserved registers. Every complete allocation,
metadata section, declared relocation, graph text byte, and ELF64/ELF32 load
segment is bound and reread. A changed frame is permitted only in its RAX word
after checked completion. Both whole captures are retained here.

## Explicit remaining boundary

The guest frame is synthetic CPL0 input. Its RIP/RSP data are not executed or
dereferenced. This batch therefore supplies no actual user-SYSCALL capture,
user mapping, scheduler-selected current-task authority, interrupt/NMI nesting,
migration exclusion, failed-owner recovery, SMP, GET copyout, or default-runtime
integration qualification. The private refusal variants restored by the fixture
are test inputs, not a runtime recovery mechanism.

A production transport still has to derive the binding from protected current
task state, preserve that authority and active kernel GS throughout the
transaction, and reconcile the default scheduler's existing zero-user-FS/GS
assumptions. The exact source closure and reports retain these limitations.

## Retained provenance

The isolated source checkout starts at
735e953e9dc0ce09a563931da86b237560e9a8a5; publication.json records all 11 changed
file identities. The execution occurred before the eventual parent publication
commit, using those exact changed files, not a claimed clean GitHub Actions run.

The frame-native, frame-host and frame-normal report gzip files,
frame-normal-artifacts.json.gz, calls.jsonl.gz, pc-capture.bin.gz and
q35-capture.bin.gz contain complete reports and observations. All gzip members
were reread after decompression; the report/capture gzip members have mtime 0.
durable-jobs.json records the runner's authoritative success/exit-0/not-cancelled
states. The final replay stdout files are complete.

The seven prerequisite report files preserve current source/producer/input
bindings. The original TLS-call release stays at
3674c212e06ffd0466b3c8803ec6c21f128fe2be with its unchanged 59-source map and lock.
Its frozen qualification is not relabeled as a current-main compiler release.
Private Binutils 2.44 supplies the unchanged strict decoder. QEMU 10.0.13 uses
the independently identified qualified wrapper and ELF binary; these are
distinct objects, and both are verified before and after execution.

Reproduction and precise ABI boundaries are documented in
docs/native-disk-init-tls-frame-normal.md. The complete command paths, output
identities, toolchain roots and source hashes are in the full reports. No
instruction rewriting, host privileged execution, deliberate hardware fault or
memory-fault probe is used.

## Complete machine-code capsule

native-artifacts.tar.xz adds 588 verified archive members (15,808,029 uncompressed
member bytes, 868,468 archive bytes). It retains the complete frame-native,
frame-host and frame-normal output directories, the exact six original graph
objects and earlier coordinator, admitted object bundles, complete native and
guest ELF files, host doubles and shared ELF, all independent model/source
snapshots, build/link records, and saved call/capture bytes. No subject executes
while preparing or verifying this archive.

native-artifacts-manifest.json.gz lists every payload member and its original
path, byte count, SHA256 and mode. native-artifacts-readback.json.gz records the
complete second pass through the tar members and original files. Archive member
paths are relative, regular files only, with normalized ownership and mtime 0.
The provenance/publication.json member is the immutable pre-capsule publication
inventory; the outer publication.json additionally binds this archive and both
compressed manifest/readback files. Report paths and source identities inside
the capsule remain unmodified. Separately qualified compiler/QEMU executables
and system libraries are identified by the retained reports, not bundled or
claimed newly qualified by this archive.
