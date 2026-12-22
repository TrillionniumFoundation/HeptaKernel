# Correct NONBLOCK completion in TLS task COMPLETE v5

This additive ordinary HIA owner fixes a concrete bridge-boundary mismatch in
the earlier callback coordinator. Successful original
`native_disk_init_nonblock_end` returns the full bridge result: zero for an
ordinary delegated operation and 16 for terminal cleanup. V4 COMPLETE required
a zero NONBLOCK result before it classified the bridge result, so it could not
accept the real successful exit path.

V5 exports only `native_default_task_callback_complete_tls_v5`. It requires the
actual NONBLOCK end value to equal the canonical bridge result, preserving the
exit value 16. The original V4 source, ABI, evidence and RETURN export remain
unchanged. The five-object graph retains four complete qualified authority,
wait, terminal and transfer provider objects and adds one new COMPLETE caller.

The post-reset native build, 2,815-call host campaign and 56-call original
NONBLOCK boundary campaign pass. The independent review checks every saved
root byte and guard, the complete loaded native text and metadata, the original
provider identities and nine saved-data mutation refusals. This is an ordinary
component qualification. Actual full-bridge execution, privileged TLS calls,
FD cleanup and guest execution are zero in this evidence. Default runtime 101
is unchanged, and full Linux acceptance remains `HOLD`.

## Exact result and receipt contract

The export receives three exact views, represented by six scalar machine
argument words: a read-only 256-byte receipt, mutable 1,408-byte authority and
mutable 4,096-byte supervisor alias for the parent status page. A successful
COMPLETE returns status zero. The fixed caller then reads the authority phase;
zero does not identify a selected slot, return frame or halt action.

| Receipt offset | Bytes | Meaning |
| --- | ---: | --- |
| 0 | 8 | Little-endian `DTCBRC05` magic |
| 8 | 8 | Version 5 |
| 16 | 8 | Exact current nonzero authority capture serial |
| 24 | 8 | Exact interrupted task slot, zero or one |
| 32 | 8 | Actual original bridge `u32` result, zero-extended by the wrapper |
| 40 | 8 | Full-width actual TLS completion result |
| 48 | 8 | Full-width actual original NONBLOCK end result |
| 56 | 8 | Reserved zero |
| 64 | 160 | Complete post-bridge raw frame |
| 224 | 32 | Complete original process record |

Admission checks run in this order:

1. Check all view sizes before reading payloads. A shape error returns
   full-width `-22` without writes.
2. Bind magic, version, serial, interrupted slot, reserved zero and an authority
   phase of delegation 8 or cleanup 3. A mismatch returns `-5` without writes.
3. Preserve any nonzero TLS completion result as a full `u64` failure.
4. Require the bridge value to fit `u32`; a wider value returns `-71` before
   comparing NONBLOCK results.
5. Require NONBLOCK end to equal the full canonical bridge value. If they
   differ, preserve a nonzero end value; a falsely supplied zero returns `-71`.
6. Require bridge zero in phase 8 or bridge 16 in phase 3. Preserve other
   nonzero canonical bridge values; a zero cleanup value returns `-71`.
7. Invoke the unchanged legacy-finish or cleanup-finish provider. Before exit
   cleanup, compare all 160 receipt frame bytes with the captured interrupted
   frame. After successful child cleanup, invoke the unchanged wake provider.

These checks preserve full-width error values and their precedence. They do
not turn nonzero errors into task actions. Cleanup can publish its owned state
before wake fails: the campaign checks a real `-95` wake refusal with the child
already a zombie, then a `-5` duplicate COMPLETE refusal and a `-11` selected
frame refusal. The caller must fail-stop; this component provides no rollback
or retry of that partial completion.

## What was executed

| Evidence domain | Actual work | Qualified result |
| --- | --- | --- |
| COMPLETE native R2 | One new caller compiled twice; four whole providers retained; one admission-gate compilation | Five objects, 31 ABI records, seven calls; both new caller outputs identical under empty `PATH` |
| Original NONBLOCK native R2 | Original object compiled twice; one admission-gate compilation | One object, two exports, two ABI records, no external relocation |
| COMPLETE host R3 | 2,815 native calls, 626 accepted and 2,189 refused | 13 complete roots per call; 41,842,160 backing bytes and 4,684,160 guard bytes compared |
| NONBLOCK boundary R2 | 16 actual begin, 16 actual end, 16 COMPLETE and eight false-zero refusal calls | 15 complete roots per call; 7,722,624 backing bytes and 107,520 guard bytes compared |
| Independent saved review | Original saved verifiers, independent source inverse, whole-object/text binding, every saved call and nine mutations | PASS; zero new compiler, subject or guest executions |

Of the 2,815 host calls, 2,674 invoke COMPLETE and 518 completion receipts are
accepted. The other calls establish original authority and transfer histories.
There are 168 same-allocation calls and 34,411 unique backing allocations; the
review checks all guarded allocation ranges are globally disjoint. The host
campaign covers every receipt byte, original authority validation, bridge/end
matrices, full-width failures, wait/exit histories and fail-stop behavior.

The separate boundary campaign runs the original begin/end machine code. Its
actual returned scalar is placed into the receipt consumed by V5 COMPLETE.
Eight delegated scenarios use end zero; eight terminal scenarios use end 16.
Each terminal scenario also resets a fresh fixture and checks that substituting
zero refuses with full-width `-71` and no writes. The bridge, process record and
TLS completion are explicitly supplied fixtures in this campaign. Executing
the original NONBLOCK owner does not establish that those other operations ran.

Across the two new successful native builds there are six compiler invocations:
four subject invocations and two admission-gate invocations. Each frozen native
report's subject-only counter of two excludes its gate compilation. The
retained provider build is an existing prerequisite and is not credited again.
Saved replay, independent review and Make saved verification add zero compiler,
native-subject or guest executions.

The COMPLETE graph contains 228,854 bytes of complete object text, bound to
228,876 linked text bytes with exactly 22 canonical NOP alignment bytes. The
review binds every metadata section and permitted relocation, not only export
prefixes. Its 24 export stack checks require at most 55,888 bytes of the fixed
65,536-byte standalone allowance. Original NONBLOCK's two-export requirement
is 23,680 bytes of 65,536. These are standalone bounds; the integrated bridge,
callback and interrupt stack still require their own complete proof.

## Preservation and evidence limits

The deterministic author derives COMPLETE from V4, changes only the versioned
identity and the NONBLOCK comparison/precedence, and retains all three helper
bodies apart from their versioned local names. The independent inverse recovers
the exact original V4 COMPLETE body. V4 RETURN still performs its original
selected-frame gate and pending-runtime completion checks. It is not replaced
by this COMPLETE-only owner.

The four retained whole providers and the full V4 source/ABI are byte-identical
to their qualified originals. The current V4 document has a scoped annotation
about the superseded zero-only integration assumption; it is outside all
frozen input domains. No older source, ABI or raw evidence is rewritten.

The successful report domains contain 295 native, 299 host, 186 original
NONBLOCK and 317 boundary input files. Their union is 317 exact inputs totaling
7,458,914 bytes. These identities remain bound to the original reports. New
Make, documentation and delivery metadata are recorded separately.

An executor reset removed earlier temporary native/host outputs. One earlier
host attempt reached all planned calls but was killed during its unbounded
saved replay before producing a successful report. Those lost outputs are not
retained and receive no qualification or execution credit in this delivery.
The post-reset host verifier bounds only its retained previous-row lookup:
it still checks every row, every full before/after image and guard, and all
global pointer ranges. All successful post-reset inputs, logs, reports and
recovery capsules are included in the published archive.

## Reproduction

Use the pinned core and Disjoint compiler identities and an explicit qualified
TLS PIT authority native report. Compiler recovery is a separate prerequisite;
no Make target silently recovers or substitutes a compiler. The raw archive
includes the exact eight-file core/Disjoint recovery capsule, its restoration
manifest and the complete retained authority native report directory.

The saved reports use absolute paths. Restore the archive members using
`archive-members.json`'s original-path mapping into an isolated matching layout
before saved verification; do not rewrite report paths or hashes. The `inputs/`
copies provide their exact source checkout. Keep newer checkout edits separate
from that frozen verification layout. `source-manifest.json` distinguishes the
frozen input domain from delivery files, and `archive-readback.json` records
the full member-by-member readback of the compressed archive.

Run the source guard without a compiler:

```sh
make -f tools/default_task_callback_complete_tls_v5.mk \
  check-default-task-callback-complete-tls-v5-source
```

After restoring the pinned compiler paths, a fresh original NONBLOCK build is
an explicit prerequisite. Both compiler variables below must point to the
qualified identities retained in the evidence:

```sh
python3 -I -S -B tests/disk_init_nonblock_build_support.py \
  --core-compiler "$HK_CORE_COMPILER" \
  --disjoint-compiler-dir "$HK_DISJOINT_COMPILER_DIR" \
  --output build/reproduce-callback-complete-v5-nonblock
```

The full new campaign uses fresh output directories and explicit reports. The
recursive Make recipe keeps source, native build, host execution, boundary
execution and saved verification sequential even if its caller uses `-j`:

```sh
make -f tools/default_task_callback_complete_tls_v5.mk \
  default-task-callback-complete-tls-v5-all \
  DT_CB_COMPLETE_TLS_V5_AUTHORITY_REPORT="$HK_QUALIFIED_TLS_PIT_AUTHORITY_REPORT" \
  DT_CB_COMPLETE_TLS_V5_NONBLOCK_REPORT=build/reproduce-callback-complete-v5-nonblock/report.json \
  DT_CB_COMPLETE_TLS_V5_ROOT=build/reproduce-callback-complete-v5
```

Each individual target is also available:

```sh
make build-default-task-callback-complete-tls-v5-native \
  DT_CB_COMPLETE_TLS_V5_AUTHORITY_REPORT="$HK_QUALIFIED_TLS_PIT_AUTHORITY_REPORT"
make test-default-task-callback-complete-tls-v5-host
make test-default-task-callback-complete-tls-v5-nonblock-boundary \
  DT_CB_COMPLETE_TLS_V5_NONBLOCK_REPORT="$HK_QUALIFIED_NONBLOCK_REPORT"
```

For the published successful paths, saved-only verification is:

```sh
make -f tools/default_task_callback_complete_tls_v5.mk \
  verify-default-task-callback-complete-tls-v5-saved \
  DT_CB_COMPLETE_TLS_V5_HOST_REPORT=/tmp/heptakernel-callback-complete-v5-host-637657-r3/report.json \
  DT_CB_COMPLETE_TLS_V5_BOUNDARY_REPORT=/tmp/heptakernel-callback-nonblock-boundary-v5-637657-r2/report.json
```

Both saved verifiers retain their complete original native/source/object
prerequisites and perform no new native-subject or guest execution. The exact
Make commands, their stdout/stderr and exit codes are retained in the archive.

## Remaining integration

The fixed wrapper must actually call the original six-word
`native_disk_init_usercopy_frame` bridge with raw frame 160, user page 4,096 and
context 122,880, then complete the original TLS/NONBLOCK path before presenting
the trusted receipt. The terminal process record is the original 32 bytes at
context offset 79,280, containing `(1, status & 255, nr & 0xffffffff, 0)`.
The receipt's validation does not establish provenance or physical identity of
those operations by itself.

The next admission therefore still needs the complete bridge graph, actual
FD/OFD cleanup, runtime identity and physical task context bindings, the
selected-frame/RETURN path and the resulting integrated stack bound. The
ordinary COMPLETE result must not be applied to initial launch or an IRQ that
did not execute a syscall. This delivery does not adopt a new default runtime
or close any whole-Linux compatibility gate.

Evidence: [delivery record](../validation/default-task-callback-complete-tls-v5-20261222/README.md),
[summary](../validation/default-task-callback-complete-tls-v5-20261222/summary.json),
[source manifest](../validation/default-task-callback-complete-tls-v5-20261222/source-manifest.json),
[raw archive](../validation/default-task-callback-complete-tls-v5-20261222/native-host-raw.tar.xz).
