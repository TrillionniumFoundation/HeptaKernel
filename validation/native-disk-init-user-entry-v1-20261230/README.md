# Initial user-entry state owner — 2026-12-30

**PASS for the bounded native component and its saved-evidence rejection controls.**
The disjoint HIA owner performs the initial entry phase publication, full-width
wrapping entry-count increment, and unexpected-return phase/fatal-result
publication that the existing cold boot path still performs in assembly. It
accepts exactly a 512-byte runtime view and stage 0 or 1. Invalid views or stages
return `-EINVAL` before any buffer access. All bytes outside the selected fields
remain unchanged. The [component contract](../../docs/native-disk-init-user-entry-v1.md)
states its exclusive single-BSP, interrupts-disabled lifetime and non-atomic
byte-write boundary.

The final cohort is `user-entry-native-r2`. This capsule does **not** qualify a
guest image or install a new default runtime. Runtime105 composition and guest
qualification are separate work; full Linux acceptance remains **HOLD**.

## Final native campaign

| Observation | Final r2 result |
| --- | ---: |
| Ordinary boundary, alignment and refusal calls | 724 |
| Calls across two retained nine-step allocations | 18 |
| Successful protected-address refusal calls | 26 |
| Separately faulting valid-input protected-address witness | 1 |
| Independently compiled incorrect-owner controls | 8 |
| Completed native subject calls | 776 |
| Subject HIA compiler executions | 18 |
| Native gate HIA compiler executions | 9 |
| Total HIA compiler executions | 27 |
| Native prelink-gate entries | 9 |
| Current saved-reader corruption controls rejected | 9 |
| Guest executions | 0 |

Each of the nine compiled variants passes through the existing ordinary native
prelink gate with one object, one ABI record and zero external relocations.
Both empty-PATH subject compilations are byte-identical. The loaded text matches
the complete compiler object. All ordinary and retained observations preserve
full guarded before/after allocation bytes. Native executions cover aligned and
unaligned roots, full-u64 count boundaries and wraparound, stage refusals, exact
length refusals, and retained-state transitions. The protected-address witness
distinguishes genuine no-access refusals from a harness that never touches the
supplied pointer.

The native stack proof requires 10,672 bytes under the unchanged three-times
measured-depth plus 4,096-byte policy. Its standalone budget is 65,536 bytes;
the full guest boot-chain budget still requires its own final-image proof.

## Saved verification

The final saved reader binds the exact ordinary-label/alignment inventory, both
named retained groups and all nine steps, the ordered protected-refusal matrix
and unique fault witness, and the exact eight unique incorrect variants. It
then recomputes every retained memory-effect oracle. The saved controls remove
or duplicate records, rename a retained group, omit the fault witness, duplicate
a variant name, and corrupt an unrelated byte while adjusting available trace
identities and counters. All nine are rejected. These controls perform no new
subject, HIA compiler, gate or guest execution.

The independent [review receipt](review.json) describes the separately audited
saved replay and its tool activity. Saved replay uses object disassembly for
the stack proof; it does not recompile HIA or load/execute a subject library.

## Complete evidence and preserved history

[raw-evidence.tar.xz](raw-evidence.tar.xz) includes all three original output
trees: r1, r2 and r2 saved-evidence controls. Source snapshots, compile command
logs, emitted objects, linked libraries, native traces, protected witnesses,
reports and mutation evidence are retained. Absolute report paths remain as
captured, and no original report is rewritten to resemble a newer run.

R1 passed its native semantic checks. Independent review then found that its
saved reader did not require the exact retained/protected/control inventories;
its aggregate HIA compiler count also omitted the nine native-gate compiler
executions. R2 freshly reran the complete native campaign with strict inventory
validation and complete compiler accounting. R1 is preserved as historical
evidence and is not the final campaign receipt.

[summary.json](summary.json) records exact report identities and scope.
[manifest.json](manifest.json) lists every archived regular member by byte length
and SHA-256. [archive-readback.json](archive-readback.json) records a separate
complete decompression/readback against that inventory, with zero native or
guest execution credit. Restoring at the captured paths permits direct saved
replay with the recorded tools; a different location requires an explicitly
reviewed relocation process because original paths remain part of the evidence.

## Reproduce the final component

Use the fresh and saved CLI in the component contract. The saved-control CLI is:

```sh
/usr/bin/python3 -I -S -B tests/test_disk_init_user_entry_saved_controls_v1.py \
  --report /absolute/path/to/user-entry-native-r2/report.json \
  --output /new/absolute/output-directory
```

The compiler and toolchain identities are captured in the original build
reports. The HIA owner is a bounded initial-entry state coordinator; it does not
implement architectural `IRET`, arbitrary process creation, a Linux scheduler,
SMP synchronization, or full Linux process compatibility.
