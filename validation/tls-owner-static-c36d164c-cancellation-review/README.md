# Cancelled c36 complete TLS static job: source review

The original run **49480606898**, job **152322871000**, on
**c36d164c28c5a20becf5682b4963ba997ad7384a** ended **cancelled**.
It did not produce a successful workflow conclusion and the log does not
contain a failed stack assertion. Steps 19 and 20 were skipped. No guest
qualification follows from this run.

This checkpoint preserves the independently retrieved API records and entire
decoded job log, plus an exact-source call-graph and persistence audit. It
does not execute a compiler, native gate, provider, model, Python program,
decoder, or guest. It does not change a ref or implementation.

## Cancellation evidence

The job began at 06:44:13 UTC and step 18 began at 06:50:12 UTC on
2026-12-15. Step 18 was cancelled at 08:14:13 UTC: exactly 90 minutes from
job start at the API's one-second resolution, and 84 minutes 1 second into
the step. The source workflow specifies `timeout-minutes: 90` and
`cancel-in-progress: false`.

The complete 205,292-byte decoded log has SHA256
`e03eb4613721529387fd5004b90f763a9aa8fcd0b73820d3057904dd81d682b7`.
After the step-18 command group, it contains no intermediate progress output
before the two cancellation messages. There is no traceback or ProofError.
This is strongly consistent with the configured job timeout. It is not a
direct observation identifying the cancellation initiator.

Artifact upload completed. The API names artifact 16856898305, 305,087,575
bytes, SHA256 `3c97fa18aa0b51fc980e19d657396e840116223fee061d0bb0c3d8df6a8476ea`.
The archive itself is being read by the root agent. This review has not yet
observed its report bytes, so the internal phase reached remains unresolved.

## Revalidated source cost

The prior source-cost analysis is retained at
4e591a32e081dd4fb9819caebb4829c5b094f6c0. Eight of its ten entire source
files and twenty-eight of thirty bound function bodies are byte-identical
at c36. The other two complete proof bodies retain every tracked heavy
call edge. The bounded expansion was recomputed independently.

| Work on a complete successful step-18 path | Visible count |
| --- | ---: |
| Complete 103-object native build | 1 |
| Actual mixed native gate entries | 31 |
| Complete gate-record readback passes | 7 |
| Full image `static_bindings` passes | 3 |
| Boot/fault/syscall/IRQ proofs | 3 each |
| 103-object `verify_build` entries | 30 |
| 102-object `verify_build` entries | 107 |
| Original 98-object verification entries | at least 129 |
| Complete prefix-plus-timer text compositions | 22 |
| Gate canonical stack analyses | 10 |

Step 20 would add one more complete four-stack set. It was skipped.

These are successful-path source counts, not completed-call observations or
timings. The old 98-object build's internal recursion and component verifiers
remain opaque leaves of this expansion. Seven readbacks do not turn the
31 actual gate calls into 217 executions: the verifier reconstructs all
inert input bundles and compares existing observations without calling the
gate. The canonical Analyzer already memoizes functions inside each proof;
a new proof pass constructs a separate Analyzer.

The source therefore identifies repeated custody, complete text composition
and analysis work. It does not establish which one dominated the cancelled
84-minute interval.

## Persistent checkpoints and their limits

The 103-object native build, mixed gate, sealed link and physical binding
each have separate saved reports. The gate writes its current case before
a call and its returned counter plus complete observation afterward. A
pending case cannot be counted as a returned call.

The top-level report is saved after source custody and again after complete
native/gate admission. It is **not** saved immediately after the first full
four-stack result. It then runs a second full pass inside `verify_runtime`,
writes an artifact manifest, and runs a third full pass before its final
save. A runner cancellation does not guarantee that Python's finally block
finished.

Consequently:

- Existing objects or ELF files do not establish completed four-stack proof.
- An early BUILDING report cannot be fed to `--verify-only`: the verifier
  requires the complete proof, image, physical, assembly and admission fields.
- An `artifacts.json` file shows that manifest creation was reached, but
  alone does not establish that the third verification returned.
- A partial JSON file or a pre-call gate record must remain incomplete.
- The existing build refuses an already existing output directory; it is
  not a general resume command.

The source report gives all twelve persistence/qualification boundaries and
the original functions responsible for them.

## Concrete continuation decision

First bind the complete original ZIP and its members, then inspect the
original top report, native report, mixed-prelink report, link report,
physical-binding report and artifact manifest without modifying them.

If a complete original STATIC_BUILT report exists, the existing read-only
verification entry is available, subject to exact source/tool/path custody.
The skipped producer and final Git/output readbacks still need completion
under a separate, explicit continuation record.

If native103, PASS31, both linked images and the physical report are complete
but the top proof is not, a separately reviewed read-only coordinator can
consume those exact inputs and run the unchanged full static-binding and
four-stack obligations. It must record its own completion and original
cancelled provenance. It cannot repair the historical run into PASS, reuse
an unrecorded stack result, or silently skip the original final readbacks.

If the gate lacks complete PASS31 custody, a prefix of observations is
insufficient. If the image or native reports are incomplete, there is no
validated general resume route in the current source. This audit authorizes
no extra native call.

Absolute output/source/tool paths are part of the original contracts.
Relocating files or swapping the interpreter or decoder does not satisfy
them. Exact restoration or a separately reviewed provenance contract is
required; replacing path strings in old receipts is not verification.

Any future wall-clock change is distinct from the fixed stack capacities.
All 103 objects, all 31 gate observations, two complete ELF images, 30
retained control bindings, 31 direct call sites, conditional IF exclusion,
and boot65536/fault16384/syscall262144/IRQ262144 with 3x+4096 remain required.
No old fault scenario, protected-memory probe or guest is proposed.

Before considering a custody cache, preserve phase start/finish receipts
during a complete static continuation so the actual time-consuming phase
is known. Any later optimization needs exact immutable inputs and independent
full-byte readback; this review neither removes a validator nor asserts a
sufficient new timeout.

## Files and evidence scope

`source-audit.json` contains the complete exact-source and function
inventory, all tracked call edges/counts, original log lines, persistence
map and conditional continuation design. The run API and decoded log are
retained as returned by the hosted GitHub client; jobs/artifact JSON are
client-returned representations, without a claim about HTTP wire whitespace.

All original evidence blobs were independently fetched back and compared
byte-for-byte. Archive-stage attribution is intentionally pending the root
agent's original artifact report. No new source, stack, runtime or Linux
acceptance qualification is claimed.
