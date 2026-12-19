# Original ordinary32 model-data CI result

This packet preserves the completed original run
[50426370868, attempt 1](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/50426370868)
and job
[155588832960](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/50426370868/job/155588832960)
at head `87212a441f610a90d4e29c797c0a1b911977ecf3`.
The server run and job both report completed/success. The attempt has one job;
all seven reported steps succeeded. No workflow was dispatched again.

## Recovered original result

The original controller reports `PASS_MODEL_DATA_ONLY`, actual binding state
`MODELS_BOUND_DATA_ONLY`, one binder invocation, one model-emitter invocation,
successful context completion and unchanged reread inputs. Its original terminal
records exit0 with no failure or execution-guard event. Subject, native, gate
and guest calls remain zero.

| Original observation | Value |
| --- | ---: |
| Model cases | 2182 |
| Expected complete before/after root bytes | 78412352 |
| Complete-format wire bytes hashed | 78769183 |
| Saved result files | 10 |
| Saved result bytes | 157076 |
| Nonempty base64 chunks recovered | 17 |
| Protocol records | 39 |

The wire SHA256 is
`d9057052eb8d1f057a1424e1f901619251cac061488be816f2835be49ef4521a`.
The original producer streamed the case data into its summary and retained no
large case-root archive. The wire body itself was not saved. This packet
recovers every file the producer actually saved; it does not manufacture the
unsaved 78MB wire by rerunning the models.

The frozen emitter still reports its historical `MODELS_NOT_BOUND` field.
That original text is preserved. The separate controller and binding receipt
record the actual successful data-only binding. Neither statement qualifies
the real32-object native graph, new wait4-in-ordinary32 calls, or Linux-kernel
behavior. The original result retains `native_qualified=false`,
`runtime_qualified=false` and full-Linux HOLD.

## Original data preserved without reserialization

`server/` contains the unmodified returned run JSON, attempt1 jobs JSON,
artifact-list JSON and complete returned decoded job log. The log retains its
UTF-8 BOM and all244148 bytes. The original workflow is preserved as a text
reference from its exact head; this is not a workflow-file modification.

`scene/` contains these ten original files:

- ci-report.json
- models.stdout
- models.stderr
- binding-receipt.json
- binding-readback.json
- stream-summary.json
- emitter-report.json
- emitter-counters.json
- execution-start.json
- execution-terminal.json

The ten files were decoded from contiguous original-log lines219..257:
one SESSION, ordered BEGIN/PART/END records and one complete SESSION-END.
The receiver checked fixed run/head/request/controller bindings, exact file
order, bounded sizes, chunk ordinals and offsets, canonical base64, matching
BEGIN/END metadata, the final inventory and every whole-file bytes/SHA256/Git
identity. All17 chunks and all10 files matched. Original stdout and stderr
are both empty.

Each payload was strictly decoded as UTF-8 and checked by a byte-exact roundtrip.
No body JSON was reserialized. Nanosecond stat integers above2^53 therefore
remain in their original decimal bytes, including in the107862-byte binding
receipt. Inspection of large integer tokens did not alter the archived files.

The original controller's output inventory contains nine files and excludes
its final ci-report to avoid self-reference. Adding that report gives the
ten-file157076-byte export inventory. Both inventories were checked against
the actual recovered bytes. The original scene records mode0600; Git stores
these nonexecutable text artifacts with ordinary100644 tree mode.

The exact extraction function is retained in `decode-original-log.js`.
Its hash/UTF-8/base64 helper came from immutable bundle
`3298730f2e5fb844cbc9b0d877f0c02387c53bcc`. The function consumed log data only;
no HIA, Python project method, model, compiler or native image was invoked.

## ZIP and API capability limits

The complete artifact listing contains one unexpired artifact:

- ID17289255787, name ordinary32-model-data-50426370868-1.
- Server-reported ZIP size36162 bytes.
- Server-reported ZIP SHA256
  `5ed673afba9bfddcc06901491ae025bf7a6bc47a34f49bbce93db05670319061`.

The upload log reports the same size, ID and digest. **The original ZIP bytes
were not obtained or verified.** The available GitHub fetch connector explicitly
supports UTF-8 text responses and rejects binary downloads. No substitute ZIP
is presented as the original archive. The complete ten original saved payloads
are available independently through the preserved log transport.

An individual `actions/jobs/155588832960` fetch was rejected by that connector's
endpoint allowlist. The successful original-attempt jobs collection already
contains the complete job object and all seven steps; that original JSON is
retained. Collection used read-only access to the original run. No alternative
campaign, dispatch or original project method was started to obtain evidence.

## Qualification and handoff

`capture-report.json` binds all retained server responses, payloads, workflow
and extraction source. Its result is an original-data capture, not a claim that
the separate full semantic receipt verifier has run. That verifier was not
invoked by this collection. The complete raw originals are retained for further
data review without repeating the project methods.

The hash and wait4 jobs were not touched. No old owner/loader/native/guest path
was resumed, and no root README, ledger or default execution path was changed.
ROOT remains the sole ref writer.
