# Observed ordinary callback-completion host PASS

## Exact run and source

[Run 49280465069, job 151621639357](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49280465069/job/151621639357)
completed successfully for source
[`6e5de5476182f28f3dc0e12403233e09acdf5975`](https://github.com/TrillionniumFoundation/HeptaKernel/commit/6e5de5476182f28f3dc0e12403233e09acdf5975).
The recorded job interval is `2026-12-14T12:32:43Z` through
`2026-12-14T12:34:04Z`. Every job step succeeded, including released compiler
reproduction, component build, host observations, final receipt checks, and
artifact upload.

The exact final CI receipt at `2026-12-14T12:33:57.2271281Z` is retained in
[ci-receipt.json](ci-receipt.json). Its qualification is an ordinary host
component result, not architectural syscall return or guest qualification.

## Actual calls and independent readback

| Category | Actual count |
| --- | ---: |
| Original campaign calls | 1,184 |
| Original control-witness calls | 32 |
| Original coordinator calls | 1,216 |
| Original admitted-shape returns | 1,199 |
| Original normal shape refusals | 17 |
| Separately compiled normal-return controls | 32 |
| Total coordinator calls | 1,248 |
| Repeated calls on the same live allocations | 16 |

The 1,184 original campaign calls comprise 896 boundary, three pattern,
64 seeded random, 16 repeat, 13 shape-category, and 192 single-bit cases.
The final total of 17 original shape refusals includes the original
control witnesses; it is not the count of the shape-category inventory alone.

All 1,248 calls returned normally. Independent replay rechecked the full
attempt-and-return journal, exact seeded inventory, 838,684 complete owned
payload bytes, and 319,488 guard bytes. Replay added zero native calls.
The 672-byte admitted logical roots consist of the 160-byte read-only frame
and 512-byte mutable runtime observations. The frame is fully preserved,
and 480 runtime bytes remain unchanged. Guard bytes are 256 per call.

The final receipt confirms rereading all sources, tools, original/control
objects, loaded text, and saved roots. The full host report is 746,025 bytes
with SHA256 `5dac968c6a8d7e521a74ed84bf2c6b293ebe0c16551b4fce58212b39d2b7b6c5`;
the native report is 53,321 bytes with SHA256
`a9682be74a4f7367f6f9c7bb2d62553b3498d034fb5320d1aae96a4ad1c7887c`.
Their complete bodies and the original root/journal/control files remain in
the identified artifact.

## Native graph, stack, and limits

The graph contains one object, one ordinary ABI record, and zero relocations,
admitted by the unchanged capacity-24 gate. The export stack bound is
2,232 bytes, or 2,240 with one call return slot. The existing policy yields
`3 * 2240 + 4096 = 10816 <= 65536`, with five reachable functions.

The receipt explicitly retains:

- `host_observes_only_terminal_state=true`.
- `intermediate_publication_order_observed=false`.
- `frame_address_matches_root_proved=false`.
- `standalone_stack_is_not_syscall_stack_proof=true`.
- `architectural_return_qualified=false`.
- `syscall_stack_qualified=false`.
- `runtime_qualified=false`.
- Zero actual architectural syscall returns, privileged host executions,
  and guest executions.
- `full_linux_acceptance="HOLD"`.

The opaque scalar may be tested as a full-width value without being a usable
pointer. Final-state equality does not observe intermediate store ordering.
A future architecture caller must separately establish actual root/scalar
binding, restore the expected return pointer after the component status,
and pass the complete source-bound syscall-stack/return checks.

## Evidence identity and retention

The complete original job log is
[job-151621639357.log](job-151621639357.log), including its original UTF-8 BOM:
**162,813 bytes**, SHA256
`46fdc43a5b5424ebbd33ce6f38d4b1986b9debd2ce3965af6feff8f3fdb56424`.
[printed-json-observations.json](printed-json-observations.json) retains all
48 complete one-line JSON outputs with their timestamps and exact JSON text.
Compiler and control-progress lines are not additional native campaigns.

The API and upload log agree on artifact `16751148832`,
`native-callback-finish-6e5de5476182f28f3dc0e12403233e09acdf5975`, **16,924,961 bytes**,
SHA256 `f91724b9279c154d5f0885277ec32ac119d4b2e98a464b9a723762a6dddbbd94`.
It was created at `2026-12-14T12:34:00Z`; the observed API expiry is
`2026-12-21T12:33:57Z`.
[Artifact link](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49280465069/artifacts/16751148832).
This evidence collection did not download or independently rehash the ZIP.

[run.json](run.json), [jobs.json](jobs.json), [artifacts.json](artifacts.json),
and [source-commit.json](source-commit.json) retain API provenance.
[manifest.json](manifest.json) binds every other changed evidence/doc file.
This commit adds only retained log/JSON/Markdown and an observed-results
section. It executes no native/host/guest code and modifies no source, test,
workflow, compiler lock, policy, or ref. The historical PASS belongs to this
source, not to a later integrated runtime.
