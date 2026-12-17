# Streaming SHA-256: original successful CI evidence

This collection records **run [49968912517](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49968912517)**
and its original job [154022058308](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49968912517/job/154022058308)
at exact source `8a266cc6fd787779afd759d733a3a27799f48e16`.

The job ran from **2026-12-17 03:36:42 to 03:38:29 UTC**
(**2026-12-16 22:36:42 to 22:38:29 America/New_York**).
All 19 API-reported steps completed successfully, including original compiler
reproduction, native graph admission, complete host execution, saved-observation
replay, final custody checks and artifact upload.

## Recorded result

| This CI campaign | Count |
| --- | ---: |
| Original graph guarded public entries | 4,378 |
| Original graph protected-root public entries | 26 |
| Controlled graph public entries | 885 |
| Compiled caller-control public entries | 13 |
| Public entries, sum of the four preceding rows | 5,302 |
| Complete message comparisons with hashlib | 505 |
| Controlled-provider import observations | 438 |
| Complete owned-root bytes compared | 2,117,216 |
| Guard bytes compared | 630,464 |

These counts belong only to this CI run. They do not include the earlier local
preliminary or r3 campaigns. Import observations and byte comparisons are not
additional public calls. The original compression provider's calls were not
independently instrumented.

The native graph retains two objects, five ABI records and one external call
relocation under the unchanged capacity-24 gate. The maximum standalone
requirement is **37,792 / 65,536 bytes** under the existing three-times-bound plus
4,096-byte reserve policy. CI rechecked 13 compiled variants, 14 controlled
libraries and two controlled-provider objects. Saved replay added zero native
calls.

## Complete job log and exact final receipt

- `original-job.log` is the complete decoded UTF-8 job log returned by the
  GitHub job-log API, including the complete printed final receipt and upload
  confirmation.
- `ci-receipt.json` reconstructs the original final report from that complete
  printed JSON. Its **5,874 bytes** and SHA-256
  `782504906e48a6696592461e114ecbb6171068cc587313b87c5e55ec794e1baa`
  match the original file identity printed immediately after the receipt.
- `receipt-recovery.json` identifies both original log lines and the recovery
  method. `original-workflow.yml` is the exact workflow read at the tested
  source commit.
- The three `*-api.json` files retain the original run, job and artifact
  API responses. `manifest.json` binds every other file in this collection.

## Original artifact and independent readback boundary

GitHub artifact **17077932008** is named
`native-sha256-stream-8a266cc6fd787779afd759d733a3a27799f48e16`.
The API and upload log agree on **16,566,041 bytes** and SHA-256
`39d1e0351abffe545889e38fec217d41476200c1bfa6958f247f65a84d2fd726`.
The upload log reports 3,196 files. Its recorded expiration is
**2026-12-24 03:38:19 UTC**.

The artifact can be requested from the [original GitHub artifact endpoint](https://api.github.com/repos/TrillionniumFoundation/HeptaKernel/actions/artifacts/17077932008/zip).
The GitHub connector returned a reusable reference for that archive, but the
configured operator transport disconnected before a successful independent
archive-readback result was returned. **This collection therefore does not
claim independent ZIP digest verification, per-member inspection or a second
local trace replay.** The 3,196-file count is an upload observation, not an
independent member count. Full original artifact readback remains pending.

The independent replay and custody steps performed inside the successful
original CI job are recorded separately from this collection's readback.
The earlier unavailable local archive is not substituted for this artifact.

## Scope

This is a successful ordinary native component host qualification at the exact
source named above. Guest executions, runtime integration and whole-image stack
qualification remain zero or false in the original receipt. This evidence does
not establish a Linux crypto API, constant-time behavior or full Linux
compatibility. Full Linux acceptance remains **HOLD**.
