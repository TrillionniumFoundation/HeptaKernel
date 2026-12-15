# Runtime98 cancellation metadata: 8e6a821b

[Run 49379607394](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49379607394) and job 151974349103 ended **cancelled** for source `8e6a821b010d1954c0554dfd10cea13a91554f8d`. This is a metadata/availability record, not a successful runtime receipt or a substitute for the unavailable original job log.

## Observed facts

- Job start: 2026-12-14 20:18:25 UTC.
- Aggregate step29: 20:49:13 to 23:18:26 UTC, then completed/cancelled.
- PIO step30 and final coordinated-runtime receipt step31 were skipped.
- The artifact upload step32 started at 23:18:26. The API still reports that step as in_progress with no conclusion even though the job ended cancelled at 23:23:26; the original inconsistency is preserved.
- Cancellation of the aggregate came 180 minutes 1 second after job start; the source workflow configures 180 minutes. The job ended five minutes after the aggregate cancellation.
- At 23:23:50 UTC the supported job-log tool returned HTTP404 with the original BlobNotFound XML. The error response and timestamp are retained in `job-log-fetch-error.json`.

The timing is consistent with exhaustion of the old job budget. **No raw log or annotation is available here to confirm the exact cancellation reason.** A check-run annotation lookup was rejected by this connector's supported-URL restriction; that is recorded separately and is not a repository permission decision.

## Unknown and incomplete scope

The intended aggregate contains **97 unique targets**: one serial cache target followed by 96 targets under the unchanged -j2 command. The exact inventory is retained in `planned-targets.json`. Without the raw log, the last completed target, outstanding target set and partial control/guest counts remain **UNKNOWN**. The cancelled status does not by itself establish a source assertion failure.

The artifacts snapshot lists only qualified-QEMU artifact16804827387: 24,524,696 bytes, SHA-256 `c138d55497ed087c1ea34daaaf05946c99a1c4861decd9c38ae7cb78e8fad593`. No completed runtime evidence ZIP was visible in that snapshot. Neither artifact bytes nor members were independently downloaded.

This run does not qualify runtime98's complete matrix. The independent runtime87/71-target PASS at main2ae does not fill this gap. The successor4ae run49393941323 starts a separate97-target attempt and receives no execution credit from this cancellation. Full Linux acceptance remains **HOLD**.

## Retention

The run, job, artifact and source-commit API JSON; exact source workflow; intended target inventory; log/annotation retrieval errors; and scoped summary are retained. The manifest binds every other file by byte length and SHA-256. No native/compiler/guest subject was executed, no job was cancelled or rerun, and no ref was moved by this collector.
