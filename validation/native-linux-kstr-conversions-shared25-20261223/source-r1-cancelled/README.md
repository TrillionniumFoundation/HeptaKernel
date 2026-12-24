# Shared25 SOURCE256 — cancelled outer run

The one original job `1a2a6c2fd39-d253-1900f` ended with authoritative **cancelled / exit −9**, with `timed_out=false` and complete empty outer stdout and stderr. It was not restarted. The collector neither launched nor cancelled any process.

The inner suite completed **256 tests, zero failures and zero errors**. Its complete 45,995-byte stderr, 61-byte stdout and 284,585-byte report are preserved. The inner report’s 461 input identities match the frozen preparation manifest. The outer report remains its original `RUNNING` snapshot with `ran=0`; its final audit/readback was not closed. This package therefore does **not** qualify the overall SOURCE256 run as PASS.

All 13 durable process files are preserved as 13 complete version-bound pages totalling 43,674 bytes, including the original request, runner, exit receipt and matching exit witness. The receipt gives no cancellation origin. The later exact systemd unit lookup found neither a loaded system nor user unit. OOM, permission rejection and a particular sender are not established.

A bounded listing and original file-info responses preserve 36 non-input output files, totalling 1,471,093,148 bytes. Seventeen JSONL streams total 1,465,946,880 bytes; their complete contents remain on the host and are not claimed as uploaded Git blobs. Eleven small JSON originals are retained in full in the output-metadata capsule, including expected synthetic refusal records. These synthetic records are not real native executions.

The initial inner-report page request encountered an SSH session-open error. Its original response is retained; the same immutable file version was then read completely. The missing `failure.txt` response is also retained. No producer source, frozen input, memory limit or prior output was changed.
