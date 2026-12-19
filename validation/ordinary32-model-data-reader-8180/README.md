# Complete ordinary32 model-data log reader

`tools/read_ordinary32_model_data_ci.js` reads the complete `O32-MODEL` transport emitted by the finite model controller. Its interface is `parseOrdinary32ModelDataReadback(log, expected, H)`. Supply the original complete job log, the exact first-attempt context and fixed request/controller identities, plus the existing reviewed whole-byte hash and canonical base64 helpers.

The reader validates the initial session, all ten required paths, explicitly announced optional failure files, whole saved-output inventory, ordered noninterleaved file frames, every contiguous 12,288-byte chunk, exact file length, SHA-256 and Git blob identity, complete terminal descriptors and aggregate byte totals. It accepts a known GitHub timestamp prefix, initial BOM and CRLF; other unrelated log lines are ignored. Duplicate JSON keys, unexpected frames, missing terminals, altered data, reordered files, unannounced failure markers and native-qualification claims are rejected.

Reports are limited to 2 MiB each, complete exported raw bytes to 4 MiB, log text to 16 MiB, and the flat inventory to twelve known files. The reader retains complete file bytes. It neither imports Python sources nor invokes a binder, model, native image or guest.

## Successful and failed saved evidence

A full ten-file session with no failure files returns `COMPLETE_SAVED_MODEL_BYTES_ONLY`. Explicit missing-file records or announced failure files instead return `COMPLETE_SAVED_FAILURE_EVIDENCE_ONLY`, while preserving every fully transported file and the reported omissions. A partial log without the final session record cannot produce either result.

Both results keep model, native and original-server-terminal qualification false. A caller must separately join the original API run/job/head/attempt, successful process terminal, complete controller and binding receipts, before/after source identities, cleanup records, model counters and stream summary. Transport completeness alone is not successful model execution.

## Executed controls

Thirty synthetic transport controls executed in JavaScript. They include one complete ten-file roundtrip with a 12,289-byte binary payload and empty stderr, one complete explicit failure readback with Unicode error text and optional failure files, timestamp/BOM handling, and rejection of altered identities, byte totals, permissions, part order, base64, terminal descriptors, missing frames and unannounced qualification. No original model execution or report-payload semantics are asserted by these tests.
