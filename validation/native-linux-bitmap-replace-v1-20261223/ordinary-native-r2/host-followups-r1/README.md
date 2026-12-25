# Replace HOST raw archive and independent data verification

Both unique data-only jobs completed successfully. The collector started no producer, reran no subject, performed no H write, and wrote no main reference.

## Actual results

Math: 26,624 observations, 53,248 ordered journal events, two exports, eight repeated alignment passes. All complete roots and guards were checked: 4,582,880 bytes per state and 9,165,760 bytes across before/after. The original raw inputs total 40,192,376 bytes. New subject calls, library loads, compilers, decoders, project imports, source tests, VM calls and guest executions are zero.

Gzip: the two fixed original raw inputs were read and compressed by the single released process, then completely decompressed and compared by SHA256, byte count, LF count and final-LF state; gzip CRC32/ISIZE checks also completed. This is not described as a direct byte-by-byte memcmp.

The collector read all 3,962,541 compressed bytes across 61 original fixed-version pages. It preserved 10 actual base64 Git CREATE ACKs. journal.jsonl.gz is one actual binary object. observations.jsonl.gz is nine ordered actual binary parts; its whole-file Git identity is computed only. Decode each part to bytes, then concatenate in part-number order without any separator. Never concatenate base64 text.

## Complete text and process originals

Each phase has one complete original report and exactly 13 actual durable files, including the explicit metadata stdin. Across the two phases there are 28 physical text originals and 133,519 bytes. The actual directory listings, metadata before/after, original complete UTF-8 batch responses, original status and double-EOF streams are retained as exact strings. No binary pages are invented for the two complete UTF-8 batches.

Math critical: eee6f2c42973b41332a768c79ff8c349a5b3dee7
Math durables: b25f16a04976c4684cbe9f86b10b247a4b82fa0a
Gzip critical: 5586c71baf78b042c13162340e229eca0e6fb3d0
Gzip durables: b9e0c49a6fd0c67dc4c125d1ba0ba9e0d9ebe92a

The unchanged original file readers are d885924390a9c113663666eed16589e8be232788 and 87875bf95ffdd9d34018934d0fb91fd066a125bd, with original helper catalog 45dfdcfd0a503896e7fd25d9ed0dc7e57dcd66e6. Each report has 19 original-file checks; each durable bundle has 234 original-file checks and 25 original process checks. Root may add its own independent checks without changing these collector counts.

## Read-only reproduction

Restore each envelope.projection through f0cfdfd1a847e8675155e5630b46c32377364d97 with the caller-held exact bindings. Validate every private-slot byte count and SHA256 and the complete original_identity. The three issued markers are PRIVATE_REPLACE_FOLLOWUP_WORKSPACE, PRIVATE_REPLACE_FOLLOWUP_ACCOUNT_HOME and PRIVATE_REPLACE_FOLLOWUP_SSH_ENDPOINT, enclosed in angle brackets.

The one transport-error envelope additionally needs PRIVATE_REPLACE_FOLLOWUP_TRANSPORT_PEER. Its literal is kept outside this public document. Its byte count and SHA256 are in the envelope. No raw private path, request or endpoint should be published as an original Git body.

Report checker 9f881d41e31ee9ab4eb1c4302f4d91e66df8ab80:
verifyReplaceHostFollowupActualReports(mathText, gzipText, mathRequestText, gzipRequestText, mathStdoutText, gzipStdoutText, I).
Actual 86-check result: 7374fe14eff2adb67421e07a1bd21696abc4a028.

Opaque replay 2276c575ab2df6a609f2d8bbb42f255216c3d9b8:
replayReplaceOpaqueArchive(privateBindings, T, I).
Set T.replay_manifest to 6c461bafea5c26aca790ec5199dfe5234de80fba and load the 27 exact public text roles listed there. Integrity helper: e3fce2ddefb4d92e48a816e32f253bef925b810d. The result must equal 247b2893f2139faa4b58ab0d03498cfe985eed66 after accounting for that result's replayer/material identity header. Its 838 checks include 477 opaque-page checks and 70 actual binary CREATE checks.

Opaque helper 2ae1c69f6862e55a233dc8a57814a9e2f3398a1a restores the full original response strings from explicitly tagged templates and opaque base64 part bytes. It never decodes compressed bytes as UTF-8. CREATE request templates restore from exactly the same part base64 and are checked against their original serialized-request identities. No UTF-8 Git GET of any binary blob was performed.

## Actual transport history

One read at offset 720896 failed with an SSH remote-helper exit 255. Its original error and the four preceding successful pages remain in 027bf5f4b8f88851fb66328ca229db25bdcb21de. Exactly one new read used the identical path, immutable version, offset and limit; its complete new response is cd8056d76e0a6e03dc27e3eca0a774eb9c49d035. The final part uses that separately identified new response. The earlier error is not replaced or presented as a successful historical read.

All final compressed-file and raw-file metadata remained byte-for-byte identical to their respective before responses. Those eight fresh metadata calls are shared evidence for both already-completed followups; they are not represented as duplicate pre-execution reads. The original jobs' own before/after checks remain in their original reports.

## Publication boundary

The completed native qualification remains main checkpoint214 d2863c28aae4a017ac6417553e13f1dea8f1f15a. These new artifacts add lossless compressed original data and independent data analysis only. They do not broaden the bounded ABI, default runtime, full Linux, privileged or guest qualification. Prior HOST collector-response gaps remain explicitly unrepaired.
