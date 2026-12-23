# Independent read-only review of external time64 evidence

This capsule reviews the original evidence at commit 653f26a2b2b12dc6430bab47e07d738e72498d84. It preserves our complete readers, inputs, original MCP responses, runtime job records and full streams. The original 562,308-byte external capsule remains an immutable dependency; its exact SHA-256 and Git identity are in external-dependency.json.

## Result and scope

R2 completed with PASS_WITH_EVIDENCE_LIMITS. The original records support 4,436 returned observations, 8,872 ordered started/returned journal rows, 2,218 cases at each of alignments 0 and 1, 9,996 complete recorded roots, and 788,978 compared bytes including guards. All 78 declared source snapshots and 108 explicit original-path-to-member identity bindings were checked. Guards and read-only roots were preserved; 386 negative shape returns preserved their complete roots. The five stack formulas were checked against the stored bounds, without decoding instructions again.

The first reader R1 failed because it assumed max(1, payload_length) storage for an empty view. The actual archived GuardedRoot allocates the exact payload length. R1 remains unchanged in the capsule; R2 corrects only this reviewer assumption and records its provenance. This was not a producer failure.

## Evidence limits

No authoritative original outer process request/start/exit/timeout/cancellation record is present for the external build, host or replay. Build and host streams exist; replay has only a JSON report. Two subject compiler command records and one decoder command record are producer-local. Gate, link and load records have the specific limits listed in report.json. The recorded decoder binary is external to the original capsule. The control-test source files are absent from its 78 declared snapshots. The 78-source count is a declared snapshot count, not a dynamically observed open/import closure.

This review parses original data using only the Python standard library. It does not re-run the arithmetic oracle, project verifier, decoder, build, native calls or saved replay, and does not prove arbitrary report authorship. Reported loaded-memory addresses and hashes were compared to saved ELF identities; live memory was not reobserved. This review does not infer whole-pipeline load counts from a host-only counter.

New project imports/executions, compilers, gates, decoders, subject loads/calls, guests and privileged actions are all zero.

## Original reports

- time64-values-build-r1/report.json: 34,532 bytes, SHA-256 04deb54db66b91c2a565edc623d0ee9ded74633abb69a45c643f6c7b496941e1.
- time64-values-host-r1/report.json: 2,101 bytes, SHA-256 6a778dbc4faa63e5327be2aff7a016fb79da3acd9f20d7ed909fac2f4451dd30.
- time64-values-replay-r1/report.json: 433 bytes, SHA-256 47334fdd3761ed5564817d3226160ca6b285583bb4289e678a5a00ad7a2bedde.

Their original root is /workspace/scratch/1bc290c9ba72/heptakernel-work/. Exact original bytes and modes are retained in review/original-report-copies/ and the original external capsule. No historical path or receipt was rewritten.

## Our executed read-only jobs

- 1a2a1b095fd-d253-10d51: download and member inventory, exit 0, stdout 40,436 bytes, stderr 0.
- 1a2a1b1e01f-d253-10d85: recorded layouts/streams inspection, exit 0, stdout 11,758 bytes, stderr 0.
- 1a2a1b5ae31-d253-10e03: failed reader R1, exit 1, stdout 0, stderr 91 bytes.
- 1a2a1b6c3f1-d253-10e2a: corrected reader R2, exit 0, stdout 1,975 bytes, stderr 0.

All four authoritative terminal records report no timeout or cancellation and complete untruncated streams. The new packaging operation is pure I/O and has its own separate command record. Main publication remains the root agent's responsibility.
