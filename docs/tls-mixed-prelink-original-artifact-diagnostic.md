# Read the original mixed TLS prelink failures

This is a read-only diagnostic. The original runs remain failures. Diagnostic PASS does not qualify the gate, providers, runtime or full Linux behavior.

## Fixed artifacts

| Source | Run / job | Artifact | Bytes | SHA256 |
| --- | --- | --- | ---: | --- |
| e77430300014d0b97c82c5414e040a3a8e3ed90b | [49425910567 / 152138088917](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49425910567/job/152138088917) | 16827111435 | 2160692 | 8da5144d4377e9bff3e969dd877ecb14dd18cccc9c5fd22030b0c95dad7a0027 |
| 646d8bbfae7a0e175b73e4ef15ea305b5559a248 | [49427734743 / 152144447924](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49427734743/job/152144447924) | 16827163280 | 2321590 | b3148cbf7e28832960ca7855e4c4491139bbd9c1c26b08438306e17d4e828f4e |

The e774 first compile returned 2 with empty stdout/stderr. Its exact HIA is 278939 bytes, SHA256 e74da77efb67a7ce20a476cc5c35ff4b9c161837a1bda91b2460f3803c5d011d. The compiler's internal first rejection remains UNKNOWN.

The 646 failure was the original required <= 65536 assertion after two identical compiles. Its log did not print C or required. This diagnostic reads its retained original object; it does not guess or recompile.

Both reproduced original Core compiler 673903 bytes, SHA256 87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54. Both have zero gate/provider/guest executions.

## Exact readback

Only the two fixed cases are accepted. Original run/source/job/artifact identities and failure/upload conclusions are checked. The token is sent only to explicitly permitted api.github.com paths, never to signed download URLs. Signed URLs and tokens are not retained.

The complete ZIP is hash-checked and preserved. Unique canonical relative member names, regular-file/directory modes, bounded counts/sizes, CRC and every expanded SHA256 are checked. No ZIP member is executed or extracted with executable permissions.

Both author reports/HIA/authoring texts and command outputs are retained, together with compile command/stdout/stderr, original failure and bootstrap reports. For 646, gate.o must equal both compile stdout payloads. The e774 second compile/object and both linked gate.so files must be absent.

Full original source and reports are printed between markers. Independent text-only parsing inventories each function's blocks, SSA identifiers and instructions against original report totals. Original per-function limits remain 256 block slots and 2048 SSA slots; this inventory grants no semantic acceptance.

## Static stack diagnostic

The unchanged canonical checker is blob 21dc285a6edaff200e0207a59ad6c95a097646c6, SHA256 bdd029a8dce12820d186d261c4095d6ae5fca880a2a56cc0f83f211485a20b37. Its original ELF reader, policy and declared test source are also pinned. All four current files must equal original ZIP copies before import. No archived Python member is imported.

Standard objdump decodes inert original text. Canonical decode runs once; a second identical decoder read retains its command/stdout/stderr and must match the complete decoded byte and instruction stream. The unchanged Analyzer uses the full text, terminal -1 and limit65536. All function bounds/call edges, entry C and the deepest proved call chain are retained.

The formula stays 3*(8+C)+4096. Diagnostic PASS records that the original capacity assertion remains false. The call-chain witness is static, not an executed path. Python/objdump, sources and outputs are all reread. No compiler, gate, provider or guest executes.

## Independent workflow

Only manual dispatch or matching paths on codex/hia-tls-mixed-artifact-* trigger the new workflow. It has contents/read and actions/read only, no persisted checkout credentials, and does not match the original producer branch. It reads 646 first, then e774, and always retains outputs.

This checkpoint contains authored diagnostic source only: Python syntax, ZIP readback and static analysis are pending execution of the dedicated workflow. Original failures remain FAIL; runtime_qualified=false, mixed_graph_admitted=false and full_linux_acceptance=HOLD remain unchanged.
