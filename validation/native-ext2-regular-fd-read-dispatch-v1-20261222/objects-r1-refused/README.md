# Routed regular read/pread graph R1 — stack refusal preserved

This capsule preserves the first fresh ordinary graph built from source checkpoint `4a259c859a8b46ceecc690462bbfde3530dc8d66` and builder commit `8ba6db02b5260433cda3fa9b85826d95557a9495`. The graph is **FAIL**, not a qualified library. Its files, source snapshots, reports, command streams and durable job records are retained unchanged.

## Actual failure

The unique graph job `1a2a0fdbe98-d253-f1a0` ended with exit 1, without cancellation or timeout. Its stdout is empty and complete stderr is 2,074 bytes. All seven subject objects were compiled twice, the original ordinary gate was called once, and the final object graph was linked. The original report retains `actual_hia_compiler_processes: null` and `hia_process_count_bounds: [14,15]`; these fields are not rewritten. The independent byte-only preservation review observes 14 completed subject compilation command records and 15 compiler launch audit events. A launch event is not substituted for a completed-process counter.

All eleven complete export graphs were analyzed. Only `native_ext2_dir_owned_replay` violates the unchanged policy:

`required = 3 * (complete_body_bound + 8) + 4096 <= 65536`

Replay has body bound 20,568 bytes and required capacity 65,824 bytes, exceeding the fixed limit by 288 bytes. Probe requires exactly 65,536 bytes. Dispatch requires 60,448 bytes and the retained read provider requires 46,864 bytes. Every full bound and critical chain remains in the original `standalone-stack.json`; there were no analysis failures and no omitted export.

The original report declares zero subject library loads, subject calls, privileged operations and guests. No saved graph verification was run after this refusal. The original graph was not restarted, and the source, compiler locks and stack policy were not changed.

## Scope and source closure

The preceding source preflight `1a2a0f6eb88-d253-f08d` succeeded with 360 declared and actual source reads, 170 distinct loaded project module files and 16 direct qualification reads within the fixed 43-file tool closure. All 366 original physical source files, the preflight and graph snapshots, complete preparation records and original job directories are preserved.

The builder is 43,109 bytes, Git `f4f1e9cf20636f323f3907fa149687abc1d2fc70`. The graph declares seven objects, eighteen ABI records, seven rel32 call sites, eleven exports and 5,984 metadata bytes. All output receipts and source snapshots are checked against their actual bytes and file modes. The original graph's reports are preserved, not reconstructed from a new verification run.

The one decoder launch recorded by the original graph did not retain complete standalone decoder stdout/stderr streams. That historical evidence gap remains explicit. This packaging operation runs zero decoders and does not reconstruct missing original streams.

## Restoration and full readback

The archive contains the complete original graph, all 366 current source files and every captured source snapshot, preparation and preflight material, complete durable job records, original MCP observations, the failed stack report and all seven object products. Every archive member is decompressed and compared against its full bytes, mode and inventory, followed by rereading the original files.

The 43 qualification files are external exact dependencies of the published B8 graph capsule at `fcf297f8b41c73b3e71e278e692b2b76d3477942`. The original archive and manifest identities plus each old member-to-new-path byte/mode mapping are retained in `external-tool-dependency.json`. All 43 members and both physical copies are reread. No other part of that older graph is claimed as newly verified.

The package readback status PASS means faithful preservation of a failed graph. It does not change the original FAIL, qualify execution, or establish default-runtime or full Linux acceptance.

## Preservation attempt history

The first pure-I/O packaging attempt, job `1a2a1069471-d253-f2e8`, rejected its inherited expectation of two decoder launches. The actual refused graph has one decoder launch because its first stack check fails before the later saved verification stage. The final packaging attempt corrects that evidence-only expectation and retains the earlier package drivers, inputs, FAIL reports and complete durable jobs. The graph is not re-executed and its original FAIL remains unchanged.

The second pure-I/O package attempt, job `1a2a1078b0d-d253-f314`, stopped on `KeyError('bytes')`: its added library check expected a file-receipt field on the original linked-observation record. That record stores `shared_sha256`; the complete ELF file is separately bound by `output_files`. The final package checks both identities in their original formats. No production source, graph, policy or original result changed.
