# Complete original B9 failure and source-binding repair evidence

The source repair is published at commit 7a28677b40f86152106987264f55cd1ab26d2851. This is the complete raw evidence supplement to the initial README and summary in this directory.

## Reassemble the immutable capsule

Concatenate raw-evidence.tar.xz.part-001 followed by raw-evidence.tar.xz.part-002 without separators. The result must be 11,531,596 bytes with SHA256 a3cb201425804d318cf55683892dc4405cea74861c582ef4b401ebd326d24851. The two part identities and offsets are in parts.json.

The outer TAR contains 79 regular members totaling 14,990,126 payload bytes. manifest.json and readback.json enumerate every member's full-byte SHA256, Git blob identity and mode. The producer reread each member and compared it with the immutable source bytes. No member path is absolute, parent-traversing, linked, sparse or special.

## Original hosted failure remains FAIL

The exact original GitHub ZIP is included at original-ci/HeptaKernel_CI_51254000503_original.zip. It is artifact 17631527316 from run 51254000503, job 158319922076, head 11252038f5c0c07c87b8c1a8bfbf05d9566bbc32: 12,708,345 bytes, SHA256 9b2f159a23b1d50cd0d87ab6cce941edee5f98d8e233dc4f87333bd18a39d026.

That ZIP retains the original CI TAR and manifest, including all 4,344 original records / 71,405,342 payload bytes. The separate diagnostic report and full member readback verify their bytes and modes. Original source, tool restoration, graph, native and saved stages passed, while the campaign's final cross-schema source-row assertion failed. verify_sources and git_after were not reached. No report or status from that campaign was rewritten.

The complete failure is a schema mismatch: all 360 graph rows have path/bytes/sha256; corresponding native rows also have mode. All shared identity fields and saved source modes match. The graph's saved mode is now explicitly bound while preserving the full native dictionary equality and all prior checks.

## New source-only regression evidence

The capsule includes the exact original and candidate helper/test/dependency files, bounded diff, whole-function preservation review, original requests and start/terminal/read responses, and complete stdout/stderr for six diagnostic/pack-preparation jobs.

The Python 3.9.6 local attempt remains FAIL; the unchanged existing strict zip operation was unsupported. The same candidate then passed 11 report tests and 15 synthetic subcontrols on the installed Python 3.14.3_1. The original assertion rejected the unchanged 360 real graph rows; the repaired binding accepted them, and four modified real identity/mode records were rejected.

All these checks were ordinary saved-data/source-report operations. The regression blocked subprocess and dynamic-library operations and added zero HIA compilers, decoders, gates, subject-library loads, subject calls, guests or child processes. It did not replay the entire original campaign or its missing after-checks, and does not claim a new hosted PASS.

## Packaging and publication receipts

pack-command-records.json.xz decompresses to JSON preserving the exact durable pack request, stdin, launch and exit records, full streams, and the original tool start/status/read responses. The pack job was 1a2a198c09b-d253-10a6d, exit 0. full-evidence-summary.json binds that sidecar's compressed and uncompressed identities and the actual Git create responses for both capsule parts.

The original artifact download's signed URLs and URL-bearing request/stdin remain private and are excluded. Public acquisition information is limited to the permanent artifact/run identity, whole ZIP digest and safe terminal status. No workflow was manually dispatched, rerun or cancelled.
