# PMM bitmap weight: completed six-object native observation

The frozen coordinator d95ff58a1ed8abe5eca13d5ea549eea3fa5fdda2 ran exactly once under plan 0c67c5278b92ff157ace7500efbb1f5220591e7c, after ROOT published source checkpoint 641d7c15ed828b4e30df4ee7a145e70ee7321ae4. The original observer report is preserved without reserialization at original/output/report.json. Its status is SIX_ORIGINAL_OBJECTS_PMM_AND_PACKED_GUARDED_12136_PASS.

## Actual commands and meaning

The original outer execution was tool session 72259, initial chunk 14e707 and terminal de917b, exit 0. Three original commands ran once: GCC14 version query (0.028789 s), GCC build (0.429445 s), and the guarded native image (1.088271 s). All returned zero, all stderr streams are empty, and all three original process-group absence checks passed. There were zero HIA compiler calls. The six retained original HIA objects were fully verified before linking and read again afterwards.

The actual native image is {"bytes":56320,"git_blob":"7fd4b6a8812c7b4f411afd0026a6a2f3417d6988","sha256":"19bf784b1743e01f965aca32d8b80b181054db66d9185d291f8cb5fed329b19c"}. Six whole HIA texts, their seven declared CALL relocations, and the concatenated 5,952 metadata bytes were checked against the linked image. The typed graph contains 12 exports and 6 imports. The data reader rejected all 57 metadata mutations; no mutated object was linked or executed.

The unchanged original 608-case PMM harness contributes 3,648 direct returned calls across three memory placements and the original baseline/new consumer. The 1,414 compact-buffer states contribute 8,484 ordinary direct calls across three placements, plus four zero-bit calls with null or inaccessible pointers. The compact adapter receives exactly ceil(n/8) readable bytes, while the retained generic provider receives only the valid complete-word prefix. There are 12,136 direct returned calls in total; internal import invocations are not added to that count. All 6,073 original output lines (148,646 bytes) equal the fixed expected transcript, including the unchanged original PMM transcript prefix.

## Complete original custody

original-data.tar.gz is a zero-time USTAR/gzip containing all 34 fixed checkout files and all 58 output files. All 92 member names, modes, complete bytes, and three identities were independently reread against the original files after gzip CRC verification. The canonical Base64 file has one terminal newline. Both encodings are published; every raw member also has its own Git blob and exact original-relative path under original/. Original sources, six objects, generated C preprocessing/assembly/object output, native image, all command start/result receipts, all streams, and all data/link reports are retained.

Preparation and outer execution/custody receipts and their source methods are preserved separately. Their presence does not enlarge the 92-member original archive. Source/launch-payload.json contains all 34 exact pre-execution inputs. The complete preparation/campaign roots, six measured system tools, gzip and Base64 copies, plus a conservative charge for the 5,836,800-byte expanded TAR totaled 61,214,048 bytes at final custody, below the unchanged 134,217,728-byte cap. The custody record reserved another MiB for its receipt.

The observed environment was Linux x86-64, UID/GID 1000, the exact pinned Python 3.13.5 executable, and GCC 14.2.0. The six original measured tools were fully rehashed. Complete dynamic-library custody, a live allocator/kernel, boot or guest execution, SMP behavior, and a kernel stack bound are outside this observation. Nothing in this packet authorizes automatic replay.
