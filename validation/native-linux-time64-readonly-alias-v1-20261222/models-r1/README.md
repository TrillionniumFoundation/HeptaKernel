# Read-only alias source and pure-model evidence

The four new source/document files define physical allocations for values compare/add_safe and checked arithmetic add/sub. Both read-only logical views share one complete physical allocation. Mutable output has a different allocation. Exact aliases and offsets +1/-1, +7/-7, +8/-8 and +15/-15 are represented without independently overwriting overlapping logical inputs.

The unique pure-model audit 1a2a1c74011-d253-1100e completed with exit 0 and 13 passing controls (1.176 seconds reported by unittest). Outer streams: 452 bytes stdout / 0 stderr. Captured test streams: 0 stdout / 1,963 bytes stderr. Source preparation 1a2a1c633b2-d253-10ff3 also completed with exit 0. Both complete original requests, authoritative terminal responses, streams and durable job directories are preserved.

There are 1,728 unique model vectors, 432 per export. Each export has 20 exact-alias and 196 partial-overlap full-shape cases, plus 216 bad-shape cases. Full-shape counts describe geometry, not guaranteed semantic success. Overall results are 524 successes, 1,114 EINVAL, and 90 EOVERFLOW. Checked arithmetic returns the latter 90; add_safe retains its existing saturation semantics. Both complete physical roots, guards and output bytes outside the view are retained. Model root bytes per before/after phase total 449,280.

The controls verify shared underlying Python readonly memoryviews, every view's address relation, compare(x,x) and subtract(x,x), checked doubling, maximum-second-plus-one-nanosecond preservation, noncanonical values, overflow, shape-first refusal and complete refusal preservation. Structure-test addresses are explicitly synthetic. Each view's alignment uses its own offset rather than a common alignment field.

All nine declared source/document/ABI inputs were actually read during controls and remain byte- and mode-identical. Four model modules were imported. Four unsuccessful .pyc open attempts are separate from existing inputs. Original arithmetic cases were read for provenance, not imported or rerun.

Expected results come from the two pinned independent integer models. This finite matrix is not exhaustive over all signed64 pairs. New HIA compilers, decoders, gates, ctypes loads, native subject calls, guests and privileged operations are zero. Native alias coverage and default integration remain unqualified. A future authorized native harness must allocate each group once, derive both readonly view pointers from it, and compare complete physical roots.

Source checkpoint: 70d0e264ef2d76b08e4a5b435143820f7a07fea3. Complete model/ABI Git identities and integration API are in docs/native-linux-time64-readonly-alias-models.md. No existing native recorder/static helper, ABI, HIA source or main ref was modified.

The capsule includes nine inputs and snapshots, all 4,992,180 bytes of oracle-vectors.jsonl, new source/model readers and original job evidence. Every archive member was read back by exact bytes and mode; original source and model artifacts were checked unchanged.
