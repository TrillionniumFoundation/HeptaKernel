# Ordinary frame with resident-root stat/lstat

`src/x86_vfs_frame_path_stat_root.hepta` connects the
[resident-root stat/lstat owner](native-vfs-path-stat-root.md) to an additive
ordinary frame candidate. The old frame, its source pins, and the default
runtime image retain their existing identities.

## Source and frame contract

The author verifies the current 75-function getcwd frame and its unchanged
predecessor authors. It replaces the complete old 24-function path-stat body
with the complete 28-function root-stat body and changes the stat/lstat arm of
`frame_path_metadata_select` to call `native_vfs_path_stat_root`. Syscall 262
still selects the original newfstatat owner. Fifty unrelated function bodies,
the public header, two exports, four imports, and six external call sites
remain byte-identical. The exact inverse recovers the entire old frame source.

The candidate contains 79 functions, 443 blocks, and 2,572 operation or
terminator lines. Its raw-frame, user-page, and context roots have exact sizes
160, 4096, and 13712. The public result is a `u32` admission status. The
metadata result remains a full `u64` in raw RAX at byte 112.

The real packet provider combines the admitted saved128 registers and the
namespace96 into request224. The owner borrows the packet and canonical state
read-only at context offsets 96 and 4512, with lengths 224 and 9024. It uses the
same user4096 root. Completed requests, including errno returns, publish the
packet, saved registers, and adapter result while preserving the stage arena,
canonical state, process record, and raw frame outside RAX. Outer refusals
retain the existing shape, capture, and stopped-process behavior.

## Native graph and execution checks

The ordinary host graph has 26 real HIA objects:

| Objects | Provider |
| ---: | --- |
| 23 | Unchanged production `build_hia_linux_vfs_dispatch.py` graph |
| 1 | `src/x86_vfs_open_packet.hepta` |
| 1 | `src/x86_vfs_user_staging.hepta`, exporting both directions |
| 1 | The additive frame |

It has 62 ABI records and 42 rel32 calls. Every linked object retains two
identical native compiler outputs produced with an empty `PATH`. The native
32-object-capacity prelink gate admits the complete graph. Every original text
byte and declared relocation is bound to the final library. This count
describes a host component graph; it does not replace the current102 image
inventory.

The new root-stat campaign has 566 frame cases: 510 metadata requests, with 440
publications and 70 errno returns, plus 56 outer refusals. It retains the
component's root lengths 1–63, repeated slashes, empty/NULL paths, non-NUL tails,
page edges, pointer bounds, output overlap, graph/namespace errors, errno
precedence, and resident-file size cases. RCX, R11, and RSP use explicit capture
controls because raw return admission constrains their values.

Six paired controls compile the unchanged old frame against the same 25
providers. The campaign requires both syscall numbers on `/`, `///`, and
`//alpha` to return `-95` through the old restricted route and 0 through the
candidate, with independent complete output bytes. The old oracle is retained.
The candidate also runs the unchanged independent ordinary VFS, process
identity/exit/cleanup, fstat, newfstatat, and getcwd campaigns.

All object files and both shared libraries are frozen in sealed Linux memfds.
The loader consumes those frozen libraries. The runner binds the complete
loaded text before and after execution, and records complete actual guarded
allocations before and after every call. Each root has 64-byte prefix and
suffix canaries. The trace contains their bytes, not only a success flag.

Every transitive Python oracle module is recorded and archived. Saved replay
checks the compiled graph and legacy control, source closure, complete trace
identity, exact call order, expected values, complete roots, canaries, and
aggregate counts. It regenerates independent expectations and performs zero
new native or guest calls.

## Observed host qualification

The final-source 2026-12-22 execution completed 7,108 candidate calls and six native
legacy-control calls. It compared 127,788,416 complete-root bytes and 2,731,776
actual canary bytes. Both loaded graphs retained their complete text, and the
report archived 101 Python source inputs. The independent saved replay returned
the same totals with zero new native calls and zero guest executions.

The six source tests passed. Four separate verifier tests cover the complete set of actual author file
reads and accept an
independently constructed synthetic trace and reject eleven field mutations
plus empty, truncated, extended, and reordered traces. These controls prohibit
native loading and subprocess execution; they add verifier coverage, not native
execution credit. The synthetic cases do not contribute to the measured
7,114-call campaign.

The completed host report identity is
`6c76ca47f70da48c8c920e4597da9411ab413ffe910e1582a1571d98ae694f8b`.
Its native build report identity is
`0cf96c1e4d3fa6b568065be900747f51580c1e3387354d395dc2ae72736ea17b`.
The gzip trace identity is
`7c34ab3ed5a67e5f79726d17c3b76b88e8bd0cef56b551d70a94bc9bd24b59e3`.
Reproduction must produce and verify its own reports; these identities alone
do not substitute for execution.

## Reproduce

Source checks need no compiler:

```sh
python -I -S -B tools/author_vfs_frame_path_stat_root.py --check
python -I -S -B tests/test_vfs_frame_path_stat_root.py
python -I -S -B tests/test_vfs_frame_path_stat_root_replay.py
```

Use qualified compilers and fresh output directories for native work:

```sh
python -I -S -B tests/vfs_frame_path_stat_root_build_support.py \
  --core-compiler "$HEPTA_COMPILER" \
  --views-compiler-dir "$HEPTA_LINK_VIEWS_COMPILER_DIR" \
  --subviews-compiler-dir "$HEPTA_LINK_SUBVIEWS_COMPILER_DIR" \
  --disjoint-compiler-dir "$HEPTA_LINK_DISJOINT_COMPILER_DIR" \
  --output build/vfs-frame-path-stat-root-build
python -I -S -B tests/test_vfs_frame_path_stat_root.py \
  --native-report build/vfs-frame-path-stat-root-build/report.json \
  --output build/vfs-frame-path-stat-root-host
python -I -S -B tests/test_vfs_frame_path_stat_root.py \
  --verify-only build/vfs-frame-path-stat-root-host/report.json
```

The corresponding targets are in `tools/vfs_frame_path_stat_root.mk`.

## Remaining image promotion

This adds the ordinary-frame connection to the root-stat owner. Selecting the
candidate in a runtime image requires an explicit frame-object replacement,
new dependent receipts/source manifests, native admission, complete ELF64 and
ELF32 bindings, matching transport reports, and actual PC/Q35 ordinary-root and
owned-metadata guest campaigns. See
[current102-promotion-obligations.md](current102-promotion-obligations.md).

The reports retain `runtime_integrated=false`, `actual_runtime_graph=false`,
`guest_executions=0`, `privileged_executions=0`, and
`full_linux_acceptance="HOLD"`. A complete host PASS is recorded only after
actual execution, source rereads, and saved replay all succeed.
