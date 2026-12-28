# Native Linux string/span evidence — 2026-12-28

The six-entry HIA campaign passes 17,067 production calls and 15,125 independent
calls to the exact pinned Linux C functions. It includes 297 actual aliased-view
calls, plus a separate 830-call protected-memory process and four separately
compiled incorrect implementations. Every incorrect implementation is detected
by one actual call. Twelve saved-replay tests pass. The six entry stack bounds
fit the original 65,536-byte policy; the maximum required capacity is 12,256.

`native-report.json` preserves the unchanged original report.
`saved-replay.json` and `replay-controls.log` contain actual captured subprocess
output. Replay reconstructs every original buffer and result and makes no new
subject calls, compilations or library loads.

`native-evidence.tar.xz` retains the complete raw campaign, both native subject
compilations, gate and link outputs, complete buffer journals, protected-page
observations, four compiled mutations, Core and Disjoint compiler dependencies,
source dependencies, source-read audit, saved replay and test process records.
`manifest.json` records the archive identity and every checked member's size,
mode, hash and original path. Audit bytecode paths are preserved as their
corresponding Python source files.

Archive members begin with `rootfs/` and retain the original path components;
the saved reports retain original absolute paths. Restore only into an isolated
empty filesystem. Portable fresh reproduction uses
`tools/linux_string_span_v1.mk` and the documented compiler paths.

The original source and complete contract are described in
`docs/native-linux-string-span-v1.md`. This campaign qualifies an ordinary native
component and adds no guest boot or default-runtime qualification. Full Linux
acceptance remains `HOLD`.
