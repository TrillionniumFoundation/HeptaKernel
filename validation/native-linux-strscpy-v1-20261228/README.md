# Bounded strscpy native evidence — 2026-12-28

The final campaign records 7,304 production HIA calls, 5,564 independent pinned
Linux C calls, 220 protected-memory calls, and three separately attributed
calls to compiled incorrect implementations. Both public exports require
13,648 bytes under the unchanged 65,536-byte stack policy. Twelve replay tests
pass. Saved replay makes zero new native calls, compilations, or library loads.

`native-report.json` is the unchanged final report. `saved-replay.json` is the
captured output from its separate saved reader. `replay-controls.log` is the
actual captured test output. `manifest.json` lists every archived member's
original path, mode, size, and SHA-256 and records the checked archive identity.

`native-evidence.tar.xz` retains the complete final campaign, the two earlier
failed attempts with their original reports, native compiler/prelink/link
artifacts, complete observed-buffer journals, protected-process output,
compiled incorrect implementations, the Core and Disjoint tool dependencies,
qualification inputs, and the source dependencies opened by saved replay.
Python bytecode paths from the read audit are represented by their original
Python source files. The two earlier failures contribute no accepted execution
counts: the first was a duplicate-SSA compiler refusal; the second reached a
negative-control source-site mismatch after production checks.

Archive member names begin with `rootfs/` and preserve original absolute path
components. Reports keep those original paths. Inspect or restore this archive
in an empty isolated filesystem; do not overwrite an active checkout. Portable
fresh reproduction uses `tools/linux_strscpy_v1.mk` as documented in
`docs/native-linux-strscpy-v1.md`.

This is ordinary native component evidence. Default kernel integration and
guest execution remain separate; full Linux acceptance is `HOLD`.
