# Resident stat/lstat string-provider evidence — 2026-12-28

The complete parallel caller passes 28,449 production native entries and
28,449 independently compiled original-owner entries against the independent
root-stat model. A separate protected-memory process adds 146 entries of each
owner, including 30 inaccessible malformed-shape calls and 116 complete
guarded-root calls. Four compiled incorrect callers are detected, one actual
call each. Eight saved-replay controls pass.

The candidate includes all 28 original functions and the complete six-export
string/span provider. The two-object native gate admits eight records and
one external relocation. Both old and new owner entries require 33,376 of the
unchanged 65,536-byte stack policy, for a measured change of zero bytes.

`native-report.json` is the unchanged successful run3 report. Earlier attempts
remain in the workspace and receive no qualification credit: run1 reached a
missing Python `fcntl` name before any native entry, and run2 completed the
host/protected catalog but its fourth negative-control source was rejected
because it removed the only predecessor of a block. Run3 retains the edge
and changes that incorrect control's return constant instead.

`saved-replay.json` contains actual captured audited replay output.
`replay-controls.log` preserves the captured eight-test transcript. Replay
reconstructs every complete observation and performs no subject compilation,
native library loading or subject calls. It may run the recorded `objdump`
decoder for the linked stack proof.

`native-evidence.tar.xz` retains the complete successful raw campaign,
original and candidate native objects, duplicate compiler outputs, native
prelink and linker outputs, every full-root binary observation, protected
mapping records, the four compiled incorrect graphs, source dependencies,
and the Core, Disjoint and Views compiler directories. It also retains the
audited replay driver and read inventory. The import-only audit failure was
recorded separately; the successful audit initializes Python's own ctypes
module before prohibiting native subject loading.

`manifest.json` identifies every archive member, original path, mode, size
and hash. Every member is independently reread after compression. Audit
bytecode paths are retained as their matching Python source files. System
Python, the assembler, linker and decoder remain external dependencies with
recorded identities; this is not a self-contained operating-system image.

Archive members begin with `rootfs/` and preserve original path components;
reports retain original absolute paths. Restore only into an isolated empty
filesystem. Fresh reproduction uses `tools/vfs_path_stat_root_string_v1.mk`
and the documented qualified compilers.

This archive qualifies the parallel ordinary caller. It makes no default
runtime or guest-execution claim. Linux acceptance remains `HOLD`.
