# Observed normal Linux FS/GS reference

Source commit: `0d58be400a4724cf54fc7c4e40731bf38af84f78`.
This is a completed local reference campaign, not a GitHub Actions execution.
The exact two executing source files are bound in report.json; documentation
was added after execution. The worktree was not claimed to be clean during
execution. Original input paths are retained verbatim for audit.

- Fixed source: Linux 7.3.4 `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.
- PC and Q35: 80 cases and 406 actual Linux arch_prctl calls each, 812 total.
- Fixed guests: 160 HIA planner calls, 160 validator calls, 648 selector reads.
- Separate host process (Linux 6.18.64): 80 cases, 406 Linux calls,
  80 planner, 80 validator, 324 selector reads. These are separate coverage.
- All 20 plan words, complete ABI roots and allocated guards match observations.
- PC and Q35 complete case rows are identical; saved-record replay adds 0 calls.
- Existing 2,780-call plan qualification is a prerequisite, not new calls here.
- Zero HeptaKernel guest or TLS backend executions; default syscall 158 remains
  unqualified and whole-system acceptance remains HOLD.

## Retained files

report.json is the unchanged 183225-byte final run report (SHA256
`9458aec309963ca5bf32785b8e7bdb1f52ce5c58472b63a5131933fe6fb4d1ab`).
artifact-manifest.json is the original 57-file run artifact manifest.
complete-evidence.tar.gz includes all 59 run files (including report and manifest)
and five prerequisite files: the exact planner object plus the native-plan,
plan-host, selector and Linux-build reports. All 64 archive members were fully
read back and compared with original byte lengths and SHA256 hashes.

Archive: 306391 bytes, SHA256
`546604ea92770ce5a60ce1866a15585a7c8913c41083f2d7d4cf3d04b00a2c05`.
archive-manifest.json gives every member's identity. Reading or extracting this
archive is not an execution and does not add native or guest coverage.

Large external compiler, Linux build, and QEMU runtime distributions are not
embedded. Their exact identities and previous qualification references remain
in the included reports. Final ELF text equals the original three complete
object text sections; no loaded guest-text readback is claimed.

Nonzero-selector clearing, out-of-range SET denial, user-copy fault semantics,
HeptaKernel MSR commit, task ownership, SWAPGS transition, default routing and
full Linux acceptance remain open. This campaign only uses normal SET/GET and
fully allocated output roots. No test alters machine code or changes the
production compiler locks, default runtime graph, or fixed stack policy.
