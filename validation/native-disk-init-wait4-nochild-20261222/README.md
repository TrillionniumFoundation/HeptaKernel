# Default-frame wait4 source and native compilation — 2026-12-22

The optional HIA wait4 no-child caller and complete integration harness are
published on source baseline `881e3e674a6487c928e99d591e719815149976ba`.
The [contract](../../docs/native-disk-init-wait4-nochild.md) describes its closed
single-process premise, Linux return precedence, complete-root writes and
preserved original providers.

This first increment completed 14 source/oracle tests, six complete-source and
integration inverse tests, and two actual User-view native compilations. The
outputs are byte-identical: 123,912 bytes, 20 ABI records and 35 external
relocations. The object SHA-256 is
`d667da90a65f8164e6ad86331997e263b7653656650a6a36c6b2806358b81329`.
The original compiler qualification and complete source/input/output readback
also pass. Exact command outputs are retained beside `summary.json`.

`compile-evidence.tar.xz` preserves the original compile report, both raw compiler
stdout/stderr streams, the emitted ELF, complete captured input closure and
attempt receipt. Absolute paths in those original receipts identify the actual
execution environment. They are not rewritten to manufacture a later run.

This checkpoint records **zero native caller invocations and zero guest boots**.
The 102-object image, host calls and guest campaign retain separate requirements.
The default runtime remains101; full Linux acceptance remains **HOLD**.

## Independent Linux reference and portable guest tools

The follow-up [reference-and-tools summary](reference-and-tools/summary.json)
retains 37 passing source/inverse/routing/tool-selection tests. The independently
launched Linux 6.18.64 worker completed 2,278 raw calls: 2,256 wait4 requests,
20 separate ABI/routing aliases and two non-reaping waitid premise probes.
The wait4 results are 1,792 ECHILD, 256 ESRCH and 208 EINVAL; all20 aliases returned
ENOSYS on this host, and both premise probes returned ECHILD. Complete requests
and results, the prior zero-subject-call environment refusal, and the pinned
Linux source are preserved in `reference-and-tools/linux-reference.tar.xz`.
Independent saved verification adds no calls.

The guest runner now derives its command environment from qualified Python,
binutils and portable e2fsprogs identities. It rejects missing, shadowed, changed
or non-executable commands and checks the selected environment before every case.
Saved verification regenerates and compares the same seven command bindings.
This fixes the former hard-coded system PATH that discarded qualified portable
tools. These reference/tool checks add zero HIA calls or guest boots.
