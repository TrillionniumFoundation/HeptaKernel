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
