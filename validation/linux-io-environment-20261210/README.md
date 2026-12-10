# Linux positional-I/O diagnostic validation — 2026-12-10

This capsule validates diagnostic artifact preservation. It does not establish
the cause of the historical Linux ELF SIGILL or close a Linux compatibility gate.
Full Linux acceptance remains **HOLD**.

The unchanged 3,507-byte positional-I/O ELF, SHA-256
`aa2e8cfe44938cc57dd0a79b62021e16a875ffbb4f4f36a19f4ed427f06c24a0`,
passed the existing raw Linux prefix, actual exec, and final-file comparisons.
A deliberately injected entrypoint `UD2` still failed the existing successful-exit
assertion. Before that assertion, the harness preserved the complete 8,694-byte
prefix, signal 4, and exact ELF and environment hashes. This intentional control
is not a reproduction of the historical CI defect.

The standalone diagnostic separately observed the actual directory-backed file
reject a seek to `2^63-1` with `EINVAL`; `/tmp` and `memfd` backings accepted it.
All private eight-byte backing files retained their size and contents. Each
backing received nine bounded raw probes. No oracle expectation was changed.
The address probes record observed behavior, without equating an advertised
`la57` CPU flag to active paging mode or treating a differing result as proof of
the historical failure's cause.

`originals.tar.gz` contains the complete JSON observations and stdout prefixes,
the unchanged subject ELF, and the three source/workflow snapshots used for this
validation. `manifest.json` binds each archive member by size and SHA-256;
`receipt.json` binds the archive and records the narrow validation result. Every
archive member was reread and checked against the manifest. Absolute paths in
captured reports identify their original execution locations.

Historical failures under investigation:

- [Open-packet CI run 48283337139](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/48283337139)
- [Common-composition CI run 48283336736](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/48283336736)

No remote CI success is claimed by this capsule. The diagnostic records the
environment inside the actual Linux reference directory before ELF execution;
the owning positional-I/O workflow also uploads an independent environment
observation, including on test failure.
