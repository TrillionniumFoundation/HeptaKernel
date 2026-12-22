# Workspace lease v1 evidence, 2026-12-22

The `native/` capsule qualifies the additive closed HIA component and preserves
the original activation implementation and compiler lock. It does not execute
privileged code on the host and includes no guest-execution claim.

| Evidence | Value |
|---|---|
| Native report status | COMPILED |
| Source functions / reachable native functions | 30 / 31 |
| Actual empty-PATH compiler calls | 4 |
| Subject native text | 31,418 bytes |
| Exact retained original activation body | 10,570 bytes |
| Maximum / policy stack requirement | 8,088 / 28,384 bytes |
| Fixed capacity | 65,536 bytes |
| Archive bytes / regular members / raw bytes | 667,276 / 45 / 8,914,466 |
| Archive SHA256 | `8d9b6f1eeef3a460b45727adf33b51d4ae96bf362f657f47ab4dee92a8581e61` |
| Native report SHA256 | `748d0d4f3121e0befae17c3390b4b562e9e0ee9792f2fdf2ccc34e11bcd6c94b` |

`native/archive-readback.json` records complete byte and mode comparison after
compression. `native/archive-members.json` lists payload identities, and
`native/original-paths.json` preserves strict absolute-path reconstruction.
`package_native.py` packages an already qualified report without new compiler
calls or guest boots. Matching Python and recorded host-tool runtime libraries
remain environment prerequisites.

See [the component contract and reproduction steps](../../docs/native-disk-init-workspace-lease-v1.md).
The lease retains legacy `HKUSR001` identity and has no transferable paired-task
or full-Linux acceptance claim.
