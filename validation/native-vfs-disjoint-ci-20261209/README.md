# Public VFS disjoint dependencies and fixed old-router qualification

This receipt covers CLI/Make/workflow wiring and a fresh native compiler campaign
after moving the historical router comparison into a fixed source fixture.
The disjoint compiler overlay, bootstrap implementation, lock and native compiler
remain unchanged. The native compiler SHA-256 is
`f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07`.

## Dependency wiring

The existing host CLI and eight existing guest CLIs accept
`--disjoint-compiler-dir`. The guest entry points resolve that path before
creating their isolated workspaces and forward it to the recursive worker.
The shared guest builder forwards the directory to the public router builder;
shared identities validate the separately locked compiler, and frozen inputs
include the vector builder's complete source path set.

The common guest link check obtains the arena and observation sizes from the
prepared workload, retaining the old 4,192/27,056-byte defaults. It checks the
actual arena plus both guards, right-guard position and observation span, and
records both actual sizes. Native guest execution is retained by the separate
guest campaigns and receives no execution credit in this directory.

All nine CLI help commands executed successfully. Make expanded 13 applicable
build/test targets under each of four layouts: conventional defaults, CI build
directories, a custom sibling layout with a trailing slash, and an explicit
compiler path containing spaces. All 52 expanded arguments matched the selected
layout. The three existing workflows bootstrap the disjoint compiler before
their dependent calls, explicitly pass its directory, retain its artifacts, and
cover all source/support/lock changes through scoped directory path filters.

The unified workflow also runs the independent `test-native-vfs-iovec` target,
the new public-router `test-linux-vfs-iovec-dispatch` target, and the separately
owned `test-guest-native-vfs-iovec` target. The latter's driver and Make fragment
are supplied by the guest lane. The public router builder/source and its new
host campaign are supplied by root. Workflow ordering and command construction
were checked locally; this is not a claim that GitHub Actions ran successfully.

## Stable historical fixture

`tests/fixtures/hia_disjoint_legacy_router.hepta` preserves the exact historical
router at SHA-256
`649e51330c167a941c81d5bd82983b6d0ed2000a1a9531d9a61f92d87b7bab1f`.
The compiler campaign checks that identity, freezes the fixture, and feeds its
same bytes to the old and new compilers. Production-router evolution therefore
does not silently change the historical comparison workload.

The fresh campaign passed 32 complete-byte native calls, 42 compiler refusals,
36 old-profile decisions/output comparisons, 13 native range cases, one empty
sibling pointer-wrap trap, 10 dirty/reused native compiler workspace calls, and
all eight compiled controls. All 51 source inputs were reread unchanged.
`qualification-report.json` is the unmodified report from that campaign.

The 718-member raw archive includes the complete qualification directory,
original stdout/stderr, Make expansion outputs, CLI/workflow receipts and all
25 owned source files. Every member was decompressed and hash-checked again;
`raw-manifest.json` identifies them. `evidence-receipt.json` binds the results,
source identities and archive, and `SHA256SUMS` binds this directory.

Root's subsequent host-control binding update is a separate change. This branch
does not overwrite it or claim its native public-router host results. Full Linux
acceptance remains HOLD.
