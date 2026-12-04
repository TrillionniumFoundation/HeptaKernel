# Native CPL3 variable-length I/O receipt — 2026-12-04

Executed `make test-guest-io-native test-guest-io` with the locked production
core compiler and QEMU 10.0.13, PC and Q35 under TCG. The native campaign passed
1,441 checks and rejected six separately compiled mutations. The guest campaign
passed 28 image/machine observations: 43 genuine syscalls on each positive
image, and exact CPL3 failure observations for all 13 negative variants. Each
image binds 25 complete native HIA text sections unchanged.

`native-report.json` records independent model and protected-memory results.
`guest-report.json` records actual QEMU exits, hardware CPL3 events, expected
frame counts, and log/trace hashes. `linux-oracle.json` contains 34 matching raw
Linux syscalls and explicitly records stricter-boundary exclusions and the
Linux file-size-limit EFBIG versus bounded-RAM ENOSPC difference.

`build-receipt.json` losslessly factors repeated object metadata into a positive
baseline and per-case overrides; it retains the original full build-manifest
hash, every observer input digest, original/mutated native source and text
identities, every image hash, and the exact tested boot Git blob. Objects,
images, serial logs and interrupt traces are generated under `build/guest-io-*`
and retained by `.github/workflows/vfs-guest-io.yml`.

`existing-fixtures.json` additionally records byte-identical preprocessed FCNTL
and FD_EXEC fixture assembly before and after the four I/O boot hooks. This
compares the actual selected assembly without relying on disabled-source
inspection. Earlier one-byte subjects and existing fixtures remain unchanged.

These observations cover fixed descriptors, a single exclusive owner and a
pre-mapped one-page user span. Privilege adapters and independent observers
remain assembly. Full Linux acceptance remains HOLD. See `docs/vfs-guest-io.md`
for exact native contracts, admitted cases and remaining boundaries.
