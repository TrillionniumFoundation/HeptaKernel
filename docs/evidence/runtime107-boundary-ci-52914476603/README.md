# Runtime107 boundary CI: observed execution and archive readback

GitHub run [52914476603](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/52914476603) tested commit `5a9e4142fc1bcb401c9284b9515984d8c775afb1`. Job `163819519960` completed successfully.

## Execution evidence

The original six test processes all exited zero: checkpoint restoration 28 tests, CI process handling 12, archive custody 14, qualification bookkeeping 25, saved-image reader 9, and clock-domain handling 12. The sum is **100 tests**. The original report, each raw stdout/stderr, and each reported byte length and SHA-256 were read back from artifact `18309992725`.

The complete production provider imported 256 local source files in the real Debian runner. Its independent preflight observed the host boot identifier, time-namespace device/inode, both namespace offsets and CLOCK_MONOTONIC. The original preflight stdout is preserved. This establishes that this runner supplies the required clock information; the earlier local missing-namespace failure remains a separate observation.

## Source transport finding and repair

The original artifact ZIP is 45,579,791 bytes, SHA-256 `529d6d6603f58d996ebf728df1878503a10db9a7d2baea52d98fe9864662f937`. Its source freeze recorded 7,181 files. All 7,178 source files actually present in the ZIP match their frozen sizes, SHA-256 values and Git blob identities.

Three frozen workflow files are absent from that original ZIP because the upload step omitted hidden files:

- `ci-sources/.github/workflows/hia-production-kernel-entry-v3.yml`
- `ci-sources/.github/workflows/hia-runtime107-boundary-checks-v1.yml`
- `ci-sources/.github/workflows/hia-uname-runtime107-v1.yml`

The original readback therefore records `complete_source_transport_status=INCOMPLETE`. The workflow now explicitly sets `include-hidden-files: true` when uploading the strictly controlled evidence directory. This change requires a later actual CI archive to demonstrate complete transport. The earlier artifact and its readback are not rewritten.

## Preserved material and scope

`evidence.tar.xz` contains the original top-level reports, source-freeze context, real preflight streams, six test-process stream pairs and the new readback. It is a compact evidence selection from the original ZIP, not a copy of every archived source payload. The source payloads were checked directly in the original ZIP by `readback.py`.

No new HIA compiler, native kernel subject or guest ran in this boundary job. Full runtime107 execution depends on a separately successful runtime105 checkpoint. These checks do not change the default kernel or whole-Linux acceptance, which remains HOLD.
