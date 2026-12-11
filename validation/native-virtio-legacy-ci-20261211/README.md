# First remote legacy block CI evidence

The dedicated workflow at commit `69ec6ff1f1e1761d031cc8bf4132737c83f4bb0b`
completed successfully:
[run 48721254709](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/48721254709),
job `149767938106`. Its two PC/Q35 guests complete 36 requests (24 reads and
12 writes), with the same native HIA object as local qualification. Remote
polling differs: 2,562 native calls and returns are recorded.

## Runtime verified; initial transport incomplete

Root independently verified all 11 source input identities against the exact
remote Git commit, all seven retained compiler-qualification artifact identities,
52 available report-manifest artifacts and both complete final disks recomputed
from the initial seeds. The report's native text and object match local evidence.

The upload action's default hidden-file omission excluded one declared input:
`native-virtio-blk-legacy/inputs/.github/workflows/native-virtio-blk-legacy.yml`.
Its source hash matches the exact Git commit, but the file is absent from the
uploaded ZIP. The original archive is retained as received; the missing member
is not silently reconstructed. `summary.json` therefore reports
`INCOMPLETE_ARCHIVE` separately from the runtime report's `PASS`.

Both native block workflows now explicitly include hidden files under their
three declared evidence directories. These directories contain the environment
identity, qualified compiler build and frozen campaign inputs. Corrected remote
reproduction is a separate run and must establish a complete uploaded manifest.

## Archive contents

`originals.tar.xz` retains every file supplied by the original workflow artifact,
including the full compiler evidence, environment records and native block
campaign, plus the original job log and root review. All archive file contents
were reread and are listed in `artifact-manifest.json`. File permissions are
normalized; archived compiler binaries need executable permission before reuse.
The original ZIP's byte count and SHA-256 are retained in the summary.

The authoritative runtime report is
`ci-artifact/native-virtio-blk-legacy/report.json`, with SHA-256
`1ed18a399f688f2a571d9d5f39527d42eb2159baedfce330f46cac4bff1f7615`.

This evidence does not assert that all workflows at the same head passed, and
it does not close any complete Linux obligation. Full acceptance remains HOLD.
