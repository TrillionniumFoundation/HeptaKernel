# PFE02 complete page-walk campaign and reserved-fault attribution

`summary.json` describes the final executed source, while `report.json.gz` is the
complete original final report. It records 30 PC/Q35 normal/refusal passes,
16 detected compiled defects, and two architecture failures with no qualified
credit. The explicit `reserved_pte_architecture_status` remains `FAIL`.

`originals.tar.xz` retains 1,109 original files:

- `final-campaign/`: the final 48-run campaign, all source snapshots, native
  compiler-control artifacts, objects, images, raw frames, CPU traces and reports.
- `restored-pfe02-original-campaign/`: the earlier complete run of the byte-exact
  archived PFE02 development checker and fixture, before adding the explicit
  architecture-status field and updating the documentation/workflow.
- `source-custody/`: exact QEMU source files and license, Debian source-package
  metadata and patches, runtime/firmware identities, pinned compiler receipts,
  and the source-attribution report.

`manifest.json.gz` gives every original file's byte length and SHA-256. Collection
reread all 1,109 archive payloads and checked them against this manifest. No
target execution credit is assigned to that artifact-only readback.

The source report binds the official QEMU v10.0.13 source to the exact Debian
source package corresponding to the executed pinned ELF. The official and
Debian `excp_helper.c` files match byte-for-byte, and Debian's patch series does
not change that file. `do_fault_rsvd` supplies RSVD without P; the user-load
continuation adds U, explaining the observed 12 instead of the architectural 13.
This source attribution does not claim a local reproducible build of the Debian
binary, a patched-emulator test, or physical-hardware qualification.

The Intel manual is identified by its official URL, section, PDF page numbers
and SHA-256; it is not redistributed here. The original PFE01 failures and
single-PC PFE02 run remain untouched in `../native-pf-user-20261207/`.
