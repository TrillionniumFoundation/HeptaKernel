# Fresh current102 source inventory regression

The first ROG build at `60b21e6235bd79923b9ec43bb3e0c46c847756f5` ended with exit 1 after 521.948086 seconds. Its original native101, candidate, selection and image stages completed, but the final source-build verifier refused the top-level report. The attempt remains FAIL; it was neither cancelled nor timed out.

The initial source inventory captured 586 files. The completed image reported 537 source inputs, including five historical observer fixtures omitted from the top-level inventory. The original overlapping file receipts were identical. `source-gap.json` records every missing file and its actual retained identity.

The source builder now obtains the historical disk observer fixtures and linker inputs through their original module constants and captures them before any compilation. The strict image-source inclusion check and the exact source/snapshot inventory check remain unchanged. A regression checks the actual retained fixtures and refuses altered snapshots.

This record contains the original terminal status, complete runner report, complete stderr and source difference. The full failed attempt remains at its original ROG paths. It supplies no successful source-build, transport, guest or whole-Linux qualification. A new source checkout and new output directory are required for the corrected build.

