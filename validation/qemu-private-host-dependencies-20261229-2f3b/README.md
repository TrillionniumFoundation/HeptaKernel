# Private QEMU host dependency restoration

The extended restoration and separate saved readback both passed. The exact
existing QEMU executable was restored with 15 pinned packages, including seven
new private dependency packages. Readback checked all 470 private payload
entries and 50 resolved shared-library identities.

This directory preserves the original restoration report, independent readback,
package extraction commands and outputs, dependency listing, exact version
output, and the official Debian package-index selection. The earlier failed
eight-package attempt remains in `original-eight-package-attempt.json`.

The package payload and executable stay external at the paths recorded in the
reports. Reproduce them with `tools/restore_qemu_10_0_13.py
--with-host-dependencies --output <fresh-directory>`. Every package is checked
against a fixed size and SHA-256 before extraction. This directory does not
claim to bundle the emulator or the host's shared libraries.

Restoration performed no guest executions and grants no kernel behavior credit.
