# Binding QEMU qualification artifacts to their runtime roles

`tools/verify_owner_qemu_runtime_roles.py` adds explicit role binding to the
retained, signed-package QEMU qualification. The caller supplies the expected
runtime root. The reader binds the QEMU executable, launcher, signed index,
release, package plan, signature logs, each downloaded package, shell and
Python executable to their canonical paths and current complete identities.
The native QEMU executable must also match its fixed qualified SHA-256 and
its executable entry in the extracted package inventory.

The reader loads only the exact retained 10,955-byte qualifier whose SHA-256
is `99b2cfe20c600099c7877ee0208adacdcab216c4f4756cda814e4bdf37d71a98`.
That qualifier performs its complete signature, package and extracted-file
verification. Report bytes and all bound roles are checked again afterwards.
The existing qualification report and its original source stay unchanged.

## Observed omission and verification

The retained qualifier checked the complete runtime and separately checked
the file identified by the report's `binary` field. Its saved-report reader
did not require that field to identify the runtime's QEMU executable.
An actual copied-report control, replacing that field with the valid launcher
identity, passed the retained reader. The new reader rejects it before any
artifact can be accepted under the wrong role.

The strengthened reader passed a full readback of the original runtime:
90 signed packages and 1,947 extracted files. Twenty-four copied-report
controls were rejected, including role substitutions, a same-content launcher
copy with a recomputed identity, altered runtime roots, the wrong qualifier,
wrong version/archive source, a missing or non-executable binary inventory
entry, package path escape, a boolean file size, duplicate JSON keys and a
non-finite JSON value. The original report and every bound artifact were
checked unchanged after these controls. The control campaign ran the retained
full verifier twice and started no guest.

This correction strengthens saved qualification consumption. Existing guest
execution counts remain those of their original campaigns. It does not
replace their QMP, physical memory, instruction trace or full image checks.

## Use

```sh
python3 -I -S -B tools/verify_owner_qemu_runtime_roles.py \
  --report /absolute/qualified-qemu/report-r2.json \
  --expected-root /absolute/qualified-qemu \
  --output /absolute/new-role-readback.json

python3 -I -S -B tests/owner_qemu_runtime_role_controls.py \
  --reader tools/verify_owner_qemu_runtime_roles.py \
  --report /absolute/qualified-qemu/report-r2.json \
  --expected-root /absolute/qualified-qemu \
  --output /absolute/new-role-controls
```

Outputs must be new paths. Full verification requires the original qualified
runtime, original retained qualifier and its recorded absolute dependencies.
The committed compact evidence archive contains copied reports, the readback,
control inputs and sources; it does not contain the entire installed QEMU
runtime or promise relocated replay. The qualified launcher is an isolated
package runtime and makes no system package installation or configuration
change.
