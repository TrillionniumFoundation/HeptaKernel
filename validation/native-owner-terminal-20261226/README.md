# Retained native owner terminal evidence, 2026-12-26

The fresh instruction-count-clock campaign passed on PC and Q35: 2 guest boots,
16 genuine hardware IRQs, 2 native terminal releases, 2 stale release refusals,
and 4 HIA quiet calls. Full raw-trace, QMP, final physical-state readers and a
separate-process saved replay passed. Scope remains one BSP, two permanent task
allocations and a nonreturning terminal. Physical reclamation, production
adoption and full Linux acceptance are not claimed.

`receipt.json` is a compact metadata receipt. `retained-data.tar.gz.b64` is the
actual deterministic gzip/tar archive encoded as text for GitHub transport.
`archive-manifest.json` binds all 98 raw members to their original absolute path,
byte length and SHA-256. The archive contains all 79 files in the complete r5
output, including the report, original raw trace/QMP wire, decoded journals,
CPU/PIC observations, full image/BSS dumps, build artifacts, source copies and
command logs. It also contains the original owner and quiet provider build
directories and the QEMU qualification report.

The archive is a portable retained-data package. It does not bundle the system
compilers or the entire signed-package QEMU runtime. Original reports keep their
original absolute path roles. Extracting the data at another location does not
rewrite those trust bindings or by itself rerun the native qualification.

```sh
python3 validation/native-owner-terminal-20261226/verify_archive.py
python3 validation/native-owner-terminal-20261226/verify_archive.py \
  --extract /absolute/new-retained-data-directory
```

The verifier checks every archive byte identity and the original report's exact
complete artifact census. It executes no guest. The retained runtime reader
requires the separately qualified source/tool environment and original path
roles described in `docs/native-x86-owner-terminal-v1.md`.

`failed-attempts.json` is explicitly a metadata summary of r1 through r4, with
their original report/launch/machine/log identities and paths. Their raw files
remain in their original local output directories; those failure files are not
inside this publication archive and are not reinterpreted as successful boots.
The r5 PC/Q35 pair is a fresh complete campaign, not selected successes combined
from the failed attempts.

The r5 report SHA-256 is
`a42a17ed94f42391fe2e35b5bd86912835e3d76a80175146fe04ebb5e0def263`.
The linked guest32 image SHA-256 is
`a401c0cac8174ff25da6861409cc9e7695d8840c8345bdc6f6e0828364f3dae8`.
The exact virtual-clock arguments are `-icount shift=3,align=off,sleep=off`.
