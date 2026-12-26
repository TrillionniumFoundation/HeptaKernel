# Owner/current-frame RF IRQ qualification

[qualification-summary.json](qualification-summary.json) binds the complete
actual campaign, 24 reader controls, 22 changed-real-evidence controls, the
separate linked-stack proof and independent source review. Full Linux
acceptance remains **HOLD**.

| Actual guest | Stopped generations | Hardware IRQs | Selected-frame returns | Handoffs confirmed by the next actual IRQ |
| --- | --- | ---: | ---: | ---: |
| PC | 81 → 96 | 96 | 96 | 95 |
| Q35 | 81 → 89 | 89 | 89 | 88 |
| Total | Both tasks progressed after resume | 185 | 185 | 183 |

The last return on each machine is not counted as a later-IRQ confirmation.
The campaign also binds 374 actual native owner calls, 185 native EOI calls,
2,045 executed CPU boundaries, 370 directly observed saved-flags values,
54 QMP requests, 14 asynchronous events and eight physical dump operations.
Two explicitly unexecuted QEMU TB notifications receive zero execution credit.

## Exact evidence

| File | Compressed bytes | SHA-256 |
| --- | ---: | --- |
| [owner-irq-evidence.tar.xz](owner-irq-evidence.tar.xz) | 312,752 | `e22fa7c71dcd3efbb0a98f2f2f37716917fe0c1f7fd1e8ad28f6dd02eca64745` |
| [owner-irq-failed-attempts.tar.xz](owner-irq-failed-attempts.tar.xz) | 236,632 | `7c660f52fce85d9386a76c3dc56d8488cfd0d09ee5b779b0e478acfdaad61205` |

The positive capsule contains 106 original files, 25,970,902 uncompressed
payload bytes and its manifest. The failure capsule contains 279 original
files, 21,693,399 uncompressed payload bytes and its manifest. Every member,
byte digest, mode and canonical header was read back successfully. The
archives use sorted members, uid/gid/mtime zero and XZ preset 6 with CRC64.

Original absolute paths remain intact under an `original-paths/` prefix. The
capsules are **not standalone**. Their manifests explicitly identify required
compiler/admission artifacts, both toolchains, canonical project helpers,
trusted package-verification tools and the complete isolated QEMU runtime.
Original report paths are not rewritten and earlier failures are not relabeled.

The failure capsule retains two old-profile guest failures, the no-exec-trace
RF diagnostic, three observer-development failures and the first control
harness's expected-message mismatch. These receive zero positive campaign
credit. The successful final campaign is `rf-campaign-r4`, report SHA-256
`ce66b88efb78f5a89d7baccb3594bf528b21f06fadad5c3ba1126b2c1d3a3521`.

## Scope

The original 497-byte IRQ profile, original caller and old evidence remain
unchanged. This candidate uses the independently locked 562-byte RF-preserving
native IRQ export. The actual guest has one BSP, two permanent integer task
contexts and a permanently held epoch 3. It does not prove release,
reclamation, SMP, nested fault/NMI/SMI behavior or a production default.

The separately bound bootstrap stack maximum is 7,520/8,192 bytes. Ordinary
IRQ demand is 9,824/16,384; the conservative diagnostic/alignment envelope is
9,840, leaving 6,536 bytes after reserving the lower canary. Complete runtime
stack qualification and full Linux acceptance remain separate open gates.
