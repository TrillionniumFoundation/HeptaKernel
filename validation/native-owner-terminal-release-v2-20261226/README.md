# Integrated native terminal release evidence, 2026-12-26

The first fresh PC/Q35 v2 campaign passes: 2 guest boots, 16 genuine hardware
IRQs, 6 integrated HIA export calls, 2 native terminal releases, 2 dirty
admission refusals, 2 stale refusals and 10 native quiet-body calls. Both full
readers and a separate-process saved replay pass. The native input is the
frozen, twice-compiled v2-r2 object.

Each real dirty transaction keeps IF clear and epoch 3 but unmasks the stopped
timer LVT to `0x51`. It returns native quiet status 5 and public result zero,
with no private `f21` entry and no epoch change. Healthy and stale transactions
both enter the private quiet and lease bodies, returning 4 and zero respectively.
Complete task allocations, registration, triad, IDT/dispatch, page tables,
control stack and final quiet hardware state all pass independent observation.

`receipt.json` is the compact metadata receipt. `retained-data.tar.gz.b64` is the
actual deterministic gzip/tar archive encoded for text transport. All 109 raw
members are bound by original path, size and SHA-256 in `archive-manifest.json`.
They include every one of the 81 files in the complete v2 guest output, plus the
original owner, quiet and integrated-provider build directories and the QEMU
qualification report. Raw trace/QMP wire, decoded journals, CPU/PIC observations,
full physical dumps, source copies, objects and command logs are included.

```sh
python3 validation/native-owner-terminal-release-v2-20261226/verify_archive.py
python3 validation/native-owner-terminal-release-v2-20261226/verify_archive.py \
  --extract /absolute/new-v2-retained-data-directory
```

The portable archive verifier checks every member and the original complete
artifact census without executing a guest. It does not bundle system compilers
or the full signed-package QEMU runtime. Original reports retain their exact
absolute trust roles; extracting elsewhere does not rewrite those roles or
constitute a fresh native qualification.

`failed-attempts.json` records that this v2 guest campaign passed on its first
attempt. The separate v1 failures remain in their original v1 publication and
local evidence directories. Native development compilation probes are not
counted as qualified guest runs.

Report SHA-256:
`ac132325797fb1aaa80beb02371724c92200c901c74dd4878de27854a56078eb`.
Guest image SHA-256:
`1e9e873589b7a9bbe827014e3f27c842cfefb1316a79acac44bd3762354fcc50`.
The exact clock profile is `-icount shift=3,align=off,sleep=off`.

Scope remains one BSP, permanent task storage and an explicit caller-owned
nonreturning stack pivot. Physical reclamation, SMP, production adoption and
full Linux acceptance remain unclaimed.
