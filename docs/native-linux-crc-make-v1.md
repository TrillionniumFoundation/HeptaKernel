# Native CRC Make commands

The root Makefile and `tools/linux_crc_native_v1.mk` expose the complete CRC8
and CRC16 qualification campaigns. Each command requires the existing
qualified Core and disjoint compiler paths, creates a fresh work directory,
checks the source author and independent tests, and runs the complete build,
native and audited saved-replay stages.

```sh
make qualify-linux-crc16-v1 \
  HIA_CRC_CORE_COMPILER=/qualified/core \
  HIA_CRC_DISJOINT_DIR=/qualified/disjoint \
  HIA_CRC_NATIVE_WORK=/fresh/crc-work
```

Replace `crc16-v1` with `crc8-v1` for CRC8. The aggregate
`qualify-linux-crc-v1` selects CRC8, CRC16 and then CCITT/ITU-T. Parallel Make may schedule
independent components concurrently. The
standalone fragment accepts the same targets and variables:

```sh
make -f tools/linux_crc_native_v1.mk qualify-linux-crc-v1 \
  HIA_CRC_CORE_COMPILER=/qualified/core \
  HIA_CRC_DISJOINT_DIR=/qualified/disjoint \
  HIA_CRC_NATIVE_WORK=/fresh/crc-work
```

Saved replay checks the original report and its complete captured artifacts:

```sh
make replay-linux-crc16-v1 \
  HIA_CRC_REPLAY_REPORT=/original/crc16-v1/native/report.json \
  HIA_CRC_REPLAY_WORK=/fresh/crc-replay
```

CRC8 uses `replay-linux-crc8-v1` and its own original report. Each replay checks
source bindings, executable and library bytes, physical arguments, full HIA
returns, actual C return types, complete backing owners, retained CRC states,
protection geometry and attempt/return events. Its audit permits only the
required original static decoders. It rejects new target calls, compilers,
target library loads and guests.

CRC8 covers mutable population tables and readonly checksum aliases, with
original-C void and unsigned-char returns. CRC16 covers one readonly byte
view and original-C unsigned-short returns. These are separate contracts;
the shared Make fragment only selects each unchanged native driver.

The [CRC8 qualification](native-linux-crc8-v1-qualification.md) and
[CRC16 qualification](native-linux-crc16-v1-qualification.md) describe the
observed native scope. Complete retained records are in the
[CRC8 capsule](../validation/native-linux-crc8-v1-20261230/README.md) and
[CRC16 capsule](../validation/native-linux-crc16-v1-20261230/README.md).
The [CRC8 entry evidence](../validation/native-linux-crc8-entry-v1-20261230/README.md)
and [CRC16 entry evidence](../validation/native-linux-crc16-entry-v1-20261230/README.md)
record route checks and actual saved replay through Make. The CRC16 entry
checks both components' printed root/fragment routes and executes only its
new CRC16 saved-replay route.

The root Makefile's existing default production target is preserved. Kernel
caller integration, the remaining `lib/crc` functions and whole-Linux
acceptance retain their separate obligations in the coverage ledger.

## CCITT and ITU-T

`qualify-linux-crc-ccitt-itu-v1` uses the same qualified Core, disjoint and
fresh work variables. It invokes the unchanged four-export native campaign.
That driver creates its output directory, checks its author, builds HIA and
original C, executes its complete observations and four deliberately incorrect
subjects, and verifies the retained result. The standalone original fragment
remains available as `tools/linux_crc_ccitt_itu_v1_native.mk`.

```sh
make replay-linux-crc-ccitt-itu-v1 \
  HIA_CRC_REPLAY_REPORT=/workspace/scratch/cf5004cdb9a7/hk-ccitt-native-campaign-r2/report.json \
  HIA_CRC_REPLAY_WORK=/fresh/ccitt-review
```

This public replay selects the independent saved auditor for the existing
published CCITT/ITU-T batch. Its report, summary and member inventory have
fixed byte-count and SHA256 pins. `HIA_CRC_CCITT_SUMMARY` and
`HIA_CRC_CCITT_MEMBERS` may point to another location containing the same
original bytes. They cannot select another campaign or a new qualification
result. The original report and its path-bound build, source and tool inputs
must remain at their recorded paths. A missing or changed input is refused;
the reader never rebuilds a subject. Its output directory must be fresh.

The reader completed once directly, with 398,710 typed observation records,
398,742 historical HIA returns, 398,688 historical C calls, 300 retained
members and 105 sources. It used five static decoders, with zero new subjects,
compilers, target-library loads or guests. Its sixteen synthetic contracts
reported success. Eight subsequent Make dry runs checked root and standalone
argv, aggregate composition, paths with spaces and missing-argument refusal.
No second actual reader execution was performed through Make.

The [auditor documentation](native-linux-crc-ccitt-itu-v1-saved-audit.md)
defines its complete boundaries. The
[code-recovery delivery](../validation/native-linux-crc-ccitt-itu-v1-code-recovery-20261230/README.md)
distinguishes the recovered, hash-matched source from original cloud execution
files that were unavailable when this code was published.
