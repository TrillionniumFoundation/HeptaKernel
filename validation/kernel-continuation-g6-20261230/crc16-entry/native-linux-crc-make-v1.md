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
`qualify-linux-crc-v1` selects both components, CRC8 followed by CRC16. The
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
