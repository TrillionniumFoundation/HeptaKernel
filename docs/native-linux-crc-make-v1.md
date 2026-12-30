# Native CRC Make commands

The root Makefile and `tools/linux_crc_native_v1.mk` expose the same complete
CRC8 campaign. The caller supplies the existing qualified Core and disjoint
compiler paths. Each campaign creates a fresh work directory and checks the
source author, independent cases and original-C dependencies before building
and executing all declared ordinary, retained, protected and incorrect subjects.

```sh
make qualify-linux-crc8-v1 \
  HIA_CRC_CORE_COMPILER=/qualified/core \
  HIA_CRC_DISJOINT_DIR=/qualified/disjoint \
  HIA_CRC_NATIVE_WORK=/fresh/crc-work
```

`qualify-linux-crc-v1` selects every component in the CRC group, currently CRC8.
The standalone fragment accepts the same variables with
`make -f tools/linux_crc_native_v1.mk qualify-linux-crc8-v1`.

Saved replay uses the complete original report and captured artifacts:

```sh
make replay-linux-crc8-v1 \
  HIA_CRC_REPLAY_REPORT=/original/crc8-v1/native/report.json \
  HIA_CRC_REPLAY_WORK=/fresh/crc-replay
```

The replay path checks complete source bindings, executable and library bytes,
real physical argument arrays, full returns, byte-owner transitions, separate
checksum carries, protection geometry and exact attempt/return events. Its
execution audit permits the required static decoders and rejects fresh target
calls, compilers, library loads and guests.

The [CRC8 qualification](native-linux-crc8-v1-qualification.md),
[complete retained evidence](../validation/native-linux-crc8-v1-20261230/README.md)
and [Make entry evidence](../validation/native-linux-crc8-entry-v1-20261230/README.md)
define the observed component scope. Kernel caller integration and the remaining
`lib/crc` functions retain their own obligations in the coverage ledger.
