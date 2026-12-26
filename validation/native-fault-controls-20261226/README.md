# Native fault-control qualification — 2026-12-26

The frozen source candidate at `1260ceba861f962a2e0d8572a0356926c1b0bee3` is now compiled and executed as a native component.

- `native-report.json`: the original successful component campaign; 126 host refusals and 132 CPL0 captures, totaling 258 positive native calls. Two positive PC/Q35 boots and two separately counted missing-store control boots.
- `native-campaign.tar.gz`: all 130 original retained artifacts plus the original campaign report, including source snapshots, compiler outputs, both image formats, commands, host observations and exact guest debug output.
- `stack-unit.json`: 13 source/assembler/machine-analyzer tests, including 309 byte corruptions, 28 symbol mutations and separate baseline/candidate source roots; zero fixture-image execution.
- `saved-controls.json`: semantic readback of the complete retained campaign and eight rejected saved-data corruptions; zero new native calls or boots.

Archive size: 53,737 bytes. SHA-256: `e786f90beaba3e617dcd14c0534d9d273d5355c36d8812d9841380c68d441492`.

Extract the archive into a fresh directory and run `tests/disk_init_fault_controls_native.py --output /absolute/extracted/native-campaign --verify-saved`. This uses the current semantic reader against the original captured generation. The source/byte/observation checks do not re-execute the archived programs.

The successful native generation remains distinct from two earlier harness debugging attempts: an unexpected low host allocation was refused before a privileged call, and a QEMU `-no-shutdown` option prevented the first completed PC observation from terminating. The qualified campaign uses an explicitly invalid mapped-buffer span and omits that observer option. Target HIA source and native helper text are unchanged by both harness corrections.

This qualification covers the isolated helper and additive static checker. Complete exception-entry runtime integration, four whole-image stack proofs and default-image selection retain their own acceptance results. See [the component implementation notes](../../docs/native-disk-init-fault-controls-native.md).
