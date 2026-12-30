# CRC8 HIA source and independent source interpretation

The new 10,549-byte HIA implements both table-population directions and the
checksum through three call-free exports. Source generation passed; the first
independent source-model run also passed all eight functional groups.

The actual interpreted run contains 552 table-population calls and 2,137
checksum calls. It compares 138,752 table bytes, retains 54 readonly-alias calls,
and verifies 23 admission refusals without any memory access. Both directions
cover every polynomial byte and table position. Checksum cases include every
initial byte, full-u64 extent refusals, empty-input behavior, 8,193-byte buffers
and four-part continuation.

This batch contains zero native HIA calls, original-C calls and compiler
processes. Native qualification and the original C dependency/type closure
remain pending. The production default and whole-Linux acceptance are unchanged.

`model-report.json` is the unchanged actual source-model report. The single
`source-evidence.tar.gz` retains the full source inputs, the original upstream
files and permission notice, generation commands/results, typed-model creator,
and all source-model command/process/stdout/stderr/report bytes. `manifest.json`
binds every regular member to its original path, mode, byte count and SHA-256.
Every member was read back and compared byte-for-byte to its live original.

See [the interface and remaining work](../../docs/native-linux-crc8-v1.md).
