# Native IPv6 UDP and six-protocol device qualification

The implementation and tests were based on HeptaKernel commit
`f847f431e560c7847b4a8f89e0b68dacb955f7e0`. The original code, generated native
objects, linked images, raw device observations and unmodified reports from
the following executions are retained in the four archives in this directory.
`summary.json` records their byte lengths and SHA-256 values. `environment.json`
records the actual compiler, QEMU executable, local launch wrapper, original
firmware file hashes and successful invocation arguments.

| Archive | Original execution | Result |
| --- | --- | --- |
| `udp6-device-original.tar.xz` | `udp6-device-r2` | PASS: 4,675 host cases, 74 protected-page calls, seven compiled controls, 16 PC/Q35 native/control runs |
| `endpoint6-native-pci-original.tar.xz` | `endpoint6-final-r1` | PASS: all six host suites, 289 mixed frames, 23 dispatch refusals, 177 protected-page calls, 13 controls, 28 native PCI device runs |
| `endpoint6-discovered-original.tar.xz` | `endpoint6-discovered-r1` | PASS: 40 device runs over seven discovered placements and eight dynamic NDP learning runs |
| `exploratory-failures-original.tar.xz` | `udp6-host-r1`, `udp6-device-r1`, `endpoint6-device-r1` | Retained failed explorations described below |

The endpoint's host suites contain 12,466 accepted and 18,741 refused cases.
Its positive device cases each process 289 inputs, emit 145 byte-exact replies
and recover after 144 refused requests. Native PCI cases also observe all ten
PCI configuration operations and six multicast filter operations on both
boards. The discovered cases observe thirteen PCI operations per execution.
The standalone UDP6 positive runs each process 97 inputs and emit 49 exact
replies. All packet bytes are retained in the original reports.

## Failed explorations retained

1. The first host campaign did not detect the compiled UDP-length mutation:
   its malformed test packet also had a checksum inconsistent with the IPv6
   length. The test generator was corrected to retain a valid checksum while
   breaking the independent UDP-length relation. All seven controls were then
   detected. The native implementation itself did not change.
2. The first device attempt could not load `bios-256k.bin` from the local QEMU
   firmware path. No kernel success was credited. The wrapper was repaired to
   expose the original package firmware files, and every device case was run
   again in a new directory.
3. The first mixed device stream did not detect the absent-checksum mutation:
   its unsupported-EtherType injection happened to replace both zero-checksum
   witnesses. The generator now preserves all UDP6 malformed cases and keeps
   the EtherType injections on the other protocol lanes. All thirteen controls
   were then detected, with a complete fresh final run after input-hash
   inventories were extended for the new test dependency.

Every final report's frozen source inputs were checked against the integrated
worktree before packaging: 73 report entries matched. The archive contains
actual observations, including the three failed reports; summary values do
not replace them. Each `.tar.xz` file can be unpacked with `tar -xJf FILE`.

The added behavior is a fixed-address, fixed-header IPv6 UDP echo endpoint.
No kernel socket ABI, generic network stack, receive IRQ implementation or
full Linux acceptance gate is claimed. The full target remains `HOLD`.
