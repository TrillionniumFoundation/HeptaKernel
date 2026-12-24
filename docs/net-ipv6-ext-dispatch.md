# Native IPv6 metadata gate into unchanged direct UDP validator

This opt-in RX dispatch candidate consumes the actual qualified Linux extension-inspector output and preserves the existing Ethernet admission and direct-only UDP validator unmodified. It does not transmit, publish to any socket, mutate the default route or acquire production ownership.

The non-HIA fixed-view SysV adapter `net_ipv6_ext_dispatch` sequences existing admission, native raw inspection, native HIA metadata gate and **only** class 0 existing raw `ipv6_udp_input`. The gate uses the exact admitted datagram and eight-byte private metadata view (little-endian original offset/return bit pattern, next header, two wire-order fragment bytes, unused scratch). Its output class is diagnostic and restrictive; no extension option semantic validation or reassembly is implied. On admitted frame, output first eight bytes are offset/return u32 LE, next header u8, fragment field wire-order bytes, class u8. Other output/state/packet bytes unchanged. Admission rejection returns 0xfffffffe, no output mutation. For class 0, return unchanged UDP payload view packed per incumbent validator, or 0xffffffff if rejected by it; all other classes return 0xffffffff. The gate does not transform/remap ext-bearing packets into direct UDP.

| Class | Meaning |
|---|---|
| 0 | Direct UDP candidate: initial/final protocol UDP, offset 40, fragment field zero, at least complete UDP header. Invoke existing UDP length and full pseudo-header checksum validator. |
| 1 | Immediate single atomic Fragment→UDP candidate, offset 48, zero fragment field and reserved byte, complete UDP header. **Not dispatched** by this direct-only path. |
| 2 | Non-first fragment with complete fragment header and non-zero fragment offset. No delivery. |
| 3 | Final observed fragment field M bit set, first-fragment/reassembly-needed diagnostic. No delivery. |
| 4 | Other unsupported extension/protocol combination, no delivery. |
| 5 | Returned offset outside declared end, insufficient needed header extent, or observed reserved fragment bits; no delivery. |
| 6 | Original Linux traversal -1. |
| 7 | Raw inspection ABI/shape refusal. |

Zero last fragment field does not prove an arbitrary chain unfragmented; direct dispatch additionally requires exact initial/final UDP and offset 40. Classes 1–7 remain diagnostics, not generic semantic acceptance. The original Linux parser may return beyond packet end; the separate dispatch gate explicitly refuses it.

## Real host closure

Run `python3 tests/test_net_ipv6_ext_dispatch.py --compiler /path/to/qualified/core --linux-source /path/to/exact/linux`.

Actual host native four-object link (admission, inspector, HIA metadata gate, original UDP validator) live loaded .text compared byte-for-byte. Original Linux C supplies parser metadata; independent Python IPv6 pseudo-header checksum and length oracle checks original UDP validation outcome. 18,078 cases: 723 admission refusals, class counts 0:2564, 1:120, 2:762, 3:120, 4:5276, 5:6747, 6:1765, 7:1. 260 actual direct UDP successes, 2304 direct checksum/length/other refusals; every non-direct class refused data delivery. Six capacity/state guards and 3/3 compiled semantic mutants detected.

Native gate source SHA256 `850e4c79950538015c23b2e75df07a61a764ab8a3a660c0c25af37aa4a8ec4bb`; original UDP source SHA256 `f778b69421ea8085e5a5ef793c68257747804d17cb8095ba439b3fa8f19c0f1c` (Git blob `fe6c0822d5989af19bf04310ce2a4ae39c1019f6`); native gate .text SHA256 `7744008c2ea8e0ff16f87b0457406b03ef7afad7e6b5336690aa5e6e712a6dd8`; unchanged UDP .text SHA256 `9e64565cfec6b5f6b1040cc9cf958aaadb312eb0e77b8d319c3b26a5649a61ff`; linked shared image SHA256 `321a4e47acfafa6745f86e842cb3892c7afd79343f216384a6a374523f46175c`.

## Actual QEMU RX entry closure

Run `python3 tests/test_net_ipv6_ext_dispatch_qemu.py --core /path/to/qualified/core --kernel /path/to/qualified/kernel --linux-source /path/to/exact/linux --qemu /path/to/qualified/qemu`.

Derived test-only observer retains the original E1000 preflight, RX DMA checks, exact RX recycle + double-release rejection, unchanged DMA/MMIO after parsing, separate metadata guard, actual RX CRC32 and no TX. Native queue/admission/inspector/gate/original UDP .text exact in executed guest, no production route insertion. QEMU 10.0.13 pc TCG on Dot: 152 received Ethernet frames (more than nine complete 16-slot cycles), 5 admission refusals, classes 0:18, 1:7, 2:17, 3:8, 4:50, 5:35, 6:11, 7:1. Seven correct UDP payload views; 11 direct UDP refusals. Every returned metadata word, RX length/status and DMA CRC32 matches host original-C plus UDP checksum oracle. Guest exit33, no TX. Two received-descriptor corruption controls (EOP/error) reject before dispatch, both exit33 and no TX.

Guest SHA256 `175a39dae85eef9d252f3c238b20b71918f5c24ad6a45fde8c02167d595d47d8`; serial SHA256 `84d1878271f0e91374dd29e45d238719aca7369366ef433868db130cbe048418`; derived observer SHA256 `5918e57fb2377acb809846cee490dfb3a67850a9335b125fb64098f3905b0a11`. Previous inspector-only QEMU test was also rerun after metadata-record harness generalization: exact same guest and serial digest, 96 frames and all 4 fault controls unchanged.

Physical NIC, arbitrary options processing, atomic fragment UDP receive integration, reassembly, socket delivery, default owner route and production acceptance remain open.
