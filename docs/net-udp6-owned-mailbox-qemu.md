# Native exclusive UDP6 mailbox through actual QEMU e1000 DMA RX

This qualifies the [exclusive UDP6 mailbox](net-udp6-owned-mailbox.md) before the incumbent RX descriptor recycle. The test derives a test-only observer from the original exact pinned e1000 observer, with original preflight, DMA descriptor status/address/length/padding validation, independent RX recycle and double-release refusal unchanged. No TX or production route modification.

```
python3 tests/test_net_udp6_owned_receive_qemu.py --core /path/to/qualified/core --kernel /path/to/qualified/kernel --linux-source /path/to/exact/linux --qemu /path/to/qualified/qemu
```

Actual emulated e1000 hardware receives each peer frame into DMA. Before recycle, the real composed native admission/parser/gate/unchanged UDP validator controls HIA mailbox publish. Guest verifies each occupied mailbox payload byte, length, source/destination ports, generation and ownership status against actual RX DMA, then busy and stale publish, stale take, insufficient receive capacity (when nonempty), exact-capacity take, old-generation stale replay, new-generation empty replay. For successful take, guest checks each consumed byte against still-owned RX frame, verifies unused output guard, full payload/metadata erasure, valid generation update and slot guard. For refusal, entire empty slot and output remain unchanged. Host peer independently compares original Linux C parser and UDP checksum/length-derived expected result/epoch, taken payload length/CRC32 and actual RX descriptor length/status/DMA CRC32. CRC is software-observed DMA content rather than physical Ethernet FCS. Native queue plus six protocol/owner HIA subject .text spans are byte-exact in the final executable guest. No caller concurrent access, IRQ or SMP ownership proof.

Actual Dot QEMU10.0.13 pc TCG result:
- 248 complete incoming frames, more than 15 complete 16-slot RX ring laps.
- 55 successful publish/consume transactions (9 zero-length), 193 rejected frames preserve empty slot. 55 busy refusals, 165 stale refusals, 46 insufficient-capacity refusals, 55 empty replay refusals. Guest exit33, 0 TX.
- Two separate received-descriptor EOP/error corruptions rejected before owned receive, each guest exit33 and 0 TX.
- Guest SHA256 `a56c6a18f2bd1209ae6d4db7a4bcbd63e8b8e9dc4cb87856c485a6ebf4bbe822`, serial SHA256 `bf2a060c4e7d58183b0926adcd3d4a8fac2a892fedbe7b4361574151987e0e96`, derived observer SHA256 `e856fb3af38652e471caba914a0513f5807228ce1d7aa55f014b64a97cecaba6`.
- EOP control image SHA256 `9c14115a601b822ec2b557315739ce1109f3987fd1d7c8fa367bcdb16ad040cf`; error control image SHA256 `c946c53ab16f72525abc7caba8d620618de369bdc628d7150671ab6fe9428744`.

This is an actual emulated receive owner transaction with data copied out before RX recycle, not a general UDP socket, arbitrary extension-bearing delivery, full kernel network ownership, forwarding, production switch, or physical NIC.
