# Actual QEMU e1000 RX to staged four-slot UDP6 FIFO

The [native exclusive FIFO](net-udp6-fifo.md) now runs on the actual emulated e1000 receive/DMA path. A test-only derived observer uses unchanged original queue initialization, preflight, RX descriptor validation (DD/EOP/error/address/length/guard), independent RX recycle and double-release refusal. Production route remains untouched. No transmit.

```
python3 tests/test_net_udp6_fifo_qemu.py --core /path/to/qualified/core --kernel /path/to/qualified/kernel --linux-source /path/to/exact/linux --qemu /path/to/qualified/qemu
```

The first four distinct direct valid UDP datagrams are copied into independently owned queue slots. There is no consumer for frame indices 0..31, spanning two entire reuse cycles of the 16-entry device RX ring. Full FIFO explicitly refuses further admission into queue; every RX descriptor is still released through unchanged native recycle. From frame 32 onward, even frames consume one queued datagram, then final eight frames drain. Guest matches each published payload/ports/length against still-owned actual DMA bytes before recycle, checks full queue invariant/other slots and guards, then validates taken data byte-for-byte against retained old FIFO slot snapshot (not the current RX DMA). Whole queue and consumer output stay unchanged on stale, busy/full, empty, insufficient-capacity or protocol refusal. Guest verifies each retired slot clears all metadata and payload, increments local generation and preserves other slots, head/tail/count and global epochs. Actual consumed payload CRC32, take result, count and both epochs are compared by the peer to independent Python FIFO reference using original Linux C + independent UDP checksum/length oracle. RX descriptor length/status and CRC32 of actual DMA bytes also compared per input. CRC is software-observed content, not physical wire FCS.

Actual Dot QEMU 10.0.13 pc TCG:
- 168 complete incoming Ethernet frames; more than ten RX ring wraps.
- 68 successful publications and FIFO takes; 75 full explicit refusals/drop, 25 invalid-frame refuses, 240 stale epoch refusals (168 enqueue plus 72 take controls), 62 insufficient capacity, four empty takes. Final queue drained; 0 TX, exit33.
- Two additional real received-descriptor EOP/error corruption controls refuse before FIFO, exit33 and 0 TX.
- Actual final guest contains complete byte-exact native machine text of nine HIA subjects: incumbent e1000 queue, admission, datagram parser, metadata gate, UDP validator, single-slot publish/take, FIFO select/commit.
- Guest SHA256 `3a2771cb6a249f5fdae047f21e3876db9d74dd3734d33fd191a83328b13d468b`; serial SHA256 `a79d4ed0789943b6b1b8323f73177f29098abd579aa7c9bfca3f22ba39463d5e`; derived observer SHA256 `679fe2e29668b391738599333fde73ddf126ac4dfe5d024283c9a382b565d8e7`.
- EOP control image SHA256 `451cb85a93a60f2c44b77d0967fb50e116f950780af6250b6332ef93ddcaeb95`, error control image SHA256 `cacbb29e448c616f74129c2c1438ed1b8af18afcbcbae1f4b709c0981211bdd1`.

No hardware FCS, physical NIC, production socket, SMP/IRQ atomic publication, retransmission, default route or forwarding claim. Full is an explicit bounded owner refusal; this diagnostic fixture deliberately retires the rejected frame and does not deliver it to another owner.
