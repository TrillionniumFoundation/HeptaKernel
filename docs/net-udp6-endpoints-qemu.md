# Actual QEMU e1000 RX local dual endpoint binding/demux

This test qualifies [bounded dual native endpoint owners](net-udp6-endpoints.md) through actual emulated e1000 queue DMA. It derives a test-only observer preserving original queue preflight, receive descriptor status/address/length/guard checks, RX recycle/double-release refusal; no changes to default route or production driver. Peer uses isolated socketpair and guest transmits zero frames.

```
PYTHONDONTWRITEBYTECODE=1 python3 tests/test_net_udp6_endpoints_qemu.py --core /path/to/qualified/core --kernel /path/to/qualified/kernel --linux-source /path/to/exact/linux --qemu /path/to/qualified/qemu
```

Actual native HIA bind 3771 (A), duplicate 3771 for B refused, bind 3772 (B). First 32 frames interleave ports; B consumes while A holds and explicitly refuses full, crossing two full RX-ring reuse cycles. Native unbind of nonempty A refused. Frames 32..47 drain, then native unbind A, verify FIFO reset/bind generation advance, duplicate B port and old A generation bind refused; actual A rebind to 3773, old bind token take refused. New A and B then interleave; old/unknown port traffic explicitly refuses; final both drained. Native endpoint/table state and unaffected endpoint record checked on rejects and other-owner transitions, exact copied slot bytes/ports/len against actual DMA before RX recycle, delayed taken bytes against independent old table snapshot, erasure and generation; stale binding and stale FIFO epoch refusal each take turn, less-than-needed capacity checks, empty returns. Peer compares per-frame receive result, take result/selected owner, CRC32 of actual taken bytes, CRC32 of entire actual table, four actual FIFO epochs against independent two-endpoint FIFO reference with exact original Linux C parser and independent UDP validator oracle; actual RX descriptor length/status and CRC32 content checked. CRC is DMA/table content observation, not physical wire FCS. Twelve native HIA machine code texts exact in actual guest, including original e1000 queue and both FIFOs' existing owners.

Actual Dot QEMU10.0.13 pc TCG result:
- 128 real incoming frames, eight full RX ring cycles, 60 published/taken, 17 full, 46 unknown/old/unbound port, five invalid frame refusals, 68 empty take, 54 insufficient capacity, 256 stale-generation/epoch turn controls. Both FIFO owners drained. Three binds, one unbind, two duplicate, one busy unbind, one stale old bind and one stale old-binding take lifecycle control; no hidden fallback.
- Two additional actual received-descriptor EOP/error corruption cases refuse before endpoint dispatch. Each guest exit33; normal exit33; all zero TX.
- Guest SHA256 `7baaf196f111bb7538f0af344b89a62a6af0aeea4481c09b83cfe62544cdb379`; serial SHA256 `d7f0603212ed598bbf8c158944bf49a1e5405122296ee05b0291a624e795e49a`; derived observer SHA256 `cf415586cd2c296d0ce67283abaa546ae54af194401bfd5d1000c34e6a3a58e8`.
- EOP image SHA256 `977c97a5bc505037c38fde1dd4fefa581ad0737aebcd20edcb4eab44051c6861`; error image SHA256 `f02f67ad4da407355e6f921b924124ecc68899035fc7dd4bae44efc664ea26e5`.

This qualifies bounded local independently-owned RX endpoint queues through emulated NIC. Not actual production socket binding, route or forwarding, hardware FCS, physical NIC or IRQ/SMP synchronization. No default network route mutation.
