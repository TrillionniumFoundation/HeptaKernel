# Actual QEMU e1000 mixed direct/strict atomic UDP endpoint FIFO

The [strict atomic UDP owner](net-udp6-atomic-endpoints.md) is exercised through the actual emulated e1000 RX ring and DMA before incumbent recycle. This test-only observer is derived from existing dual endpoint fixture; it updates only successful payload readback offsets (direct frame port position54/data62; atomic ports62/data70), independently requires immediate next Fragment→UDP with raw reserved byte/bits and field zero when an atomic receive succeeds, and checks copied slot data/ports against actual DMA. Take output compared byte-for-byte against retained prior FIFO slot, not recycled DMA.

```
PYTHONDONTWRITEBYTECODE=1 python3 tests/test_net_udp6_atomic_endpoints_qemu.py --core /path/to/qualified/core --kernel /path/to/qualified/kernel --linux-source /path/to/exact/linux --qemu /path/to/qualified/qemu
```

Actual QEMU pc TCG on Dot with qualified QEMU10.0.13:
- 144 complete incoming mixed frames, nine full RX-ring turns. First four datagrams into endpoint A remain through two entire RX rings while endpoint B continues independently. Then drain, unbind A, reset its FIFO and increment binding generation, rebind to new port; old port/token and busy/duplicate controls reject.
- 37 strict atomic publications including **9 actual 1518-byte atomic maximum admitted frames**, 26 existing direct publications; 63 successful FIFO takes and final both drained. 16 full, 47 unknown/old/unbound port, 18 bad frame (nonfirst, M, reserved bits/byte, wrong next/multiple/preceding extensions and checksum defects), 81 empty take, 57 insufficient capacity, 288 stale turn controls. Three successful binds and one unbind, two duplicate, busy-unbind, old bind and old-binding receive-token stale controls.
- Host compares per-frame metadata, exact taken bytes/CRC, whole actual endpoint state CRC, enqueue/dequeue epochs to independent two-FIFO reference using exact original Linux C skip/find plus UDP pseudo-header checksum validator. Guest validates nonselected owner unchanged, slot erase and epoch, actual RX DMA extent/status/content CRC, guard and RX-release invariance. Original DMA frame never reconstructed or transmitted. Fifteen complete HIA machine code subject .text spans exact in real guest (incumbent queue and all 14 protocol/owner subjects).
- 2 separate received descriptor EOP/error corruption controls refuse before demux. Normal and both controls exit33 with 0 TX.
- Normal guest SHA256 `1c6bc4d77d9de4e6a8568ea6a08fed3b9efdc7061768bfac334f82bb9a911376`, serial SHA256 `9a3c6880fd38676469384c1864c73007743a4f10b10a0b2a792ef08222ec1a2b`, derived observer SHA256 `4f2ba3cf836af54dde81d05d62f4a8d48a98b186e1fa8ac2fab96121a02427f3`.
- EOP control image SHA256 `24c27b27246e6d0fe2c8e12dd5c63667a9d57907fb2d23adb9909da5d1144858`, error `3ab9eee0ec3be1ff210e8c550dc951fe29346e28364f9323440b1491b213a979`.

No hardware FCS, physical NIC, arbitrary extension/reassembly, production socket, forwarding, route or IRQ/SMP publication claims.
