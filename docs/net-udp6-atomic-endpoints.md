# Native strict immediate atomic UDP into existing local endpoint FIFO

This opt-in receive entry `net_udp6_endpoint_receive_atomic_enabled` admits direct UDP by delegating unchanged old endpoint receive and strict class1 immediate atomic IPv6 UDP through separate read-only qualification. No default network route, transmit or socket integration. Non-first or M fragment, reserved byte/bits, preceding/repeated extension, other protocol, bad length and zero/bad checksum refuse.

Actual new atomic view offset 56 (frame byte70), source/destination UDP ports at frame bytes62..65. Native atomic publisher independently verifies offset56, actual frame extent, initial Fragment/hdr next UDP/reserved+flags zero, IPv6 payload = UDP payload+16 and UDP length=payload+8 before copying exact payload. The same exclusive mailbox layout, shape/generation/status checks and take/zeroing apply unchanged. Atomic endpoint native route checks strict header shape and reads actual destination bytes64..65 after real native checksum/length validator success, then isolates the selected bounded FIFO. The staged FIFO selector/commit and endpoint binding/take remain original unchanged; only actual atomic publish adapter differs. Staged transitions do not mutate true FIFO on rejection. Direct packets use original direct endpoint path, so atomic and direct packets share a selected port's FIFO ordering and binding epochs. No arbitrary ext-bearing delivery/reassembly. Exclusive stable disjoint owner buffers; no simultaneous IRQ/SMP claim.

## Actual native host closure

```
PYTHONDONTWRITEBYTECODE=1 python3 tests/test_net_udp6_atomic_endpoints.py --compiler /path/to/qualified/core --linux-source /path/to/exact/linux
```

Actual fourteen native HIA subjects' complete .text verified in loaded image. Same original Linux skip/find extraction and independent pseudoheader UDP checksum oracle; independent table/two FIFO state reference. Exact previous direct-only endpoint suite replayed through upgraded entry: all counts identical (1,185 direct publish/take, 105 bind/unbind, all previous negative counts). Mixed direct/atomic 12,000 seeded and explicit frames: 467 atomic +612 direct publishes, 1,079 takes, 18 binds/16 unbinds, 1,747 malformed, 1,882 full, 1,794 wrong/unbound/old port, 1,293 stale, 1,634 capacity, 1,597 busy, 58 empty, 23 additional guard. All full table bytes, FIFO payload, ports, epochs, take output and reject invariance matched. Three actual compiled mutations detected (wrong atomic data start, wrong atomic destination port field, reserved/offset guard bypass at internal publish). Common owner shape helpers and endpoint table validator source independently compared exact across direct and atomic variants.

- Atomic publish source SHA256 `5f4cb1406807b7f044b34a91549c79d025fa56c210a2a9e1b2982f86372ff93c`, native text SHA256 `717034af50bca9eb2e52c9a35837f9c31058bdc8115735e2388e7805b44a9f30`.
- Atomic endpoint route source SHA256 `3c355cd42f410f4cfe7fe8ee9a43a835deb159bf511bd650c2e7d16923256023`, native text SHA256 `40f1c09a0b188b74826ca0156de7e903d0ca8c537ce7220f5addc4a66d72b5e2`.
- Linked native host image SHA256 `78ce88b666c4b74b31c1a682b118b9f67e480a1551e7d359132a5be78743b9f0`.

The stricter reserved-byte/bit rejection is deliberate: see [native atomic input comparison](native-ipv6-atomic-udp-input.md). No transmission or production/default-route change. Actual emulated RX composition is a separate gate.
