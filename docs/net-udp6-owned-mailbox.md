# Exclusive direct UDP6 receive mailbox candidate

This opt-in bounded one-slot receive owner connects actual `net_ipv6_ext_dispatch` with the unchanged original direct UDP input validator and newly compiled HIA publish/take primitives. Only admitted **class 0** frame metadata and a successful original UDP length/pseudo-header checksum validation produce a payload view; no extension-bearing frame is dispatched or copied. A fixed non-HIA view adapter supplies an actual 2048-byte private metadata scratch extent to former dispatch and forwards its exact returned view and expected generation to the HIA publish primitive. The primitive independently checks actual captured frame extent, exact direct UDP offset 48 (Ethernet frame byte 62), length, IPv6 direct next-header/version and IP/UDP length equality before any copy. It is an internal trusted-validator consumer, not a standalone checksum authority.

## Owned layout/ABI

Caller exclusively owns stable disjoint frame, one 1488-byte mutable slot, and four-byte little-endian expected generation. No IRQ/SMP/concurrent access permitted, no claim of lock-free/atomic memory semantics. Slot:
- bytes 0..3 magic `U6RX`; byte 4 status 0 empty/1 occupied; 5..7 reserved zero;
- bytes 8..11 little-endian generation; bytes 12..13 data length LE; 14..17 source/destination UDP ports as wire bytes; 18..23 reserved zero; 24..1487 max1464 payload bytes.
- Empty slot requires length and port metadata zero. Exact mailbox shape and generation checked. At publication copy only declared UDP data (not Ethernet padding), store length/ports then status1 last. Generation does not advance on publication. Invalid/blocked publication leaves whole slot unchanged.
- `net_udp6_owned_receive(frame,slot,expected_generation)` returns actual payload length on success; -EBADMSG for frame/dispatch/validated-view refusal, -EINVAL for bad mailbox/command, -EAGAIN on stale generation, -EBUSY occupied, -EOVERFLOW for generation max. Dispatch occurs before owner qualification; rejected frame never modifies slot.
- `udp6_owned_take(command,reply,slot)` (u32 epoch) refuses stale/empty/capacity/overflow/malformed state before writes; otherwise copies exactly payload to reply, zeros all old length/ports/reserved/payload bytes, increments generation, then publishes status0. Retired generation cannot replay. Reply bytes beyond actual length stay unchanged. No generation wrap; publisher refuses max-generation empty state.

## Actual host closure

```
python3 tests/test_net_udp6_owned_receive.py --compiler /path/to/qualified/core --linux-source /path/to/exact/linux
```

Actual linked native six HIA subject .text byte identity verified in live image; original Linux C parser + independent UDP length/checksum oracle defines payload eligibility and expected copy. 18,078 complete input frame cases: 260 successful publications/paired takes, 17,818 rejected frames invariant. Per successful packet exact-capacity and extra-capacity take, busy republish, three stale-generation controls, take-empty refusal, actual source/destination port bytes and complete zeroing. 260 occupied refuses, 780 stale refuses, 240 insufficient take capacity (nonempty payload), 260 empty refuses, 34 additional shape/command/exhaustion/forged-view checks. Five actual compiled semantic mutant controls rejected (busy gate, stale gate, exact-capacity boundary, generation increment, zeroing metadata).

Publish source SHA256 `1192baeedf6c0a40902e4de508fb77abf2476eb11cbd40be4bf374a29dadbc03`; take source SHA256 `c6fd8b878feee4254b5b0791e88e99d162333f0987fb76c51bc1be937de6051c`; publish native text SHA256 `b2d282e875452e01a320318814327e6221d8fb4729a999f60ff35eeb1bd5e5f2`; take native text SHA256 `9408bc5700947332fd13ae474e1bd95a39337f76fcd0b00b6010e0937d2f3097`; linked host image SHA256 `67bb8ca26ce5e1db028710ff116b68698b911b4b8e8f662e8a18961604e830b0`.

The mailbox is a bounded testable receive owner, not a socket, forwarding path, production delivery or physical NIC claim. RX DMA ownership before recycle must be qualified separately in the real QEMU fixture.
