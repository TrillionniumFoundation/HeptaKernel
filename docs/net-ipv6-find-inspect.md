# Opt-in native Ethernet IPv6 find-header entry

This separate diagnostic entry connects the already C-qualified [Linux ipv6_find_hdr primitive](native-linux-ipv6-find-hdr-v1.md) to real IPv6 datagrams through unchanged existing Ethernet admission. It is not a default route or socket/transport delivery.

`ipv6_find_hdr_datagram` consumes the borrowed raw IPv6 packet (no prefixed copy) and 13-byte disjoint command state: offset u32 LE, target i32 LE, flags i32 LE, nullable-output options u8. Raw state length must be exactly 13; the output and error semantics are identical to the prefixed primitive, including the original outer-header accessibility assumption and nonzero inner header version check. Input packet/command and other reply bytes stay unchanged. All traversal/source after initialization is required identical to original HIA helper except prefix origin 13→0, native outer nexthdr index 19→6, and command read-buffer type. The new non-HIA view adapter first gives existing Ethernet admission its original empty third view, then hands the admitted datagram and command to find_hdr; rejects admission with -EINVAL, output untouched. No default routing or production TX is added.

Run:
```
python3 tests/test_net_ipv6_find_inspect.py --core /path/to/qualified/core --kernel /path/to/qualified/kernel --linux-source /path/to/exact/linux --qemu /path/to/qualified/qemu
```

Actual Dot:
- Raw packet/state native f0 against exact original C: all 614829 retained vectors pass again; actual unchanged Ethernet admission + find_hdr native composite: 35861 independently selected full frame comparisons. Ten state/capacity/option/offset guards. Live loaded .text of admission and find_hdr datagram matches compiled objects exactly.
- Actual QEMU 10.0.13 pc TCG e1000: 144 received frames spanning nine full 16-slot RX-ring laps. Per-frame command target, flags, nullable outputs and inner offset vary independently; six actual valid inner-header locates. 53 protocol returns, 52 -ENOENT, 34 -EBADMSG, 5 admission/ABI refusals. All 10 returned bytes, CRC32 of actual DMA bytes versus peer input, descriptor length/status, original RX release and double-release refusal, unchanged packet/DMA/MMIO/command including guard bytes, and separate reply guards checked. Guest exit33 and zero TX. Three HIA subjects' complete .text checked in final guest image; previous fixture and production route unchanged.

Identities: raw source SHA256 `36e8084f50f3d587daeb817f32d321bee78f00138d51a94a0b2e27cdee25b0bf`, native datagram text SHA256 `95210cb8e06003e591950cbb082ddae65a1d6622fe1fc70f6378e0ca12f56b0d`, host shared image SHA256 `20ba02bdfa8826a967a5b588990f639f37d89e7d5af9e81ff6f0c1c374a0e924`, original C extraction SHA256 `4e68a635c7b2c3c19772e90671cd85340231e13647e6ed586764a43e31018afb`, QEMU image SHA256 `15e075664e20d668b9cda59defef3d7bf3f0f786045ef9968b682e6c6c40224b`, serial SHA256 `97282893ffcced077217ca6bac3755a3c0cb92c601260ae6f2698bb569ed1006`, derived observer SHA256 `0e3e148cefa6e1b531524553f96e8910751bd6ca4a2dcdb3ae22a9ff65d59dfd`.

Physical NIC, nonlinear/skipped skb geometry or arbitrary network offset, option-processing semantics, packet reassembly, routing, transport delivery and production adoption are separate unresolved gates.
