# Owned Ethernet IPv6 extension inspection candidate

This host-qualified candidate composes the **unchanged** existing Ethernet IPv6 admission (`src/net_ethernet_ipv6_admit.hepta`, SHA256 `cf896ba1ada96b0a8b69a8b76c31ab134fa9600e7cd345aba9f7c3046450047a`, Git blob `f04845d989cedca5c8d93650dc58128296b43d54`) with the already-qualified Linux extension traversal in [native-linux-ipv6-skip-exthdr-v1.md](native-linux-ipv6-skip-exthdr-v1.md).

New native raw-datagram `f0` checks captured length 40..65575, IPv6 version and complete declared IPv6 payload extent, requires output capacity >=3, and calls the same extension traversal with start 40 relative to the IPv6 data origin. Source comparison requires the previously tested traversal body to be identical except request prefix 5 -> data origin 0. The traversal uses the declared payload boundary, not padding. Zero payload means empty payload; no jumbogram support. The original Linux offset/next-header/fragment outputs are preserved, including its out-of-declared-end return possibility. No caller may infer that bytes at a returned beyond-end offset are available.

The non-HIA new SysV view adapter `net_ipv6_exthdr_inspect` only sequences the existing admission and this native datagram inspector, with a +14-byte Ethernet view and exact admitted length. Admission failure returns 0xfffffffe, metadata unchanged. Linux parse failure is 0xffffffff with exact Linux metadata. Success returns IPv6-relative offset and three metadata bytes (next header and two fragment-offset bytes in wire order); these bytes are inspection metadata, NOT a frame to transmit. Admission's original fixed MAC/address, capture/declared length, minimum payload, capacity and empty-state contract stays unchanged. All input/output/state extents must be stable, valid, and disjoint.

## Test

```
python3 tests/test_net_ipv6_exthdr_inspect.py --linux-source /path/to/linux-7.3.4-exact-source --compiler /path/to/native-compiler-rebuilt-2
```

Actual Dot hosted x86-64 native link of unchanged admission HIA machine code and new datagram machine code, both verified byte-for-byte against live loaded text. Independent original Linux C extraction receives the declared linear skb. Original Ethernet admission policy is checked independently in the host oracle. Cases exercise real complete Ethernet frame bytes, all 256 initial next types, truncated chains and padding, 12/13 boundary, capacity and ownership, exact native buffer guards.

- 25,358 raw datagram cases; 25,441 full composed Ethernet frame cases (5,199 admission/invalid-datagram refusals, 10,408 Linux parser -1).
- 46 raw ABI/shape guard cases.
- 2/2 compiled negative controls detected (exact declared end and declared versus capture padding).
- Source SHA256 `adea1a7c69e592118ef11ad756a8051ddfbbf052cd71716c4e1543d67dafe60f`
- Native datagram ELF SHA256 `f2333af8b26ac28c98ac64f097cdc0850ef4eb50cbbbcb8d4a3dee85f3467d87`
- Native datagram text SHA256 `37952474a6be7a1ce0591027705220de4540517ed1c861a2bdb8d40ec46c6548`
- Linked executable shared image SHA256 `cb2ddeb6b7a725940da2e4e627ce087269273369c09afb8518537d4f24887cd9`
- Original extracted C SHA256 `cbe37c322b0806aff225f6475f93c828431093debf1be9c5accd5cbb0363c2ac`.

This is a real host native composition, not physical NIC or QEMU acceptance. Existing default network path is unchanged. No forwarding, fragment reassembly, nonlinear skb handling, AH authentication, option action policy, IPv6 route replacement, or network ownership adoption claimed.
