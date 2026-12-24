# Native bounded IPv6 padding-only TLV and UDP chain

Pinned Linux v7.3.4 commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. Additional original source locks:
- net/ipv6/exthdrs.c: Git blob `09a4552f7f08aa8208eb981c0536c58a3561ecbd`, SHA256 `1b3ca3c3e7e764abdc43d2857b183fc2c4113359e0dae75649c08745a5e644b3`.
- include/uapi/linux/in6.h: Git blob `5a47339ef7d7688f3ca50f574d1fa62783fc56fe`, SHA256 `4b70a42300079eee8dc3bc9d6c327a04cbd8eb75b2fa9d995d9f0a3306d6b27d`.

Actual original Linux `ip6_parse_tlv(hopbyhop,skb,max_count=0)` is compiled as C. All non-pad option types hit the original count check before known/unknown option dispatch; trap stubs for every handler ensure no unimplemented option behavior is simulated. Preserves Pad1 progression, PadN offset/length, zero PadN data, maximum cumulative consecutive padding 7, exact failure/drop. Since this profile accepts only padding, a successful options header necessarily has six option bytes (8-byte total extension): headers ≥16 bytes contain ≥14 padding bytes and fail original cumulative limit. The profile does not claim general unknown-option action handling or other IPv6 option semantics. Original caller must have pulled entire declared header; HIA raw ABI refuses malformed captured extent distinctly as -EINVAL and does not invoke C beyond bounds.

New read-only `ipv6_padding_tlv` returns 1/0 for original valid/invalid TLV under max_count0, with valid complete declared extension inside bounded capture 2..2048 bytes; capture padding ignored. Input/output/state unchanged.

New read-only `ipv6_pad_udp_input` implements narrower local policy: exactly one HBH or Destination padding-only extension, or first HBH followed by one Destination padding-only extension; next protocol must be UDP. Repeated/misordered extension, routing, AH, Fragment, analogously unsupported other protocols/options, missing header/UDP extent, nonzero invalid PadN, unknown type, bad/zero UDP checksum refuse. Scope actual complete declared IPv6 length within captured 56..65575. IPv6 declared payload minus exact extension length determines UDP length/offset; independent full IPv6 pseudo-header checksum. Actual pinned original Linux `ipv6_skip_exthdr` and `ipv6_find_hdr` C offsets checked for supported chains. Byte-identical original direct UDP checksum folding/odd/even payload body retained, with dynamic validated start passed through address accumulation. Returns packed UDP payload byte length/offset (56 for single, 64 for double), no packet writes. Linux original extension traversers may accept other ordering or types; these are intentionally not this owner profile.

Run:
```
PYTHONDONTWRITEBYTECODE=1 python3 tests/test_ipv6_padding_tlv.py --compiler /path/to/qualified/core --linux-source /path/to/exact/linux
```

Actual Dot x86-64 native:
- 85,550 raw TLV vectors (57 accept, 6,466 invalid ABI; remaining original false). All 256×256 first option type/length, all 6-byte padding partitions, all hdrlen values, truncation/extra capture, seeded mixed options; original exact C both HBH/Destination modes with zero nonpad count agree.
- 26,681 raw UDP-chain comparisons (2,094 valid), original C traversal/offsets and independent length/checksum through maximum IPv6 packet lengths, wrong next/order, PadN mutations, capture padding, truncation. Five compiled semantic mutants detected (pad limit, pad-zero, nonpad type, repeated/misordered chain, UDP length).
- TLV source SHA256 `e34217ee315393e95c2fd4988a28fb9ce2ad786b31dcc74d8e8ab9b8d56e22c9`, ELF SHA256 `2f5a4322ce6c0a408a0d1ae3e480a66ccc345d13550fb48a28e010d7123ed30a`, text SHA256 `ed0367858c98096d3472ac6d57350ee2304cb27be8612327560013631458b5e7`.
- Chain source SHA256 `270c3b9f6b8675ae402d5e6499d01117889776d631b9f594da62f8a05c1c4e74`, ELF SHA256 `3321a7b05fceaf5776ee47313fb49cb7d243ddd7a6a48d4661ec0513f9e0264d`, text SHA256 `7cfd322410c46962fb550a23fc4662b3aa3816a71b4024b86a151431ea8a6485`.
- Exact original TLV C extraction SHA256 `f8b90c711cf2bbedd7d6f46da5e6b9b73102e03c79106e2916b183977cf3196b`.

This batch is actual native host read-only qualification; local owner/FIFO insertion and QEMU RX gate remain separate. No default route, TX, physical NIC, generic IPv6 options, fragment reassembly or socket claim.
