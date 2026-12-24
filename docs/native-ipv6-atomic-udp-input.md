# Strict immediate IPv6 atomic Fragment→UDP native read-only validator

This opt-in candidate enables only an immediate atomic Fragment header followed directly by UDP. It is distinct from the default echo-reply path and from arbitrary extension processing or reassembly. The raw HIA validator requires IPv6 version, captured complete declared payload ≥16, initial next-header Fragment, header next UDP, reserved byte zero and **all** fragment field bits zero, then complete UDP length (IPv6 payload minus 8), nonzero UDP checksum and exact UDP pseudo-header checksum. Returns packed data length and raw IPv6 offset 56. No packet/output/state mutation. Original direct UDP checksum/address/odd-byte/folding helper body is identical except three constants for UDP length/checksum offsets and UDP start offset. Nonfirst, M, incomplete, repeated or preceded extensions, reserved fields and bad checksum refuse.

The new non-HIA view adapter `net_ipv6_atomic_input_view` sequences the existing actual Ethernet admission+native parser/classifier+direct UDP validator. Only class1 proceeds via exact admitted raw IPv6 view to the new strict validator. Direct path output and previously refused other classes unchanged. No packet reconstruction or transmission. Class1 metadata from previous path preserved; successful atomic payload view offset56 differs from direct offset48.

## Original Linux and predecessor distinction

The pinned original Linux `ipv6_skip_exthdr` and `ipv6_find_hdr` C functions are actually compiled and checked for accepted candidate (offset48 after Fragment, UDP, zero exported frag offset, FRAG flag for find). Linux skips first fragment using offset mask ~0x7, not strict reserved-bit/byte validation. The incumbent `net_ethernet_udp6.hepta` atomic reply path (SHA256 `a7f2dd7a4b4ecc2e8b571b566025256ad1581e636fabec4f8ea06bc2c91767d4`) permits reserved bits/byte when offset/M mask 0xfff9 clears, and uses fixed echo port7 and source port/identity/hop rules plus frame max1514. The new validator's strict reserved rule is a **deliberate narrower policy**, not a claim of identical Linux or incumbent echo acceptance. Common echo comparison uses scope ≤1514 bytes; the new raw view supports declared IPv6 packet extent through 65575 and its Ethernet composition uses incumbent admission ≤1518.

Run:
```
PYTHONDONTWRITEBYTECODE=1 python3 tests/test_ipv6_atomic_udp_input.py --compiler /path/to/qualified/core --linux-source /path/to/exact/linux
```

Actual Dot host native:
- 78,920 independent raw cases, 388 strict UDP accepts; 78,153 full native Ethernet composed cases, 376 strict atomic accepts; 260 existing direct positive views preserved and other direct/non-atomic refusals regression-checked. Entire raw/linked output guards; actual original Linux C and independent UDP pseudoheader length/checksum checks.
- Actual old native atomic echo reply host execution (never transmitted) compares all 65536 raw fragment fields and 255 additional nonzero reserved byte cases: 1 common valid control, 65,532 common refusal, **258 old-only accept / strict owner reject** (three reserved bit patterns and 255 reserved-byte patterns). Additional common valid odd/even lengths and checksum/length mutations matched under shared echo scope. Four actual compiled semantic mutants rejected (flags, reserved, UDP length, UDP data start).
- Atomic HIA source SHA256 `c41d935173923bf4a32789fecc494a22cab1e170116ba2fff46000ce356b4535`; actual native text SHA256 `145ae4de9dada25c8e768ae53303e0e7db28093da3cb15ada649cb12bffe4aaf`.
- Actual linked host image SHA256 `1d17b0f26d0b9c86c22ebe5ead5abc5d153761f65eb7570c129facf32d960e55`; exact unchanged old echo ELF SHA256 `779d007df3bfe88b28107cade721241e2cfdabb7c2b2996b005d6a8c195d00fb`, text SHA256 `e5dcaaa40373fde635c7af4a15effe0e0673a73bdedf05f2411de4c1cf96c448`.

Still open in this batch: atomic payload owner/FIFO/endpoint insertion and QEMU RX; no production send, socket, reassembly or arbitrary extension handling.
