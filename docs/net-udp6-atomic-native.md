# Native HIA IPv6 UDP atomic fragments

The UDP6 endpoint accepts one immediate IPv6 Fragment header when Fragment
Offset is zero and the M flag is clear. It validates the enclosed complete UDP
echo datagram and emits an ordinary UDP6 echo reply without a Fragment header.
This is the independent atomic-fragment processing required by
[RFC 6946 section 4](https://www.rfc-editor.org/rfc/rfc6946.html#section-4).

## Exact boundary

The owned MAC, IPv6 address, port 7, source-admission rules, disjoint borrowed
buffers and refusal-without-output-write contract remain those of the
[UDP6 endpoint](net-udp6-native.md). The supported header sequence is IPv6,
one Fragment header, then UDP. The packet must contain at least 70 Ethernet
bytes, and the IPv6 payload must include the complete eight-byte Fragment and
eight-byte UDP headers. At the fixed 1514-byte Ethernet limit, the largest UDP
payload is 1444 bytes.

The two reserved flag bits and the reserved byte are ignored on reception, as
required by [RFC 8200 section 4.5](https://www.rfc-editor.org/rfc/rfc8200.html#section-4.5).
The mask `0xfff9` checks the thirteen offset bits and the M flag. The 32-bit
Identification does not create or consult a reassembly queue. Consequently,
an independently valid atomic packet is unaffected by an earlier rejected
fragment with the same source, destination and Identification; duplicate
atomic packets are processed separately.

The UDP length must be at least eight and no greater than the IPv6 payload
length minus eight. Checksum
validation includes the IPv6 address pair, UDP upper-layer length and protocol
17, then the exact UDP header and payload. It excludes the Fragment header
and any IPv6 payload bytes after the UDP datagram. This
follows [RFC 8200 section 8.1](https://www.rfc-editor.org/rfc/rfc8200.html#section-8.1).
Both a zero UDP checksum and a mismatching checksum are refused. Header
parsing, source checks, complete capture, checksum and output capacity all
pass before the first output store.

The response exchanges addresses and ports, preserves the UDP payload and
traffic/flow word, sets Hop Limit 64 and Next Header 17, and recomputes the UDP
checksum, including the required zero-to-`0xffff` conversion. Its IPv6 payload
length excludes the removed Fragment header. The output may therefore be
eight bytes smaller than the input even when no Ethernet padding is present.
Any trimmed IPv6 suffix is also absent from the reply; its declared payload
length is the UDP wire length.

The endpoint rejects M=1, nonzero offsets, another Fragment header, other
extension chains and other upper-layer protocols after the Fragment header.
It does not queue fragments, generate fragment-timeout errors, implement
general reassembly or add kernel socket syscalls. ICMPv6 errors remain separate
work: originating those errors also requires a real rate limiter under
[RFC 4443 section 2.4](https://www.rfc-editor.org/rfc/rfc4443.html#section-2.4).
Whole-project Linux acceptance remains `HOLD`.

## Reproduction and evidence

```sh
make test-net-udp6-atomic-native HEPTA_COMPILER=/path/to/native-compiler
make test-net-udp6-atomic \
  HEPTA_COMPILER=/path/to/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/path/to/kernel-compiler \
  QEMU=/path/to/qemu-system-x86_64
```

The independent Python packet oracle reconstructs a normal UDP6 reply from
network-order fields. The campaign exercises every payload length from zero
through 1444, exact and one-byte-short reply capacity, all 1024 combinations of
the reserved byte and reserved flag bits, identification boundaries, padding,
truncation, malformed datagrams and same-identification recovery. Read-only
input and inaccessible output guard pages test both ends of the buffers.
Ten compiled source mutations independently break fragment admission,
checksum geometry, header removal or composed dispatch; each must be detected.

The original 2026-12-07 host run passed 5414 accepted and 1602 refused atomic
cases for each of the standalone and composed entries, plus 82 guard calls
per entry. It repeats the original direct-UDP6 and six-protocol host campaigns.
The host kernel refused creation of an IPv6 raw socket with `EPERM`; this is
recorded as `BLOCKED`, not a successful Linux receive comparison.

All 24 real e1000 executions passed: the standalone entry, composed entry and
ten compiled controls on both PC and Q35. The peer created fresh packet bytes
after guest readiness. Each of the four positive runs consumed 129 frames,
returned 65 exact replies and completed 64 drop/recovery pairs, crossing eight
RX and four TX ring wraps. The composed recovery stream includes all six
supported protocols. Every compiled defect completed its guest run and was
rejected by the independent packet comparison; no timeout was credited as a
successful mutation check.

Original reports, native objects, guest images, compiler identities and all
wire/serial observations are preserved in
`validation/native-udp6-atomic-20261207/`. The existing initial UDP6 checkpoint
remains historical evidence for its previous source; this directory binds the
new source to the repeated native regressions and atomic-fragment device runs.

The later [UDP length trimming repair](ipv6-udp-length-trimming-v1.md) updates
both the standalone and composed source, including the atomic-fragment path.
That repair keeps the original execution evidence attributed to its source.
