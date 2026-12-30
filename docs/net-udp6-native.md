# Native HIA IPv6 UDP echo

`src/net_ethernet_udp6.hepta` adds Ethernet/IPv6 UDP admission and reply generation
to the existing native endpoint. The same Core-compiled function executes over
host buffers and behind the kernel-profile e1000 RX/TX queues. The combined
`net_ethernet_endpoint.hepta` selects UDP by the IPv6 Next Header field before
examining any ICMPv6 message type, then calls the complete UDP6 implementation.

## Interface and behavior

The caller supplies three disjoint borrowed buffers: immutable input, writable
output, and an empty auxiliary view. The endpoint owns Ethernet address
`52:54:00:12:34:56`, IPv6 address `fd00::2`, and UDP echo port 7. It admits a
fixed 40-byte IPv6 header with Next Header 17, or one immediate atomic Fragment
header followed by UDP, a positive Hop Limit, and a complete UDP datagram.
Ethernet frames contain 62 through 1514 bytes. Direct UDP payloads can contain
zero through 1452 bytes at the 1500-byte IP MTU; atomic-fragment payloads can
contain zero through 1444 bytes. See [atomic fragment handling](net-udp6-atomic-native.md).
Trailing IPv6 payload bytes after the UDP datagram and trailing Ethernet
padding are ignored and excluded from the reply.

The destination MAC and IPv6 address must match the owned endpoint. The source
MAC must be nonzero unicast; the IPv6 source must be unicast, nonzero, different
from the owned address and different from loopback. Source port zero and
destinations other than port 7 are refused. The UDP length must be at least
eight and no greater than the IPv6 payload length after subtracting the
optional eight-byte Fragment header.
All declared input bytes must fit the captured frame, and the complete reply
must fit the output capacity. Non-atomic fragments, other extension chains and
jumbograms remain outside this endpoint profile.

IPv6 UDP checksum zero is refused. The complete pseudo-header and UDP body,
including an odd final data byte when present, are checked before any write.
The pseudo-header length, checksum extent and reply length all use the UDP
length. The [length trimming repair](ipv6-udp-length-trimming-v1.md) records
the Linux source comparison and current shorter-datagram regressions.
This follows [RFC 8200 section 8.1](https://www.rfc-editor.org/rfc/rfc8200.html#section-8.1).
On acceptance, HIA exchanges both address pairs and the UDP ports, sets the
reply Hop Limit to 64, retains the traffic-class/flow-label word and exact UDP
payload, and computes a new UDP checksum. A computed zero checksum is emitted
as `0xffff`. The echo service follows the UDP behavior in
[RFC 862](https://www.rfc-editor.org/rfc/rfc862.html).

Success returns the reply length. Refusal returns `0xffffffff`, with input,
output and auxiliary buffers unchanged. Output bytes beyond the returned
length remain untouched. The HIA functions use typed checked buffer operations;
there is no foreign protocol or buffer-view adapter on this path. Boot,
observation and machine transport retain the explicitly non-HIA fixture code.

## Reproduction

```sh
make test-net-udp6-native HEPTA_COMPILER=/path/to/native-compiler
make test-net-udp6 \
  HEPTA_COMPILER=/path/to/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/path/to/kernel-compiler \
  QEMU=/path/to/qemu-system-x86_64
make test-net-endpoint-native-pci \
  HEPTA_COMPILER=/path/to/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/path/to/kernel-compiler \
  QEMU=/path/to/qemu-system-x86_64
```

The independent oracle reconstructs IPv6 and UDP headers using network-endian
Python packing and the standard IPv6 address parser. Native cases cover every
payload length, exact and one-byte-short output capacity, padding, malformed
addresses, zero/incorrect checksums, inconsistent lengths, invalid protocols,
and truncated frames. Protected pages exercise both ends of read-only input
and exact output buffers, including rejection with inaccessible output.

The initial campaign's seven compiled HIA defects independently tested owned-address validation,
checksum validation, mandatory nonzero checksum, the UDP length relation,
address exchange, port exchange, and the transmitted-zero conversion. The
length-relation input deliberately retains a checksum valid for the IPv6-carried
length. The zero-checksum input uses a payload whose numerical checksum is
zero, so both independent guards must actually matter.

The device peer generates fresh packet bytes after guest readiness, records
every transmitted and received frame, and compares the entire response. Each
standalone positive board run handles 97 inputs: 49 valid requests and 48
refused requests followed by valid recovery requests. RX/TX rings wrap six and
three times. Both native and seven compiled controls run on PC and Q35; a
timeout or unrelated fault is a failure.

The first UDP6 checkpoint retained all five previous protocol bodies byte for byte,
adds this sixth complete body, and interleaves 289 frames per positive run.
Thirteen composed controls include UDP6 misrouting, admitting an absent IPv6
UDP checksum, and emitting numerical checksum zero. PCI configuration and
multicast register observations remain part of the native PCI campaign.

Exact commands, original reports, compiler/object/image identities, raw device
logs and failed exploratory observations are retained under
`validation/native-udp6-20261206/`. This adds a working bounded IPv6 UDP service;
kernel socket syscalls, general UDP applications, dynamic interface addressing,
general IPv6 extension processing, fragment reassembly, IRQ receive service and full Linux
compatibility remain open. Whole-project acceptance remains `HOLD`.

The results in that directory belong to the initial direct-UDP6 candidate.
The subsequent atomic-fragment candidate and its repeated native regressions
are documented separately in [atomic fragment handling](net-udp6-atomic-native.md).
