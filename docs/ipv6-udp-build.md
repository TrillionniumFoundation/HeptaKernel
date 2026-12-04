# Native bounded IPv6 UDP construction (HOLD)

`src/ipv6_udp_build.hepta` constructs one complete direct IPv6 UDP packet
from a separate caller-owned tuple and payload. The native Core entry uses
the ordinary three-buffer ABI, returns the exact packet length or
`UINT32_MAX`, and preserves all three buffers on refusal. It has no
allocation, host-system-call or assembly dependency.

## Request and packet contract

| Request byte range | Meaning |
| --- | --- |
| 0..15 | Source IPv6 address |
| 16..31 | Destination IPv6 address |
| 32..33 | Source UDP port, network byte order |
| 34..35 | Destination UDP port, network byte order |
| 36..39 | Reserved, all zero |
| 40..end | One datagram payload, 0..1452 bytes |

Both addresses must be nonzero and nonmulticast. Both ports must be
nonzero in this bounded endpoint profile; this does not claim that UDP
wire format universally prohibits source port zero. The third buffer
must be empty. The caller supplies stable, valid, disjoint input/output
extents. A zero-length payload is an actual datagram and produces a
48-byte IPv6 packet.

Before its first write, the native operation checks request shape,
output capacity, both addresses, both ports and all reserved bytes.
The result has version 6, zero traffic class/flow label, next header 17,
hop limit 64, copied endpoint addresses and ports, matching IPv6 and UDP
lengths, and unchanged datagram data. The complete IPv6 pseudo-header
and UDP header/data checksum is computed in native Core. A computed
checksum of zero is transmitted as `0xffff`; no omitted-checksum form
is generated. Odd data contributes a high final octet. Output suffixes
are untouched.

The maximum result is 1500 bytes, allowing a 1514-byte untagged Ethernet
frame before FCS. The constructor does not establish route ownership,
an MTU discovery policy, a neighbor mapping or permission to transmit.
The existing IPv6 UDP ingress body is retained byte-for-byte within the
compilation unit. Its original separate source is independently compiled
and used to admit every successful generated packet.

## Independent execution evidence

The source-exact local gate passed:

| Check | Result |
| --- | --- |
| Complete independent wire oracle | 2,907 accepted and 1,580 refused calls |
| Original native IPv6 UDP ingress roundtrips | 2,907 |
| Protected-page calls | 7 |
| Distinct genuinely compiled mutants | 8 detected |
| Actual Linux IPv6 UDP datagram observations | 58 |

Every payload length 0..1452 has exact-capacity, spare-capacity and
one-byte-short cases. The oracle also covers both invalid addresses,
either zero port, all reserved bytes, malformed extents, nonempty state,
input/output canaries and a constructed computed-zero checksum witness.
The native object is reproduced with an empty PATH and its entire text
is preserved in the executed shared object. Compiler locks and the
original ingress source remain unchanged.

The separate Linux observations use real `AF_INET6/SOCK_DGRAM/UDP`
loopback sockets with matching payloads and endpoint tuples. Native
packet bytes are checked by the independent wire oracle; they are not
raw-injected into the Linux network stack. Actual Linux `recvfrom`
syscalls establish datagram consumption, truncation and return counts
for `MSG_DONTWAIT` and `MSG_DONTWAIT|MSG_TRUNC`, including zero-capacity
reads and zero-length datagrams. No timeout establishes success.

The Linux bind observations also establish the following on the tested
host, as input to the subsequent endpoint implementation:

| Operation | Observed result |
| --- | --- |
| IPv6 bind with sockaddr length 0, 1 or 23 | `-EINVAL` |
| IPv6 loopback bind with lengths 24, 25, 27, 28, 29, 64 or 128 | Success, including ephemeral port assignment |
| Sockaddr length 129 | `-EINVAL` |
| IPv4 family in IPv6 bind request | `-EAFNOSUPPORT` |
| Bind an unconfigured `fd00::2` on the host | `-EADDRNOTAVAIL` |
| Bind an already bound socket | `-EINVAL` |
| Second socket binds an occupied port without reuse | `-EADDRINUSE` |
| `sendto` with destination port zero | `-EINVAL` |

The report and exact inputs are retained in
`validation/ipv6-udp-build-20261204/report.json`.

```sh
make test-ipv6-udp-build \
  HEPTA_COMPILER=/absolute/path/to/core-compiler/native-compiler
```

This milestone supplies the missing native packet constructor and
independent wire/Linux datagram evidence. A socket state machine,
descriptor ownership, complete user-span admission, stale receive
transaction checks and CPL3-to-NIC composition are subsequent work.
The existing ICMPv6 and e1000 gates are unchanged. Full Linux acceptance
remains HOLD.
