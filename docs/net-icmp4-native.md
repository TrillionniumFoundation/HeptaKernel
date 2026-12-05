# Native HIA Ethernet / IPv4 ICMP Echo

`src/net_ethernet_icmp4.hepta` is a directly compiled Core HIA responder for
the owned Ethernet address `52:54:00:12:34:56` and IPv4 address `192.0.2.2`.
It validates an incoming ICMP Echo Request and constructs a complete
Ethernet Echo Reply without a foreign packet-view adapter. Its independent
host byte model is in `tests/net_icmp4_support.py`.

The Echo type, identifier, sequence, returned data and ICMP checksum follow
[RFC 792's Echo Request/Reply definition](https://www.rfc-editor.org/rfc/rfc792.html).
This bounded profile accepts unicast requests with a twenty-byte IPv4
header. Broader host requirements, including options, fragmented inputs and
delivery of received Echo Replies to a socket, remain outside this work;
see [RFC 1122 section 3.2.2.6](https://www.rfc-editor.org/rfc/rfc1122.html#section-3.2.2.6).

## Admission and exact output

The entry accepts an immutable frame view, a mutable reply view and an
empty auxiliary view. It returns the reply byte count on success or
`0xffffffff` on refusal. Every admission check precedes every output store.
Refusal leaves the complete output, input and auxiliary storage unchanged.

| Field | Admitted values |
| --- | --- |
| Captured frame extent | 42 through 1,514 bytes |
| Output capacity | At least 60 and at least the declared Ethernet/IP reply length |
| Destination MAC | Exact owned unicast address |
| Source MAC | Nonzero unicast address |
| EtherType | IPv4, `0x0800` |
| IP version/header size | `0x45`, with no options |
| IP protocol / TTL | ICMP, `1`; nonzero incoming TTL |
| Destination IPv4 | Exact owned address |
| Source IPv4 | First octet 1–223 except 127; different from the owned address |
| IPv4 total length | 28–1,500, entirely contained in the capture |
| Fragment field | Zero or DF only; no offset, MF or reserved bit |
| IPv4 checksum | Valid over exactly twenty header bytes |
| ICMP type/code | Echo Request `8`, code `0` |
| ICMP checksum | Valid over exactly the declared ICMP message |

The reply reverses Ethernet and IP addresses, uses ICMP type zero and a
fresh TTL of 64, preserves the IP TOS, identification and DF fields, and
returns the identifier, sequence and every declared payload byte unchanged.
Both output checksums are recomputed. Odd ICMP lengths use a conceptual
zero byte in checksum arithmetic without reading past the input view.

A numerical ICMP checksum of zero is a valid checksum value when the
complete sum is correct. It never disables verification, and an output
checksum of zero remains zero. Separate inputs exercise both zero incoming
and zero outgoing checksum values. Ethernet padding is excluded from the
IP/ICMP lengths; replies shorter than sixty bytes receive deterministic
zero padding, never copies of unrelated input padding.

## Native and device evidence

The campaign records 2,017 accepted and 3,564 refused native calls, including
every payload length from zero to 1,472 bytes, all truncations of a maximum
frame, exact output-capacity boundaries and independently recomputed
malformed packets. It compares the complete output and guards, not only
the returned count. Another 115 calls put views against inaccessible pages,
make valid inputs read-only, and require invalid packets to refuse even
when their declared output is inaccessible.

Eight separately compiled mutations skip either checksum, accept fragments
or a different IP destination, keep the request type, zero the reply
checksum, use a wrong TTL, or leak a byte into padding. All are detected by
the independent native model and by external device packet receipts.

There are twenty-four PC/Q35 device executions. The unchanged positive
image runs at root slot 4, multifunction function 7, behind one bridge and
behind two bridges on both machines. Every positive run consumes 129
fresh requests, returns 65 exact replies and proves 64 refusal/recovery
pairs. The eight mutations run behind two bridges on both machines.
Every execution first passes thirteen PCI discovery/initialization
observations and six complete multicast-table observations.

Destination-MAC mismatch is tested against the native parser on the host.
The device peer omits that one malformed category from its received-frame
count because the NIC filters it before DMA. All other malformed categories
reach the native parser and require a subsequent valid reply. A timeout
never counts as a pass.

Source-bound reports, compiled identities and raw PCI/MTA/serial receipts
are in `validation/native-icmp4-20261205/`. The native object must compile
identically twice with empty PATH and remain byte-identical inside its
linked shared object and boot image.

```sh
make test-net-icmp4 \
  HEPTA_COMPILER=/path/to/core/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/path/to/kernel-compiler \
  QEMU=/path/to/qemu-system-x86_64
```

This provides an ICMP Echo responder for the fixed owned address. It does
not provide ICMP error generation or delivery, ping/raw sockets, IPv4
options, fragment reassembly, routing, address configuration, rate limiting,
interrupt-driven service or physical-hardware qualification. Whole-Linux
acceptance remains **HOLD**.
