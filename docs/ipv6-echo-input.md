# Bounded native ICMPv6 echo ingress (HOLD)

The native HIA entry reads an unextended IPv6 capture of 48 to 65575
bytes. It requires version 6, Next Header 58, a declared payload of at
least eight bytes wholly inside the capture, Echo Request or Echo Reply
(type 128 or 129), and code zero. The full IPv6 source/destination
pseudo-header, 32-bit upper-layer length (upper half zero in this profile),
protocol number and all declared ICMPv6 bytes enter the one's-complement
sum. Odd trailing bytes occupy the high half of a word; capture padding
does not enter the sum. The computed zero checksum encoding is accepted
when the full sum validates; the UDP nonzero-field rule does not apply.

The unsigned return is (echo data length << 16) | 48, or 0xffffffff
on rejection. No buffers are mutated. The view excludes the eight-byte
ICMPv6 echo header. This is not response generation, neighbor discovery,
IPv6 extension parsing, reassembly, jumbograms, routing, a live NIC path,
socket semantics or DMA ownership. Linux full acceptance remains HOLD.

The independent Python oracle generates valid packets including valid
checksums on unsupported types/codes and undersized headers, tests
truncation, maximum length, padding and checksum corruption, and
compiles source mutants into distinct native objects. CI reruns the
IPv4/IPv6 UDP and streaming checksum tests, builds two objects with empty
PATH, checks linked text equality and publishes the unmodified raw
object, text, source and independent reports.
