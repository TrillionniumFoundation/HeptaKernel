# Scoped HIA IPv4 UDP payload view

The borrowed-buffer f0 accepts a complete bounded IPv4 byte view. It
checks IPv4 version, header length, total length, UDP protocol, reserved
and fragmentation bits, UDP declared length, the IPv4 header checksum,
and each nonzero UDP checksum.
It never mutates the input or other caller buffers. The result contains
the UDP payload offset in bits 0–15 and length in bits 16–31, or
0xffffffff for refusal. IP and UDP length fields are network-order words.
The parser excludes outer padding and bytes past the UDP declared length.
The DF flag is allowed.

This is an isolated view planner, not a live receive path, option
interpreter, reassembly layer, socket implementation, or Linux acceptance.
Option area bytes participate in the header checksum; they are not
semantically validated. For a nonzero UDP checksum, the planner independently sums the IPv4
source and destination addresses, protocol 17, and declared UDP length
as the pseudo-header, then the UDP header and the declared payload.
A final odd byte contributes in the high octet; IP and outer padding
are not included. A zero UDP checksum field is the IPv4 omission rule.
A transmitted 0xffff field must pass validation, including the RFC
encoding of a computed zero; it is not treated as omission.
Address
routing, TTL policy, hardware metadata, and NIC buffers remain outside
this contract. See [IPv4](https://www.rfc-editor.org/rfc/rfc791.html) and
[UDP](https://www.rfc-editor.org/rfc/rfc768.html).

Run `python3 -I tests/test_ipv4_udp_input.py --compiler /absolute/path/to/native-compiler`.
This independently constructs valid-length and known-invalid byte views,
checks entire buffer custody and object/loaded-text identity, and
requires eight separately compiled semantic controls to disagree.
