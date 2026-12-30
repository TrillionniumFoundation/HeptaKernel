# Native bounded IPv6 UDP ingress view (HOLD)
The unextended IPv6 profile admits Next Header 17, payload length 8..65535,
capture length 48..65575, and a UDP length from 8 through the IPv6 payload
length. The result packs the
UDP payload length in the upper 16 bits and offset 48 in the lower 16 bits.
Invalid input returns 0xffffffff and does not modify any buffer.
The mandatory nonzero checksum includes both complete IPv6 addresses, upper
layer length and Next Header, and exact UDP bytes, with odd-tail padding.
Bytes after the UDP datagram, including bytes inside the declared IPv6
payload, are ignored. The full declared IPv6 extent must fit the capture.
Accumulation is
bounded by 16 address words, two pseudo-header words and 32768 UDP words;
two end-around folds suffice. Zero wire checksum is refused; ffff is validated.
No extension headers, reassembly, jumbograms, zero-checksum tunnel exceptions,
socket dispatch, NIC RX or DMA is claimed. Full Linux acceptance stays HOLD.

The [UDP length trimming repair](ipv6-udp-length-trimming-v1.md) records the
Linux-compatible shorter-datagram behavior and the current regression suite.

The initial equality-only oracle failed to detect the length-equality mutant because changing
the length also invalidated the checksum. The retained strengthened oracle
constructs a contradictory UDP length with a recomputed valid checksum over
the admitted IPv6 payload, independently detecting that mutation.
All eight compiled mutants in that historical campaign were detected; both deterministic runs agreed.
The workflow repeats the original IPv4 and stream checks and publishes raw
source, object, text and reports for independent comparison.

Initial push CI 46657444810 passed both IPv6 runs and inherited tests,
then failed raw artifact identity: objcopy without an output pathname
rewrote native.o in place. A separate inspection output preserves original
object bytes; the subsequent repeat-object and exact digest checks remain.
