# Native HIA IPv4 UDP echo over e1000

`src/net_ethernet_udp.hepta` implements the packet admission and UDP echo reply
for Ethernet address `52:54:00:12:34:56`, IPv4 address `192.0.2.2`, and UDP port 7.
The Core compiler emits the entire protocol function as native code. The same
function tested on host buffers runs directly behind the kernel-profile HIA
e1000 RX/TX queue. Assembly supplies the existing machine and PCI transport;
it does not parse packets or produce protocol replies.

## Admitted traffic and output

The endpoint accepts complete Ethernet IPv4 frames of 42 through 1514 bytes.
The destination MAC and IPv4 address must be owned by this fixture. The sender
MAC must be nonzero unicast, and the source IPv4 address must be a different,
nonzero unicast address outside 127/8. It accepts a 20-byte IPv4 header, positive
TTL, UDP protocol, a nonzero source port, and destination port 7. DF is allowed;
reserved flags, fragments, IPv4 options and inconsistent lengths are refused.
UDP length must equal the IPv4 payload length. Ethernet padding may follow.

Admission independently validates the IPv4 header checksum and, when present,
the UDP checksum including its pseudo-header and odd final byte. An IPv4 UDP
checksum field of zero is accepted. All admission completes before any output
write. Refusal returns `0xffffffff` and leaves all borrowed buffers unchanged.
The caller provides disjoint live input, output and empty auxiliary buffers.

Accepted traffic returns an Ethernet reply with addresses and UDP ports
exchanged, TTL 64, the original DSCP/ECN byte, identification and DF flag, and
exactly the original UDP payload. HIA computes both output checksums. A computed
UDP checksum of zero is transmitted as `0xffff`. The reply occupies at least
60 bytes, with short-frame padding explicitly zeroed. Input bytes and output
bytes beyond the returned length remain unchanged.

## Executed verification

```sh
make test-net-udp-native HEPTA_COMPILER=/absolute/path/to/native-compiler
make test-net-udp HEPTA_COMPILER=/absolute/path/to/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/absolute/path/to/kernel-compiler
```

The independent host oracle reconstructs replies with network-endian struct
operations. The campaign exercises every payload length from 0 through 1472,
with both supplied and absent UDP checksums and exact/one-byte-short output
capacities. It covers odd payloads, the MTU boundary, malformed addresses,
ports, protocols, lengths, fragmentation and both checksums. A constructed
one's-complement edge case requires an output UDP checksum of `0xffff`.
Protected pages make the original input read-only and place both buffers
against inaccessible pages. Two empty-PATH native compilations and linked
text comparisons bind the exercised function to the supplied HIA source.

On both PC and Q35, an independent socket peer sends 97 frames only after the
guest is ready: 49 valid frames and 48 malformed frames interleaved with valid
recovery requests. It compares every emitted byte, including padding and
checksums. Independent RX and TX rings wrap six and three times. Six compiled
HIA mutations remove owned-address admission or UDP validation, omit port
exchange, damage the IPv4 checksum, disclose padding, or send checksum zero.
Both the host oracle and the actual device peer must detect each mutation.
Timeouts and unrelated faults are failures.

The retained campaign in `validation/native-udp-20261205/` records 2,959
accepted and 3,310 refused host cases, six protected-page calls, six rejected
mutations, and 14 device runs. These establish the fixed endpoint's behavior;
they do not provide socket syscalls, routing, general interface configuration,
fragment reassembly or arbitrary UDP applications. Full Linux acceptance
remains HOLD.

Protocol references: [RFC 768](https://www.rfc-editor.org/rfc/rfc768.html),
[RFC 791](https://www.rfc-editor.org/rfc/rfc791.html), and
[RFC 862](https://www.rfc-editor.org/rfc/rfc862.html).
