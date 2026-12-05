# Native HIA ARP over e1000

`src/net_ethernet_arp.hepta` implements Ethernet/IPv4 ARP replies for the
configured fixture address `192.0.2.2` and MAC `52:54:00:12:34:56`.
The native Core compiler emits the entire packet admission and reply function;
the device observer calls that function directly, without a foreign protocol
adapter. The existing native kernel-profile e1000 queue owns RX/TX DMA.

The function accepts broadcast and locally addressed Ethernet requests with
hardware type 1, protocol type IPv4, lengths 6 and 4, request opcode 1, and the
owned target IPv4 address. Ethernet and ARP sender MACs must agree and be
nonzero unicast addresses. ARP probes with a zero sender IPv4 address are
accepted. A request's target MAC is not required to be populated.

Admission finishes before any output write. Invalid requests, undersized reply
buffers and nonempty auxiliary state return `0xffffffff` with all buffers
unchanged. Accepted requests return 60 and construct the Ethernet reply,
opcode 2, owned sender MAC/IP and original requester target MAC/IP. Eighteen
padding bytes are explicitly zeroed, preventing stale DMA-buffer data from
being disclosed in short Ethernet frames. Input and unused output bytes remain
unchanged. The caller supplies disjoint live borrowed buffers.

## Independent verification

```sh
make test-net-arp-native HEPTA_COMPILER=/absolute/path/to/native-compiler
make test-net-arp HEPTA_COMPILER=/absolute/path/to/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/absolute/path/to/kernel-compiler
```

The host oracle builds replies independently with Python's network-endian
structure operations. Tests cover all fixed header bytes, destination and
sender binding, invalid lengths, output capacities, broadcast/unicast requests,
probes, nonzero input padding, exact output writes and protected memory pages.
Compilation runs twice with an empty PATH; the loaded and linked native text
must match the original object byte for byte.

The PC and Q35 tests generate fresh request bytes after the guest's ready
marker. An independent host socket peer observes every emitted Ethernet frame.
Each positive board receives 97 requests: 49 valid requests and 48 malformed
requests interleaved with valid recovery requests. RX and TX rings wrap
independently. Every reply must match all 60 expected bytes. Compiled HIA
mutants remove target-address admission or sender binding, use the wrong
reply opcode, or disclose nonzero padding; both the native oracle and external
device peer must detect them. A timeout or unrelated guest fault is a failure.

The e1000 transport fixture still uses assembly for boot, PCI configuration and
independent observation. This component provides an owned-address ARP responder;
neighbor caching, dynamic interface configuration, address-conflict defense,
routing, and guest socket syscalls remain separate implementation work.

Protocol references: [RFC 826](https://www.rfc-editor.org/rfc/rfc826.html),
[RFC 5227](https://www.rfc-editor.org/rfc/rfc5227.html).
