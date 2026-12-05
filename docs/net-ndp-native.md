# Native owned-address IPv6 Neighbor Discovery response

`src/net_ethernet_ndp.hepta` implements one bounded Ethernet/IPv6 Neighbor
Solicitation to Neighbor Advertisement path in native HIA. It owns MAC
`52:54:00:12:34:56` and IPv6 address `fd00::2`. The compiler consumes the HIA
source directly; no assembly view adapter or embedded machine-code payload
implements the protocol.

## Admission and response

The entry receives three disjoint buffers: a captured frame, a reply buffer,
and an empty reserved buffer. Captures are 78–1514 bytes and the reply requires
86 bytes. Refusal returns `0xffffffff` and preserves every input, output and
reserved byte. Success returns 86, preserves the input and writes only the
86-byte reply. The caller owns buffer separation and lifetime.

The parser checks Ethernet source identity, IPv6 version, next header 58, hop
limit 255, ICMPv6 type 135 and code zero, the complete declared payload, owned
target address, destination address and its corresponding Ethernet address,
and the complete IPv6 pseudo-header/ICMPv6 checksum. It accepts the owned
unicast destination or `ff02::1:ff00:2` with `33:33:ff:00:00:02`.

An unspecified IPv6 source is treated as Duplicate Address Detection: the
destination must be the solicited-node group and no Source Link-Layer Address
option may appear. Every option must have a nonzero length in eight-byte units
and fit the declared payload. An Ethernet source option must be exactly eight
bytes and match the received source MAC. Unknown and unused defined options,
matching duplicate source options and the reserved solicitation word are
ignored. Ethernet padding is not included in the IPv6 checksum.

The reply is constructed independently in the output buffer. It carries a
Target Link-Layer Address option and the owned target, uses hop limit 255, and
recomputes its checksum. Ordinary replies go to the source IPv6/MAC with
Solicited and Override set. DAD replies go to `ff02::1` / `33:33:00:00:00:01`,
with Override set and Solicited clear. The Router flag is clear.

These rules follow [RFC 4861 sections 7.1.1 and 7.2.4](https://www.rfc-editor.org/rfc/rfc4861.html).
Source-MAC/option binding and exact owned Ethernet destinations are explicit
additional policy for this bounded endpoint.

## Native multicast filter setup

`src/x86_e1000_ndp_multicast.hepta` adds the solicited-node and all-nodes hashes
to the existing e1000 Multicast Table Array using typed 32-bit MMIO operations.
For the existing `RCTL.MO=00` configuration, the hashes are `0x20` and `0x10`:
MTA word 1 bit 0 and word 0 bit 16. The routine preserves all other bits and
does not enable multicast promiscuous reception or modify RCTL.

The caller must supply a mapped, exclusively owned e1000 BAR previously
validated by PCI setup/discovery. Local guards require IF clear, a 128-KiB
aligned BAR in `0xc0000000..0xfffe0000`, and RCTL equal to the current queue
profile `0x04008002`. These numeric guards do not establish PCI ownership.
Readback verifies both new values; a mismatch restores both saved words and
checks the restoration. Results are 0, `-EBUSY`, `-EINVAL`, `-EIO`, or `-EUCLEAN`
if restoration itself cannot be verified. The routine does not change IF.

The filter layout and hash selection follow the Intel *PCI/PCI-X Family of
Gigabit Ethernet Controllers Software Developer's Manual*, sections 9.2.5
and the RCTL/MTA register descriptions:
[Intel manual](https://www.intel.com/content/dam/doc/manual/pci-pci-x-family-gbe-controllers-software-dev-manual.pdf).

## Executed evidence

`tests/test_net_ndp.py` executes native objects against a separate Python wire
oracle. It covers every bounded unknown-option length, all non-source option
types, ordinary and DAD requests, malformed lengths/checksums/addresses/options,
capacity boundaries, random bit changes and byte-for-byte no-write refusals.
Guard pages place valid inputs and replies at exact boundaries; rejected
outputs are read-only. Eight compiled source mutations must be detected.

`tests/test_net_ndp_qemu.py` runs the same native parser with the actual native
PCI initializer and native independent RX/TX queues on PC and Q35. Each normal
run receives 85 frames: 43 valid requests and 42 malformed requests interleaved
with recovery. Replies are compared byte for byte to the independent peer.
Five RX wraps and two TX wraps occur. The peer chooses its random seed only
after the image reports ready, so images cannot contain the expected packets.

An independent assembly observer seeds unrelated MTA bits and snapshots all
128 words and RCTL around six helper calls: enabled IF, misaligned BAR, zero
BAR, an out-of-range BAR, successful setup, and an idempotent repeat. Binary
receipts preserve before/after states. This observer is test transport and is
not claimed as HIA implementation. Six helper mutations test omitted group
bits, clobbered existing bits, omitted guards, and rollback after an injected
readback failure. An omitted alignment guard triggers the typed MMIO fault
before the call can return; timeouts never count as passing controls.

Run `make test-net-ndp` with the two locked compiler paths and QEMU, as in
`tools/net_ndp.mk`. Source, compiler, native object, linked text, image and raw
receipt hashes are recorded. The checked-in evidence directory contains the
actual reports and observations.

## Remaining scope

This is an owned-address responder. It does not implement a neighbor cache,
Neighbor Unreachability Detection, router discovery, SLAAC, DAD for a tentative
local address, MLD, IPv6 extension headers or fragment reassembly. The current
standalone device fixture uses fixed-BDF native PCI setup; dynamically discovered
BARs must be bound by the separate discovery integration before claiming that
path. Boot/mode transition and independent observation still contain assembly.
The full Linux acceptance gate remains HOLD.
