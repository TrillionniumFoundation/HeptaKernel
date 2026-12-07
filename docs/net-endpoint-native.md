# One native HIA Ethernet endpoint

`src/net_ethernet_endpoint.hepta` dispatches Ethernet types 0x0806, 0x0800 and
0x86dd to ARP, IPv4 UDP echo, IPv6 UDP echo, ICMPv4 echo, ICMPv6 echo and Neighbor Discovery in one native function. The same
linked object processes interleaved protocols on one e1000 device with the
existing independent RX and TX queues. No protocol bridge or buffer-view
adapter is linked into this path.

The component function bodies are retained byte for byte from
`net_ethernet_arp.hepta`, `net_ethernet_udp.hepta`,
`net_ethernet_icmp6.hepta`, `net_ethernet_ndp.hepta`, `net_ethernet_icmp4.hepta` and
`net_ethernet_udp6.hepta`. The campaign checks their identity before compiling
and retains the complete composed HIA source digest. The Core compiler emits
all protocol calls directly. The first 14 bytes are required before reading
the Ethernet type; unknown types return refusal without any output write.
An additional 24-byte guard precedes the IPv4 protocol lookup that selects
ICMPv4 or UDP. A 55-byte guard precedes IPv6 protocol dispatch: Next Header 17 or 44 selects UDP6,
then other headers pass to the ICMPv6 type lookup for Neighbor Solicitation or
the echo parser. Each selected protocol then enforces its existing address, length, checksum
and output-capacity contract. No output or input buffer may alias another.

The owned addresses remain MAC `52:54:00:12:34:56`, IPv4 `192.0.2.2`, and IPv6
`fd00::2`; UDP echo listens on port 7. ARP replies accept both broadcast and
owned unicast requests, including zero-source-address probes. IPv4 UDP
preserves payloads through 1472 bytes and explicitly zeroes Ethernet padding.
ICMPv4 returns the identifier, sequence and payload with recomputed IP and
ICMP checksums, including valid numerical checksum zero; see
`docs/net-icmp4-native.md`.
The IPv6 echo component retains its original fixed-header ICMPv6 behavior.
IPv6 UDP echo admits payloads through 1452 bytes, validates the mandatory
nonzero checksum, exchanges addresses and ports, and recomputes the reply
checksum. A single immediate Fragment header is also accepted when its offset
and M flag are zero, with UDP payloads through 1444 bytes. It is processed
independently, and the reply omits the Fragment header. See
[native IPv6 UDP](net-udp6-native.md) and [atomic fragment handling](net-udp6-atomic-native.md).
The Neighbor Discovery component responds for the owned address, including
ordinary unicast/multicast solicitations and unspecified-source DAD requests.
It does not maintain a neighbor cache or reachability state. This endpoint
does not provide sockets, routing, TCP, fragment reassembly or dynamic
interface configuration. See `docs/net-ndp-native.md`.

## Removing the IPv6 view adapter

`src/net_ethernet_icmp6.hepta` sequences Ethernet admission, ICMPv6 admission
and reply, then Ethernet reply construction in HIA. Checked native HIA buffer
operations add the Ethernet origin to each IPv6 load and store; native HIA
length calculations subtract that origin from the available views. The
existing payload, address and checksum rules remain unchanged. The selected
image links only the native protocol object and the native queue object with
the machine fixture. It does not link `arch/x86_64/net_ipv6_views.S`.

The older standalone IPv6 test continues to preserve the earlier adapter
profile for regression comparison. Its remaining assembly is not credited as
HIA code. Boot, PCI setup and independent observation in the default fixture
are also explicit transport work; whole Linux acceptance remains HOLD.

## Reproducing the checks

```sh
make test-net-icmp6-native test-net-endpoint-native \
  HEPTA_COMPILER=/absolute/path/to/native-compiler
make test-net-icmp6 test-net-endpoint \
  HEPTA_COMPILER=/absolute/path/to/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/absolute/path/to/kernel-compiler
```

The direct ICMPv6 campaign runs the original 2,947 accepted and 1,893 refused
byte-oracle cases, the original ten protected-page calls, and six new
read-only-input page-boundary calls. Eight compiled mutations test address,
checksum, type, Ethernet and payload behavior plus incorrect read/write
origins. PC and Q35 execute the original 81-frame stream for all nine native
and mutated versions: 18 actual device runs.

The composed endpoint reruns all five complete host campaigns:
9,559 accepted and 16,973 refused component cases. It also checks 241 mixed
frames, 23 dispatch refusals and 103 protected-page calls. Every native object
is compiled twice with an empty PATH, and all exercised machine text is bound
to the original object and the linked ELF/QEMU image without modification.

On each board, the independent peer supplies 241 fresh frames after the ready
marker: 121 valid requests and 120 malformed requests, including unsupported
Ethernet types. All five protocols alternate on the same device and queues.
Every rejected frame is followed by a valid recovery request. The peer checks
every byte of all 121 replies while RX and TX wrap fifteen and seven times. Ten
compiled mutations misroute each protocol, bypass ARP ownership, emit an
invalid zero UDP checksum, use the wrong IPv6 origin, or set the DAD Solicited
flag incorrectly, including ICMPv4 misrouting and an unchanged request type.
All are detected by both host and actual-device observers,
for 22 mixed-protocol device runs.
Timeouts and unrelated faults fail the campaign.

Source-bound reports, compiler identities, per-frame observations and logs
are retained in `validation/five-protocol-endpoint-20261205/`. Earlier
four-protocol and standalone IPv6 checkpoints remain in
`validation/native-icmp6-20261205/`, `validation/native-endpoint-20261205/`
and `validation/native-ndp-endpoint-20261205/` as historical evidence.

## Native PCI initialization in the composed endpoint

`make test-net-endpoint-native-pci` selects `x86_e1000_pci.hepta` before the
same composed protocol and independent queue objects execute. PCI configuration
uses the pinned compiler's typed input/output operations, with exact BAR and
command readback, rollback, CF8 preservation and IF admission. The selected
boot transport has no assembly DX-port output sequence; the independent
observer snapshots configuration but never writes PCI configuration data.

All 22 mixed-protocol native/mutation runs also execute ten independently
checked PCI calls each. Their 256-byte configuration snapshots, return codes,
CF8 selector and IF observations are retained alongside every actual wire
frame. See `docs/native-e1000-pci.md` for the separate device absence, wrong
device, rollback and damaged-guard controls. This optional profile still
assumes one cold e1000 at 00:03.0 and a fixed MMIO aperture; discovery and
concurrent configuration remain separate work.

## Learning a neighbor before the next request

The mixed device image now selects native multicast filter setup before
receiving packets. Six observed calls check all 128 MTA words and RCTL around
negative arguments and successful/idempotent updates. The native PCI profile
therefore exercises native PCI setup, multicast filtering, queue management,
protocol parsing and reply generation in one image.

`make test-net-neighbor-learning` verifies an adaptive peer on PC and Q35,
using both multicast and unicast solicitations. The peer waits for the actual
Neighbor Advertisement, validates every byte, reads its Target Link-Layer
Address option and target IPv6 address, and only then constructs its Echo
request using those received values. The same running kernel image returns
the expected Echo Reply. The report records the full input/output sequence
and confirms that the second packet did not exist before the advertisement.
This demonstrates usable address resolution for the owned endpoint; it does
not claim a kernel neighbor-cache implementation.

## Discovered PCI resources

`make test-net-discovered-endpoint` runs the same five protocol bodies with
native PCI discovery and discovered BAR/context queue checks. One identical
image works at seven placements, including multifunction and two bridge
levels, on PC and Q35. Thirty-four mixed native/control runs and eight adaptive
neighbor-learning runs retain full configuration and MTA receipts. See
`docs/discovered-e1000-pci.md` and
`validation/five-protocol-endpoint-20261205/`. This profile supplements the
fixed-BDF checks above without claiming general resource allocation or IRQ
receive handling.

`make test-net-ipv4-neighbor-learning` adds eight discovered-device PC/Q35
executions. The peer sends a fresh broadcast ARP request, validates the
actual reply and learns its sender MAC and IPv4 address. Only then does it
construct an ICMPv4 Echo using those received destination values and its
original sender identity. The same image returns the exact Echo Reply.
The bounded concurrent-DMA observer lets this peer send as soon as the ARP
reply arrives, without waiting for a guest RX-completion marker. The report
preserves both wire exchanges and the two actual descriptor observations.
This is an externally learned peer, not a kernel neighbor-cache claim.

## IPv6 UDP integration (2026-12-06)

The current composed endpoint contains six protocols. The five-protocol counts
and evidence above describe their retained historical campaigns. The new
campaign repeats every original host suite and adds 2,907 accepted and 1,768
refused UDP6 cases, 74 UDP6 protected-page calls, and the six-protocol mixed
stream. The native PCI image processes 289 inputs per positive PC/Q35 run and
returns 145 exact replies, with 144 malformed-input/recovery pairs. Thirteen
compiled controls exercise dispatch and protocol failures. Full commands,
reports and guest observations are in `validation/native-udp6-20261206/`; see
[the UDP6 contract](net-udp6-native.md) for its fixed address and header profile.
