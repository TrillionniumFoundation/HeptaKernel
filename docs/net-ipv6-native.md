# Native owned Ethernet and ICMPv6 echo composition (HOLD)

The new protocol path composes the existing, unchanged
`src/ipv6_echo_reply.hepta` with Core Ethernet admission and encapsulation.
The provisioned local MAC is `52:54:00:12:34:56` and the local IPv6 address
is `fd00::2`. The caller must exclusively own these identities, stable
nonoverlapping input/output extents, and the corresponding device queues.
This fixed-address policy does not establish address allocation or NDP.

## Native protocol and the remaining view adapter

`src/net_ethernet_ipv6_admit.hepta` checks a captured frame length of
62..1518, an output capacity of at least 62, and an empty third buffer
before reading packet bytes. It requires EtherType `0x86dd`, the exact
provisioned destination MAC and IPv6 address, a nonzero unicast source
MAC, and a captured declared payload that fits the output. Admission
returns the exact Ethernet-plus-declared-IPv6 length or `UINT32_MAX`,
without writing any buffer.

The unchanged IPv6 reply module checks the IPv6 version, direct ICMPv6
next header, declared size, type 128, code zero, unicast nonzero IPv6
addresses and the complete pseudo-header checksum. Its success writes
the exact IPv6 reply and excludes capture padding. Ethernet encapsulation
then swaps the admitted MAC addresses and writes EtherType `0x86dd`.
The encapsulation module contains the admission body unchanged and
rechecks it before its own first write. The complete operation returns
the exact transmitted frame length; every protocol refusal leaves input,
output and third buffer unchanged.

The locked Core v8 buffer operations provide full-buffer borrows and
offset copying but no offset subview constructor. The explicitly NON-HIA
`arch/x86_64/net_ipv6_views.S` adapter therefore adjusts pointers by +14
and lengths by -14 after native admission. It sequences admission, the
unchanged IPv6 body, and Ethernet completion using their return statuses.
It contains no MAC, EtherType, IP-address, ICMP-type or checksum policy.
The same adapter is linked into the host oracle subject and device image.
All three Core objects retain their entire unchanged `.text` in each
executed image; symbol renaming is solely a linker adaptation.

## Independent RX and TX ownership

The existing `src/net_e1000_queue.hepta`, its coupled `f3` ABI, and its
tests remain unchanged. `src/net_e1000_split_queue.hepta` retains that
entire body, expands the export list and adds two native operations:

| Export | Arguments | Operation and result |
| --- | --- | --- |
| `f4` | `base, dma, tx_slot` | Observe TX completion: 0 pending, 1 completed |
| `f5` | `base, dma, rx_slot` | Recycle the next completed RX descriptor: 1 completed |

Both enforce the existing actual-IF=0, fixed-address, slot-range and live
geometry checks before descriptor access. TX completion requires the
submitted tail, the expected descriptor address, DD, and the completed
head; it performs an ordering fence and never writes or recycles RX.
It is an idempotent completion observation until the slot is reused,
under the exclusive single-outstanding-TX caller contract.

RX recycling requires a complete error-free RX descriptor with bounded
length and `RDT=(rx_slot+15)&15`, then clears RX length/status, fences and
publishes RDT. It never reads a TX descriptor or requires a TX submission.
Protocol drops can therefore recycle RX without advancing the TX index.
Double recycle, incomplete RX, bad ownership or bad geometry returns
`-5`; invalid addresses/slot returns `-22`; actual IF=1 returns `-16`.
All refusal paths preserve the complete DMA region and configuration.
These are scoped ownership checks, not pointer provenance, SMP/NMI
exclusion, hot-unplug safety or a production network stack.

## Host evidence

The independent host byte oracle passed **2,947 accepted** and **1,893
refused** calls, **10 protected-page calls**, eight privileged profile
refusals and six genuinely compiled protocol mutants. It covers every
accepted frame length at exact, spare and short output capacities,
capture padding, odd payloads, checksums, owned destinations, malformed
types/codes/headers, complete output bytes and all adjacent canaries.
Both compilers are checked against their existing locks. Every subject
is compiled twice with `PATH=''`; complete native text is bound to the
executed shared object. The first report is retained in
`validation/net-ipv6-native-20261204/host-v1-report.json`.

```sh
python3 -I -S -B tests/test_net_ipv6_native.py \
  --compiler-dir .toolchain/kernel-compiler \
  --core-compiler .toolchain/compiler/native-compiler \
  --output build/net-ipv6-native
```

Device composition qualification is a separate gate. This host evidence
does not establish NIC transmission, a general route policy, NDP,
extension headers, fragmentation, sockets, Linux compatibility, or full
Linux acceptance. The original compiler pins, RF contract and HOLD
verdict remain unchanged.
