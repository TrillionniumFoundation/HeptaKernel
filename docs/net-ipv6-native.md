# Native owned Ethernet and ICMPv6 echo composition (HOLD)

## Current source revision: Ethernet loopback admission

The Ethernet-specific admission step now rejects the IPv6 loopback source
address. Its existing exact destination-address policy already excludes
the loopback destination. This rule applies to the provisioned e1000
Ethernet path, which is neither a loopback interface nor an L3-master
interface; it does not change the generic IPv6 echo implementation.

The added check runs only after every original admission check succeeds.
It reads the sixteen source-address bytes and performs no writes. The
admission ABI, original refusal value, and original refusal precedence
remain unchanged. The same body is maintained in the Ethernet completion,
ICMPv6, combined endpoint, and TCP6 endpoint sources. The TCP6 endpoint
keeps its existing internal auxiliary-buffer admission rule.

The source correction and its static-check recipe are documented in
`validation/net-ethernet-ipv6-loopback-source-8180/`.
It has not been compiled or run against a target as part of that work.
The host and device observations below describe the earlier source
identities retained in their original reports and do not qualify this
new revision. No packet traffic or target invocation accompanies the
source correction.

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
submitted tail, the expected descriptor address, DD, the completed head,
the published command and a bounded nonzero length. The last initial TX
descriptor is therefore refused even though wrapped head/tail values
match its expected completion position. Completion performs an ordering
fence and never writes or recycles RX.
It is an idempotent completion observation until the slot is reused,
under the exclusive single-outstanding-TX caller contract.
The caller still tracks the submitted slot; these registers do not
authenticate a stale caller token across subsequent complete ring wraps.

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
`validation/net-ipv6-native-20261204/host-v1-report.json`; the final
source-exact rerun is `host-report.json` in the same directory.

```sh
python3 -I -S -B tests/test_net_ipv6_native.py \
  --compiler-dir .toolchain/kernel-compiler \
  --core-compiler .toolchain/compiler/native-compiler \
  --output build/net-ipv6-native
```

## Actual device composition and independent peer

`make test-net-ipv6` also builds a fresh freestanding image containing the
exact split-queue object and all three exact Core protocol objects. The
QEMU peer uses only a local socket pair. It chooses a fresh 256-bit seed
after guest readiness, creates new source addresses, identifiers and
payload nonces, supplies every input Ethernet frame, and independently
recomputes complete output frames and ICMPv6 pseudo-header checksums.
The guest has no prebuilt request or expected-reply packets.

On **both PC and Q35**, the native path consumed **81** fresh frames,
returned exactly **41** complete byte-identical replies and dropped
**40** malformed frames. Every malformed frame is followed by a fresh
valid request and exact reply. Complete ordered wire equality and those
following replies establish the absence of extra responses; an idle
interval or timeout never establishes a drop. The run spans five complete
RX ring wraps and more than two TX ring wraps, with independent RX/TX
indices after the first drop. Input cases include corrupt checksums,
checksummed Echo Replies, foreign IPv6 destinations, nonzero codes,
multicast/zero source addresses, wrong EtherType/version/next-header,
invalid declared lengths, odd payloads and capture padding.

The independent architecture observer checks every protocol refusal
against a whole-DMA and configuration snapshot before recycling RX.
It checks each RX release against exactly eight cleared descriptor bytes
and one RDT update, including all successful replies and all protocol
drops. TX completion must leave RX ownership unchanged. Repeated TX
completion is read-only; repeated RX recycle is refused without writes.
The eleven initial split-operation refusal calls cover unmapped wrong
addresses, invalid indices, actual IF=1, unsubmitted TX and incomplete RX.

The final **50 device scenarios** passed:

| Scenario | PC and Q35 cases | Required evidence |
| --- | ---: | --- |
| Composed native protocol and independent queues | 2 | 81 inputs, 41 exact replies, 40 invalid-to-valid reply fences |
| Corrupt RX address, length, EOP, error, ownership or geometry | 12 | Explicit `-5` and unchanged complete DMA/configuration |
| Corrupt completed TX address, status, head, tail, length or command | 12 | Exact first wire reply, then explicit `-5` and unchanged state |
| Six genuinely compiled queue mutants | 12 | Exact independent failure stage, with no timeout or CPU-fault substitute |
| Six genuinely compiled protocol mutants | 12 | All 81 inputs complete; external bytes/count expose each wrong result |

Queue controls include accepting an unsubmitted wrapped descriptor,
coupling RX recycle back to TX, recycling RX during TX completion,
omitting the TX doorbell, omitting RDT, and omitting RX status clear.
Protocol controls bypass destination ownership, ingress checksum or
request type, corrupt the reply checksum, change the Ethernet reply
address, or corrupt copied packet bytes. Every control is a fresh native
compilation and is bound to the executed image.

```sh
make test-net-ipv6 \
  HEPTA_COMPILER=/absolute/path/to/core-compiler/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/absolute/path/to/kernel-compiler \
  QEMU=/absolute/path/to/qemu-system-x86_64
```

`validation/net-ipv6-native-20261204/` retains the final host/device
reports, complete peer input/output bytes, native object/image identities,
raw guest logs, Make output and earlier successful development receipts.
The unchanged original e1000 gate was rerun: 4,559 host byte cases,
seven protected-page calls, ten profile refusals, two host mutants and
all 24 original device scenarios passed. The unchanged IPv6 reply unit
also passed 321 accepted and 1,292 refused cases with nine compiled
mutants, including its maximal-payload and computed-zero checksum cases.
The new CI workflow runs these regressions and the new gates together.

## Remaining scope

The packet path is now connected to real emulated RX/TX DMA for the
fixed provisioned identities and direct ICMPv6 echo profile. A general
route policy, MTU discovery, NDP, extension headers, fragmentation,
multicast policy, sockets, Linux syscall routing, IRQ-driven networking,
SMP/NMI ownership, IOMMU isolation and physical-device qualification
remain open. Boot, mappings, resource provisioning, view adaptation,
call orchestration and independent observation still include assembly.
The inherited QEMU TIPG readback and physical timing limitation remains.
Compiler pins, the RF contract and full-Linux HOLD verdict are unchanged.
