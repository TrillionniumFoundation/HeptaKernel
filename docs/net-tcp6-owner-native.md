# Native passive TCP6 connection owner

`src/net_ethernet_tcp6.hepta` adds an authoritative, persistent connection owner
behind the existing native e1000 RX/TX queue. It implements one passive IPv6 TCP
echo connection at `fd00::2:7`, including the third handshake ACK, application
bytes, ACK-driven output, and passive FIN close. The previous IPv6 TCP modules
remain useful bounded parsers, serializers and record operations; they did not
by themselves provide this live NIC-facing connection owner.

This is a bounded endpoint. Full Linux acceptance remains **HOLD**. This first
checkpoint has no automatic timer or retransmission, guest socket syscall ABI,
active open, concurrent connection table, congestion controller, receive reorder
queue, general IPv6 extension processing or fragment reassembly. A closed record
is terminal; it does not silently reuse its ISS or connection tuple. The guest
observer uses polling and is separate from the native IRQ delivery work.

## Interface and ownership

The Core HIA entry takes an immutable Ethernet frame, a mutable response buffer,
and a mutable **640-byte owner record**. The three views must not overlap.
Output capacity must be at least 586 bytes on every call. This covers a 20-byte
TCP header and the maximum 512-byte echo payload, in addition to Ethernet and
IPv6 headers. A SYN-ACK includes a four-byte MSS option and occupies 78 bytes.

The caller initializes an all-zero record except for its chosen 32-bit ISS at
bytes 8–11, then calls the native entry with an empty frame. The native entry
validates this initial form and publishes the record magic. A second empty-frame
initialization fails. The owner does not claim to generate secure initial
sequence numbers; that remains a caller responsibility.

Return values distinguish three outcomes:

| Result | Meaning |
| --- | --- |
| `0` | Accepted, with no output frame; for example a final handshake ACK |
| `UINT32_MAX` | Refused without changing the owner record or output bytes |
| Positive length | Complete Ethernet reply; bytes beyond that length remain unchanged |

The input frame is never modified. The owner validates record shape, reserved
bytes, queue bounds, retained output extent and modular sequence relationships
before handling a nonempty frame. Admitted packets must match the bound peer MAC,
IPv6 address and source port. New incoming bytes cannot overwrite a retained echo
queue. Retiring or resetting a queue clears all 512 data bytes.

The record uses little-endian integer fields:

| Bytes | Field |
| --- | --- |
| 0–3 | `HTC6` magic |
| 4 | LISTEN=0, SYN_RCVD=1, ESTABLISHED=2, LAST_ACK=3, CLOSED=4 |
| 5–6 | Received FIN and sent FIN flags |
| 7 | Reserved zero |
| 8, 12, 16, 20, 24 | ISS, SND_UNA, SND_NXT, RCV_NXT and IRS, each u32 |
| 28, 30, 32 | Peer window, effective peer MSS and peer source port, each u16 |
| 34–39, 40–55 | Peer MAC and IPv6 address |
| 56, 60 | SND_WL1 and SND_WL2, each u32 |
| 64, 66, 68, 70 | Queue length, bytes scheduled, output offset and output data length, each u16 |
| 72–75 | Retained output sequence |
| 76–127 | Reserved zero |
| 128–639 | Echo queue, with unused tail bytes zero |

## Wire behavior

The owned Ethernet address is `52:54:00:12:34:56`. Admission requires a fixed
IPv6 header with next-header 6, a nonzero hop limit, the owned destination address,
a unicast nonzero peer MAC, and an acceptable nonzero, nonmulticast IPv6 source
different from the endpoint and loopback. Capture length is bounded at 1514
bytes; declared IPv6 length determines the transport extent and trailing capture
padding is ignored. Each segment carries at most 512 application bytes.

The native parser checks the complete IPv6 TCP pseudo-header checksum, TCP data
offset, complete option extents and known option lengths. MSS must be nonzero and
cannot occur twice. A missing MSS uses the IPv6 default constrained by this
endpoint's 512-byte limit. The SYN-ACK advertises MSS 512. Well-formed offered
window scale, timestamp and SACK options do not enable those features because
the SYN-ACK does not negotiate them. The owner accepts a plain SYN or an ECN
requesting SYN and responds without negotiating ECN. It rejects urgent data and
nonzero TCP reserved bits within this initial boundary.

The transitions follow the sequence and passive-open rules in
[RFC 9293](https://www.rfc-editor.org/rfc/rfc9293.html), with the bounded omissions
above explicitly retained:

1. A SYN binds the peer tuple, consumes one receive sequence number, and reserves
   one local sequence number for the SYN-ACK. A matching repeated SYN produces
   the SYN-ACK again without changing the connection record.
2. The third handshake ACK must exactly acknowledge the SYN. It may also carry
   application bytes and FIN. Subsequent admitted ACKs must fall in the modular
   closed interval from SND_UNA to SND_NXT.
3. Only data beginning at RCV_NXT is delivered to the echo queue. Duplicate or
   out-of-order segments receive the current ACK without repeated delivery or a
   receive sequence advance. No reorder storage is implied.
4. There is at most one output segment in flight. Output data is limited by the
   peer MSS, peer advertised window and remaining queued bytes. Partial ACKs
   retain the pending segment; a complete ACK releases it and may schedule the
   next segment. Queue storage is released only after every queued byte is ACKed.
5. While the queue remains occupied the endpoint advertises a zero receive
   window. Retiring the queue emits an ACK reopening the 512-byte window. If the
   peer advertises zero credit, accepted echo bytes remain queued and a later
   admitted window update may transmit them. There is no persist timer yet.
6. FIN consumes one receive sequence number. The echo payload and local FIN are
   sent only when preceding output has been acknowledged and the peer window
   admits them. FIN may accompany the final data segment when credit permits.
   A matching final ACK closes the owner. An exact-sequence peer RST also closes
   the record and clears queued bytes without sending a response.

An old ACK below SND_UNA is refused in this boundary. A duplicate ACK equal to
SND_UNA can update the advertised send window when SND_WL1/SND_WL2 permit it; it
does not retire a partial output. There is no duplicate-ACK fast retransmission.
An RST at another sequence number is refused rather than producing a challenge
ACK. These omissions are explicit; successful exact-sequence reset handling does
not establish the complete reset-window and challenge-ACK behavior.

The implementation does not emit a reset for every unsupported or closed-state
input, support simultaneous open, or implement the complete set of recovery
behaviors required of a general TCP stack. A working loss-free exchange is not
evidence of those missing capabilities.

## Actual validation

`tests/net_tcp6_support.py` supplies an independent Python byte/state model.
`tests/test_net_tcp6.py` compiles the locked Core source twice under an empty
`PATH`, checks reproducible objects and retained linked instruction bytes, then
calls the native code directly. Its 4,722 calls include all receive lengths
0–512, both sequence counters wrapping, SYN replay, handshake data/FIN,
partial ACK, zero/small windows, peer MSS from 1 to 65535, malformed options,
checksum and tuple rejection, undersized buffers and invalid record shapes.
Every call compares the complete record, response, immutable input and canaries.
There are also 84 actual guard-page calls. Eight separately compiled semantic
mutations are detected by these oracles.

The unchanged public six-protocol endpoint is independently recompiled and run
through its existing campaigns, including nonempty auxiliary-view refusals:
12,466 accepted and 18,741 refused standalone protocol inputs, 289 mixed inputs,
23 dispatch cases, plus the atomic UDP6 campaign with 5,414 accepted and 1,602
refused inputs. These are finite fixture counts, not Linux coverage percentages.

`tests/test_net_tcp6_qemu.py` uses a fresh external Ethernet peer after the guest
reports ready. The native HIA PCI transaction provisions the actual QEMU e1000;
the native split queue owns DMA publication, completion and RX release. Both PC
and Q35 execute the positive source and all eight compiled mutations, for 18
actual device runs. Each run must finish normally with exit 33 and consume all
179 input frames; a timeout or unrelated CPU crash cannot detect a mutation.
Each positive run returns 152 exact wire responses and 180 exact native status
and owner records, including initialization. RX and TX indices wrap 11 and 9
times respectively. The PCI observer checks its ten actual configuration calls.

`arch/x86_64/net_tcp6_views.S` is an explicitly non-HIA lifetime/ABI adapter and
independent observer. It provides the persistent state view, invokes native
initialization once, and emits the original u32 result plus the complete guarded
record to a debug port. It maps accepted-without-output to the existing polling
observer's no-TX path. It contains no TCP parser, checksum, state transition,
response construction or protocol dispatch. Its bytes, observer bytes, native
objects, linked images and raw observations are retained in the evidence archive.

A Linux socket client route was also attempted with the actual Debian `passt`
binary and an ordinary high local TCP port. It exited before opening the guest
backend because the executor denied creation of its netlink socket; an independent
`AF_NETLINK/NETLINK_ROUTE` probe returned `EPERM`. This route is **BLOCKED**, with
zero actual guest socket connections credited. The successful device tests use a
real external raw-frame peer; they do not claim a guest socket syscall ABI.

## Reproduction and next integration boundary

The parent Makefile includes `tools/net_tcp6.mk`. Use
`make test-net-tcp6-native` for native memory/byte/state and unchanged-wrapper
regressions, and `make test-net-tcp6` for both devices and compiled controls.
Provide the locked `HEPTA_COMPILER`, `HEPTA_KERNEL_COMPILER_DIR` and `QEMU` paths.
The dedicated workflow freezes and watches its local source and model dependencies.

This first delivery is the standalone TCP owner. Composition with the six
stateless protocols, a real elapsed-time source, automatic retransmission and
loss recovery remain separate integration work. None is inferred from the
existing software TCP primitives or from these finite successful exchanges.
