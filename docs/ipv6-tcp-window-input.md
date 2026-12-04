# Scoped native IPv6 TCP receive sequence-space admission (HOLD)

The opt-in native HIA entry retains the complete unextended IPv6 TCP TLV
and pseudo-header checksum parser from #396 as a byte-identical private
function body. An exact eight-byte caller-supplied stable state contains
big-endian RCV.NXT and RCV.WND (maximum scaled window 65535 << 14).
The entry returns the parent packed payload view only if the segment is
acceptable in sequence space; refusal is 0xffffffff. Input, output and
state are not modified. The state is a snapshot, not a connection authority.

The four receive-window cases follow the sequence-space test in RFC 9293:
zero segment length with zero window requires exact sequence equality;
zero length with a positive window requires the first sequence in-window;
nonzero length with zero window is refused; nonzero length and positive
window require either the first or last sequence in-window. SYN and FIN
each consume one sequence number, independent of payload. Distances use
unsigned modulo-2^32 arithmetic, with an exclusive right boundary.
This is the specified endpoint test, not generic interval intersection.
An independent oracle splits a wrapped window into two ordinary intervals.

The fixed stable read-only input contract requires accessible buffers;
no concurrent state mutation, connection identity, RST/ACK processing,
trimming, TCP state transitions, retransmission, sockets, NIC/DMA or
actual packet delivery is established. No production toolchain or gate
changes are made. Original 17 HOLD gates, all 422 syscall obligations,
original budgets and historical failures remain in force.

Tests exhaust small windows around wrap and nonwrap sequence origins,
vary SYN/FIN and data, sample large scaled windows and maximum-sized
payloads, exercise malformed state/packet and independent compiled
mutants, and place packet/state against inaccessible guard pages.
The workflow rebuilds the locked compiler and checks native ELF/text
identity, repeats the new report, and reruns seven inherited reports.
