# Native TCP6 retransmission ownership

The standalone native campaign passes 15,114 calls, including 1,081 complete
retransmission frames and 2,736 refusals. Six actual guard-page calls and eleven
separately compiled semantic controls pass. This native host result does not
establish automatic device retransmission. Full Linux acceptance remains HOLD.

`src/net_tcp6_retransmit.hepta` consumes the unchanged, read-only 640-byte TCP6
owner and maintains a separate retransmission timer. Its public Core ABI has
three nonoverlapping views: read-only owner, output (at least 586 bytes), and a
160-byte command/timer view. Bytes 0..7 select TX_DONE=1, ACK_SYNC=2 or POLL=3;
bytes 8..15 contain a successful native PIT epoch sample. TX_DONE also supplies
a u64 submission generation at 16..23 and the original submitted u32 UNA/NXT
at 24..27 and 28..31. ACK_SYNC/POLL require those 16 ticket bytes to be zero.
All integers are little endian. The 128 bytes starting at offset 32 are owned by
HIA. The command prefix is
never modified. All calls require exclusive single-worker ownership.

ACK_SYNC on the first valid SYN owner initializes an all-zero timer, binds the
connection ISS, IRS, peer port, MAC and IPv6 address, and issues submission
generation 1 in AWAITING_TX. It does not arm a deadline. The worker retains that
generation and UNA/NXT when it submits the actual frame. TX_DONE is accepted
only when that original submission ticket still matches, after actual native
transmit completion and a successful PIT read. A completion cannot initialize
a timer or choose its own generation. POLL on an uninitialized LISTEN/SYN owner
does not arm a deadline. No invalid or busy clock observation supplies time.

The lower bound is exactly the admitted clock's completed-window contract:
`max(0, epoch_difference - 1) * 58976` cycles at the pinned 1193182 Hz PIT.
A one-second timeout therefore needs at least 22 further epochs. Epoch rollback,
clock sentinels, malformed timer state, owner replacement and an unobserved
sequence change refuse without writes. Arithmetic does not wrap deadlines.

ACK_SYNC follows actual owner mutation. A duplicate ACK preserves the deadline;
a partial ACK restarts it and trims acknowledged data from subsequent output.
A full ACK stops it. A new interval awaits actual TX completion. POLL expiry
rebuilds a complete SYN-ACK, remaining data/FIN or FIN-only Ethernet frame in
native HIA, then enters AWAITING_TX. This produces a prepared retransmission;
it does not claim the NIC sent it. Repeated polls cannot generate another
retransmission until TX_DONE arms the deadline after completion. A caller must
retain that output until submission, and discard it if an intervening ACK changes
the interval. HIA advances a nonwrapping generation on every observed interval
change and on every prepared retransmission, including a repeated attempt for
the same UNA/NXT. TX_DONE must present the retained submission generation and
interval. This refuses a late completion even after ACK_SYNC has published a new
AWAITING_TX interval. A repeated receipt for an already armed generation is
idempotent and does not move its armed epoch.

The initial RTO is one second. Each timeout doubles it up to 60 seconds. After
a retransmitted SYN, the next data RTO is at least four seconds, conservatively
covering RFC 6298's three-second rule. No RTT estimator, congestion controller,
fast retransmission, persist timer, multiple-flight queue or connection reuse is
implemented. This is a finite conservative recovery profile, not complete
RFC 6298 conformance. The bounded PIT's exhausted record capacity refuses time;
no liveness beyond that clock capacity is claimed.

Sources: [RFC 6298 sections 2 and 5](https://www.rfc-editor.org/rfc/rfc6298.html),
[RFC 9293](https://www.rfc-editor.org/rfc/rfc9293.html), and
[the native PIT epoch contract](net-pit-clock-native.md).

## State layout and native evidence

Offsets in this table are relative to the 128-byte owned suffix, after the
32-byte command prefix. All multibyte fields are little endian.

| Offset | Bytes | Field |
| --- | --- | --- |
| 0 | 4 | HTR6 magic |
| 4 | 1 | IDLE=0, ARMED=1, AWAITING_TX=2 |
| 5 | 1 | Whether a SYN was retransmitted |
| 6 | 2 | Reserved zero |
| 8, 16 | 8 each | Armed epoch and latest admitted epoch |
| 24 | 8 | Current RTO in seconds: 1, 2, 4, 8, 16, 32 or 60 |
| 32, 36 | 4 each | Observed SND_UNA and SND_NXT |
| 40, 44 | 4 each | Bound ISS and IRS |
| 48, 50, 56 | 2, 6, 16 | Bound peer port, MAC and IPv6 address |
| 72 | 8 | Prepared retransmission count, never wrapped |
| 80 | 8 | Monotonic submission generation, never wrapped |
| 88 | 40 | Reserved zero |

The native oracle drives the separately compiled original TCP owner, so packet
processing and timeout processing both execute actual HIA code. It independently
compares every output byte, owner byte, timer byte, command prefix and canary.
It covers all payload lengths 0..512, all partial ACK points for several segment
sizes including 512 bytes, sequence wrap, SYN backoff, FIN-only recovery,
new-flight publication, duplicate ACKs, clock rollback and near-UINT64_MAX
epochs. Protected pages verify read-only owner memory, exact end-of-view access
and inaccessible output on quiet/refused calls.

The controls remove the partly elapsed window allowance, restart before TX
completion, remove backoff, remove FIN, ignore rollback/interval/identity/submission ticket,
retransmit an acknowledged prefix, restart on a duplicate ACK, or cap backoff
below 60 seconds. Every changed source is compiled by the pinned native compiler;
compiler rejection or a crashed child is not credited as semantic detection.

The original byte helpers remain verbatim. Owner admission is the original
HIA state checker with its parameter type changed from mutable to read-only
and calls routed to identical read-only helpers; the suite binds those exact
transformations. Unused TCP receive and parser bodies are not copied into the
new module. Two empty-PATH compiles must match, and the executing shared object's
complete native text is bound to the original object.

After including `tools/net_tcp6_retransmit.mk`, reproduce with
`make test-net-tcp6-retransmit-native HEPTA_COMPILER=/absolute/native-compiler`.

## Independent review and corrected completion association

The first candidate was not published as qualified. Independent native review
found that a late completion of [101,104] could arm a newly ACK_SYNC-published
[104,107] interval. That interface had no submission identity. The retained
failure record remains in the evidence archive; it is not a passing result.

The corrected ticket ABI is independently rerun without the timer reference
model: 41 timer calls and 13 original-owner calls include nine atomic refusals.
It rejects that exact old-flight interleaving, an old attempt with the same
sequence interval, and a completion cancelled by partial ACK. It also checks
nonwrapping generation saturation, duplicate completion idempotence, modular
sequence wrap and data/FIN-to-FIN-only retransmission. These are a separate
finite repeat, not additional Linux coverage obligations.
