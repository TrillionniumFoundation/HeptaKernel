# TCP6 owner with the six stateless Ethernet protocols

The new 60-function Core module has one HIA protocol dispatcher. It embeds the
qualified standalone TCP owner body verbatim and the complete six-protocol
stateless source with exactly two kinds of adaptation: the top dispatcher is
renamed, and six internal empty-aux checks are replaced with true. All old public
sources remain unchanged, including their nonempty auxiliary-view refusal.
The inherited() test requires the complete embedded suffix to match exactly.

The new API requires a 640-byte owner view. TCP and native initialization retain
the 586-byte output minimum; stateless traffic retains its own output-size rules.
For nonempty frames the outer HIA gate checks the record and validates any bound
peer's MAC and IPv6 address, even when routing a stateless request. Non-TCP
traffic never changes the owner, including in LISTEN, SYN_RCVD, ESTABLISHED,
LAST_ACK and terminal CLOSED. The views must not overlap.

The echo queue is separate from DMA TX storage. Other protocol replies may use
TX descriptors while TCP retains unacknowledged bytes; the next admitted ACK
schedules bytes from the retained owner queue. Positive owner status reserves
output; it does not itself prove NIC transmission. Native descriptor submission,
QEMU DMA completion and independent RX release are separately observed. Failed
publication, missing-ACK and lost-packet recovery remain future explicit work.

The test harness combines all 4722 native TCP calls and 84 protected-page calls
with the existing six-protocol and atomic-UDP6 campaigns under a persistent
owner view. Every stateless call must preserve that complete guarded view. A
319-packet mixed transcript has 179 TCP inputs and 140 stateless inputs, half
positive and half refused. It visits all five states and includes 70 stateless
calls while TCP retains a queue. Six additional host cases corrupt peer metadata.

Eleven compiled controls comprise the eight owner controls plus TCP misrouting,
stateless state clobbering, and mistakenly retaining an internal empty-aux gate.
Device acceptance requires every run to finish normally and consume all inputs;
timeout, compile failure and unrelated CPU crashes cannot count as detection.
Each positive PC/Q35 run expects 222 exact replies and 320 exact status/guarded
owner records. Native PCI and multicast observers check 10 and 6 calls. RX/TX
rings wrap 19/13 times. A complete campaign has 24 device runs.

After executor recovery the current sources were rerun completely. The campaign
bound 50 local inputs before and after execution and passed all 24 actual device
runs, all host checks and all 11 compiled controls. The complete original raw
directory was compressed and persisted by the same process before it returned.
The archive and summary are in validation/native-tcp6-endpoint-20261207/.
An earlier console-only campaign lost its raw directory during reclamation and
is not included in the qualified counts. See the validation README for the
archive identity and precise scope.

The standalone qualified owner remains e288745. The same bounded omissions
apply: no timers, automatic retransmission, congestion controller, guest socket
ABI, active open, multi-connection table or general IPv6 extension support. The
Linux socket route through passt remains BLOCKED by AF_NETLINK EPERM, with zero
guest socket connections credited. Full Linux acceptance remains HOLD.

The parent Makefile includes tools/net_tcp6_endpoint.mk. Use
make test-net-tcp6-endpoint-native for the host campaign, and
make test-net-tcp6-endpoint for host plus both devices and all controls, supplying
the existing locked compiler/kernel-compiler/QEMU variables. Protocol selection
remains HIA; the existing assembly adapter only provides state lifetime, ABI
views and byte observations.
