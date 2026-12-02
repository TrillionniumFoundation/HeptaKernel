# Native bounded TCP software delivery frontier (HOLD)

Exact parent #408 1f1c10d1e53b45aed697646d1c67fdb431d83916.
Original push/PR runs 46833241454 / 46833293271, jobs 143295265225 /
143295432697, success. Actual original ZIPs 15581147299 / 15580618330
were downloaded and verified SHA256
20003ed49d8e21f05a16a055ac8c76d8d283fd249ec7c96f3a92105604efefeb /
f3b4110ebabf7b3ee297eec961a5bbeb0c507e1cdd08f2589b1f72f62587495d.
CRC and all 29 entries matched (except event-specific commit.txt).
Both original reports and six native source/object/text digests
match local; original job logs were read.

The additive consumer preserves the first 69-byte state and adds
a four-byte big-endian software-delivered frontier at 69..72,
with the destination beginning at byte 73. The three buffers must
remain stable, disjoint and exclusively owned. The existing producer
uses only the first 69 bytes, so staging/cancel/transfer does not
advance the new frontier. Before any mutation, in addition to all
parent ticket, shape and capacity checks, the consumer requires
both legal slot lengths, a reserved interval below the serial-number
half-space, frontier in the UNA..reserved-NXT interval, egress
packet sequence exactly equal to the frontier, contiguous pending
packet if present, and the final computed sequence equal to the
reserved NXT. The new consumer then copies exactly the egress
packet, advances the software frontier by its payload length,
clears the occupied egress length and advances generation once.
Pending bytes and reserved NXT remain unchanged.

Actual two-packet lifecycle through the native reserved producer:
0xfffffffe + five bytes -> 3; pending three bytes remains pending,
then a real transfer and second consume -> 6. An altered egress
sequence accepted by the parent (which explicitly trusts the queue)
is rejected by this stronger consumer. This is not a claim that
the parent violated its stated contract. Six separately compiled
mutants isolate sequence, pending continuity, end equality,
half-space, frontier ordering and frontier update. Two local runs
match: 93 accepted, 85 refused, 30 protected-page probes.
A first test failed at the maximum packet because the test requested
65577 bytes of destination capacity instead of at most 65575.
The original failed test is retained in the isolated desktop path;
the corrected test supplies legal capacity and copies the entire
65575-byte packet. Native two-empty-PATH builds match; only f0 is
exported; linked text matches object text.

Locked compiler 87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54.
Source/object/text SHA256:
4946668f33b8b33e29ffff160ff7c918bdd5440062b8e2ed206c9c37f1eefd72 /
0b9a24fa0efef35af17bd188dab45566d89a44fd1dec565e891bb637afe31b22 /
ddc1e7a771ace88a08386d073aac7c74bd3e6a010bc155007728caae2cefbc32.

This is a sequential software delivery boundary only. It does not
establish NIC submission/completion, DMA ownership, trusted ACK
authority, retransmission, concurrent publication, or socket ABI.
The consumer trusts the prior fully validated packet except for the
new explicit sequence/length consistency checks. The initial
frontier and stable state lifetime remain caller obligations.
Independent candidate CI and raw custody pending. Original 17 HOLD,
422 syscall obligations, production locks, budgets 3s/5s/60s and
historical failures remain unchanged.
