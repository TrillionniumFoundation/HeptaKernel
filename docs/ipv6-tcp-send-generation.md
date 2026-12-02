# Native generation-bound pre-handoff transmit lifecycle (HOLD)

Parent #405 exact 8d161542f6a8c7d47859b27ba1b5b2125a9e42e8.
The prior 52-byte reservation state is retained as the first 52 bytes.
This new, mutually exclusive 69-byte state adds a big-endian 64-bit live
generation at byte 52, an independent expected generation supplied by
the request at byte 60, and a one-byte operation at byte 68 (0 stage,
1 cancel). The native entry checks exact extent, both halves of the
generation, legal operation and remaining generation capacity before
delegating to the existing validation/mutation path. Those helper bodies
are unchanged except their private names and exact state length.
Only f0 is exported from the new ELF.

Successful stage or cancel advances the generation exactly once; a
refusal changes neither state nor queue. At UINT64_MAX-1, staging is
refused so the last transition can cancel a pending reservation.
UINT64_MAX is terminal and never wraps. Identical serialized bytes and
restored TCP sequence can recur, but a stale request generation cannot
cancel the later reservation. The caller must preserve the live generation
and supply only the request fields; reinitialization or malicious writes
to the live generation are outside this contract.

This is an exclusive sequential pre-handoff lifecycle, not concurrent
atomic publication, device ownership, DMA completion, or an actual TCP
socket. It does not authenticate the caller or provide a durable generation
across destruction/recreation of the state. Actual ACK-authoritative
SND.NXT, retransmission, driver authority and network I/O remain open.

Local native report twice identical: 841 accepted, 1019 refused,
28 actual protected-page probes, 10 independently compiled mutants
detected. Actual native serialize/stage/cancel/stage with identical
bytes, stale ticket refusal, low-word carry, maximum packet, malformed
extent and final cancellation capacity exercised. Earlier r1 source
is retained locally: final stage capacity guard was added before tests.
Two empty-PATH objects agree; only f0 exported.

Compiler SHA256 87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54.
Source/object/text:
2f03ac892fa42eccf081bb15b9ae9be05e3eb0768b689a33ff9c069bafa23102 /
112df6c8abe0e199d14b3726b90f8fedf54a2a12c14247b5cd7042035a889443 /
58e9fa50bced0fff58b20fc78b83da5d3defd8cdd1889b6101a09d2d0bfee610.

Parent original runs 46810449934 / 46810476855, jobs 143219028935 /
143219119682, ZIPs 15570397697 / 15572082055 verified SHA256
004672f72af89f9899cd95137adf6f99d55405ad6ef7839d2a91e1de77446831 /
55026c5c89fe51d3548cec942bf151068e469ee335ad8c3891529a66852e3b4a,
CRC, 22 entries, all bytes equal except commit.txt. Both parent reports
equal the local report (367 accepted, 1638 refused, 40 guarded probes,
10 mutants); actual source/object/text digest verified. New candidate
independent CI/ZIP verification pending.

All original 17 HOLD gates, 422 syscall obligations, original 3s/5s/60s
budgets, production locks and historical failures remain unchanged.
