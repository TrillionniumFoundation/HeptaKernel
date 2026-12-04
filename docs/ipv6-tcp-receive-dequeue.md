# Bounded native IPv6 TCP receive FIFO dequeue (HOLD)

Parent exact d6a6c265290bf79b64cb313493d54415404ec83c (#400).
The original append translation unit remains byte-identical after the new
entry, and the original source and tests are unchanged.

The three disjoint, stable, exclusively caller-owned buffers are a
four-byte big-endian requested count, a mutable destination, and the
receive snapshot (RCV.NXT, free, used, capacity bytes). Before any store,
check exact request length, receive extent 12..65547, widened free+used
equals capacity, count <= used and count <= destination length. Refusal
returns UINT32_MAX without a write; zero count returns zero without a write.
A successful positive count copies the FIFO prefix to the destination,
compacts the unread suffix forward, zeroes exactly the vacated used region,
and publishes free+count and used-count. RCV.NXT, the destination suffix,
and the prior unused receive suffix are unchanged. This is a bounded linear
compaction operation, not a ring or a concurrent transaction.

Two local locked-compiler native tests: 2434 accepted and 6833 refused
(9267 cases); 20 separate guarded probes, seven detected independently
compiled mutants (two guarded), four actual sequential append/dequeue
steps across sequence wrap, and capacity up to 65535. Initial mutation
compaction offset deliberately out of range trapped the test process;
retained test-r1.py and fault-r1.log in the local evidence directory.
The revised mutation reads a wrong but in-range source, independently
detected by the unchanged full-byte oracle; native implementation unchanged.
Two empty-PATH objects and both reports are byte-identical.

Compiler SHA256 87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54.
Source/object/text SHA256:
20853a3aa456ae59d0f487cf342660b5e0fff34b32648a4bf498c6f82a20df4c /
763f051cf28dc053d54f993772b3ca4c7fd1e9e62a09c2793a149997cbff8b68 /
955a02b4753d8e7a4ff3f9fcbf350b87b56fc4c93722535365a5db0bcf64c305.

Parent #400 raw push/PR artifacts 15546943463 and 15546806565
independently downloaded and CRC checked; SHA256
aec54d3b2b698c01ff830b2ecd6fe73936e04df05913cb229cc702b2770188f2 /
bb16d09c877148ec1e688ae8e9b02b53f3fa27feafa607eac4afb5b2976bba19.
All 16 non-commit entries agree, and source, object, text and both reports
match the desktop parent. New candidate CI and artifact evidence remain
separate.

No socket delivery, usercopy, concurrent ownership, interruption safety,
window advertisement, ring allocation, retransmission, congestion control
or NIC/DMA is asserted. All 17 HOLD gates, 422 original syscall obligations,
historical failures, production locks and original budgets are unchanged.
