# Native generation-bound software egress transfer (HOLD)

Parent #406 exact ed319445ded08403a11778fa3d0d19868afd330f.
The exclusive 69-byte generation-bound state remains unchanged. The
queue is a new exact 131158-byte buffer, with two fixed 65579-byte
slots, each a big-endian 32-bit occupied length plus 65575 payload
bytes. Operations 0 and 1 stage/cancel the first slot, preserving
every byte of the second. Operation 2 transfers a pending packet
to the second software slot; it is not a NIC submission.

Before the first mutation, native HIA checks both exact extents,
the expected generation, nonwrapping generation headroom, legal
operation, vacant egress slot, inherited full packet and checksum
validation, endpoint identity, exact pending length and every pending
byte, reserved cursor, bounded sequence half-space, and *current*
window and MSS admission. A shrink after staging blocks transfer
while still permitting exact cancellation. The source is the actual
pending buffer, not a synthesized fixture. It copies each byte into
the separate second slot, writes the occupied length, clears the first
slot's occupied length, then advances the live generation exactly once.
Reserved NXT remains unchanged. The first slot's old payload and all
unoccupied second-slot bytes are preserved. Transfer refusal leaves
both state and queue unchanged. Pending cancellation after transfer
fails; staging and canceling a new pending packet preserves a busy
egress slot. Maximum legal packet (65575 bytes) is copied in full.
The final available transition may cancel or transfer, but cannot
stage a reservation without reserving terminal-transition capacity.

The old helpers are preserved in the new translation unit except
their private composite queue upper bound; the transfer validation
is the existing cancellation preflight without the final two stores.
The public entry imposes the exact composite extent. The parent
source, tests and workflows themselves are unchanged.

The three buffers must remain disjoint, stable and exclusively
owned for the whole call. Byte stores are not a concurrent atomic
transaction; a consumer may observe the egress slot only after the
exclusive call returns. No consumer, NIC/DMA descriptor ownership,
actual transmission, ACK-authoritative SND.NXT, retransmission
lifecycle, durable lifetime identity or socket ABI is claimed.
Generation binds only this sequential software state, not external
device completion or authentication. No Linux acceptance gate closes.

Local two reports identical: 261 stages, 31 cancellations, 36 transfers,
228 refusals, 36 protected-page probes (including both ends of the
maximum packet), 14 separately compiled mutants detected. Two
empty-PATH native ELF builds identical, only f0 exported, linked text
equal to object text. Earlier r1 duplicate SSA compiler exit 2 retained;
r1 test's too-long queue mutant was still rejected by the redundant
upper bound, retained and changed to a short-but-in-bounds case to
isolate the exact-shape gate. r2 passed before adding current credit
recheck and its independent negative controls in r3.

Locked compiler SHA256:
87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54.
Source/object/text:
c8612de2eb593fb8cea8f43258f4a3c70c5cc1dfe09c43136b674cd901c8007b /
2fe567b0c97e94c08002484e95507b16cec07ea8893b6eedc353794be8f8b4c8 /
f0e470e6c30e06557c2362f3a05b493471e85b7a11743fe0ce8865778ac13484.

Parent independent push/PR runs 46817520136 / 46817538732,
original ZIPs 15573613710 / 15573309773 verified SHA256
7facd89d5f302257171e8d3cf08f7204727b8a11f0b2bed01a3b9590b7f6ea5f /
f0f6fff24845eacae5cc58620010bc51d560ebcbd2858cd697ef8efe6cf7d66e,
CRC, all 23 entries, byte equality except commit.txt, both first
reports equal to local. Parent recorded 841 accepted / 1019 refused,
28 guarded probes, 10 mutants. New exact independent CI pending.

All original 17 HOLD gates, 422 syscall obligations, original
3s/5s/60s budgets, historical failures and production locks remain.
