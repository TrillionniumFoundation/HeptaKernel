# Scoped native TCP software-delivery ACK update (HOLD)

This additive subject uses the unified 73-byte prefix of the software egress
frontier candidate: SND.UNA at byte 36, reserved cursor at byte 40 and software
delivery frontier at byte 69, all big-endian u32. The caller provides a separate
eight-byte receive sequence/window snapshot. The buffers must be exclusively
owned and disjoint. No byte other than SND.UNA is updated, and duplicate ACKs
are read-only. The reservation generation is not changed by this serialized
operation.

The existing native IPv6 TCP checksum, options and receive-window checks are
retained byte-for-byte. The subject accepts only pure ACKs. In serial-number
arithmetic it requires reserved distance below half-space, delivery distance
within reserved distance, and ACK distance within delivery distance. An ACK
that advances into merely queued bytes is refused even when the prior
reservation-based ACK subject accepts it.

The local locked-compiler oracle runs 828 advances, 370 duplicates, 8345
refusals, 32 page-guard probes and five compiled mutation controls. It invokes
the actual producer, serializer and frontier consumer across sequence wrap,
ACKs the first delivery while the second is queued, rejects an early ACK and
a stale replay, then delivers and acknowledges the second packet. Two reports
and empty-PATH objects agree. The first two native compilation failures from
duplicate SSA names were retained locally and corrected without changing the
acceptance predicate.

The software frontier is not NIC completion or authenticated peer ACK
authority. Connection tuple binding, network device and DMA integration,
retransmission ownership, timers, concurrent state serialization, full
TCP semantics and Linux socket ABI remain open. No coverage obligation,
production toolchain lock or historical failure is changed.
