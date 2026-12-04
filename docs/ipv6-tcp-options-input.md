# Scoped native IPv6 TCP option admission (HOLD)

The new native HIA subject retains the #395 bounded IPv6 header, TCP data
offset, pseudo-header checksum and packed payload-view contract. Before
checksum evaluation, it walks exactly the declared TCP options extent
(0–40 bytes). NOP advances one byte; EOL requires zero padding; every
other kind must have a present length byte, length at least two and an
end inside the declared TCP header. Unknown kinds with well-formed lengths
are skipped. MSS, Window Scale, SACK-Permitted, SACK and Timestamp have
their respective structural lengths checked. The SACK length must be
2+8k for k=1..4. No packet, reply or state bytes are written. Bytes in
the TCP payload or captured padding cannot complete a truncated option.

The independent byte oracle exhausts all 254 TLV kinds and lengths 0..42
at the 40-byte header bound, every later nonzero EOL padding position,
variable header lengths, random options and long payloads. Malformed
option cases are re-signed with valid TCP checksums. Six actual guard-page
probes exercise read-only extents and inaccessible unused ABI pointers.
Eleven independently compiled mutants are detected, including a missing
length-byte bound mutant in an isolated child; no credit is claimed for
the logically redundant SACK upper bound under the header and modulo limits.

This is structural admission, not TCP option negotiation, SYN/ACK
constraints, duplicate-option policy, sequence/window/connection state,
extension headers, sockets, NIC, DMA or packet I/O. The previous subject
and every inherited acceptance gate remain unchanged. Full Linux HOLD;
17 gates, 422 syscall obligations, original budgets, historical failures,
production lock and both main branches are unchanged.
