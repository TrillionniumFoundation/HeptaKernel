# Scoped native IPv6 TCP queued wire revalidation (HOLD)

Parent a24e73297b4fe76b4869ba08d128077713af492b (#424).
The actual parent consumes an egress packet whose payload has changed
after native staging/transfer, despite an invalid TCP checksum. A
checksum at ingress or staging does not protect a later mutable queue.

This subject preserves the parent 133-byte state prefix and all its
ticket, extent, serial-frontier, tuple, credit, MSS and quota admission.
Before the first delivery write it revalidates IPv6 version, exact
payload length, direct TCP next-header, fixed 20-byte TCP header and
ACK-only flags, then folds the IPv6 pseudo-header and actual queued TCP
bytes (including odd-tail padding) to 0xffff. The length in the
pseudo-header is derived from the already-bounded actual slot length.
Refusal leaves both buffers unchanged. At maximum length the sum fits
comfortably in u64; the loop never reads past the selected slot.

Local locked native repeat: 59 accepted, 71 refused, 38 guard probes,
three independently compiled mutants. The prior native consumer really
accepts corrupted payload and individually re-signed malformed header
fields. The new consumer rejects them. Actual native producer/serializer,
odd/even lengths, 65514/65515 payloads, serial wrap, corrupt header,
checksum and payload bytes, and independent Python checksum oracle are
exercised. Parent credit test repeated (44 accepted, 249 refused).
Two empty-PATH objects identical. R1 failed a redundant size mutation:
the checksum also used the claimed length, so deletion of the length
check was not independently detectable; retained in the isolated
workspace. R2 uses the actual bounded length and tests all three mutants.

No cryptographic authentication, protection against a writer changing
bytes after validation, validation of pending slot contents, concurrent
queue ownership, NIC/DMA, retransmission or Linux closure is claimed.
All original 17 HOLD gates/422 syscall obligations, historical failures,
production pin and original 3s/5s/60s budgets remain. Independent CI and
raw artifacts required.
