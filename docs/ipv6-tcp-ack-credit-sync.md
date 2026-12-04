# Scoped native IPv6 TCP sender credit synchronization (HOLD)

Exact parent 3ba6622e193db7dffabb138324b5057aadafb8b0. The old native
ACK composition publishes advertised window at byte 129, whereas
the native transmit enqueue reads byte 44. Both prior subjects remain
unchanged; using the old returned prefix directly can admit a send
after an accepted zero-window ACK. The new exact 133-byte wrapper
requires the two credit words equal before any mutation, calls the
entire original ACK composition verbatim, and mirrors the accepted
canonical window to byte 44 only when the window-publication bit is
set. Stale window admission never changes either credit word. It
preserves all other fields and original result bits.

The independent native oracle feeds the prior actual returned 52-byte
prefix into the existing native enqueue (which incorrectly admits five
bytes under that composition of interfaces), then feeds the new actual
returned prefix into that same enqueue (zero-window refusal, unchanged
slot and state). A subsequent actual ACK reopens precisely five bytes;
five bytes stage and six are refused. This is a cross-interface
integration test using explicit prefix copies, not a common concurrent
connection allocation or live NIC path.

Local production-pin runs: 110/125/65/92 for result bits 0/1/2/3,
2829 refusals, 40 protected-page probes, three compiled mutation
controls. Two independent empty-PATH outputs match and the original
parent native test is reproduced. All prior obligations and production
pins remain; 17 HOLD, 422 syscall obligations, historical failures,
3s/5s/60s budgets are unchanged. Multiword atomic publication,
authority, generation-bound queue/connection integration, retransmission,
congestion control and NIC/DMA remain open.
