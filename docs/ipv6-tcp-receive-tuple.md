# Native IPv6 TCP receive FIFO tuple binding (HOLD)

The previous #412 native data path verifies the packet against the send state, but the receive FIFO has no independent connection identity. A foreign FIFO with a coincident sequence and capacity is accepted. The new scoped ABI keeps the original 12-byte receive header and payload layout, adds a 36-byte immutable reverse tuple footer, and excludes that footer from capacity. All four tuple fields must match both the wire and the send-state tuple before either mutable buffer is changed. The maximum capacity remains 65535 bytes. This is an additive native HIA entry; all prior sources and tests are preserved.

Two local executions with the original locked compiler agree: 349 ACK advances, 182 duplicate-ACK appends, 6984 refusals, 92 actual protected-page probes and four independently compiled tuple-bypass mutants detected. Every receive footer byte and send tuple byte is perturbed; the former ABI actually accepts a foreign FIFO after removing the metadata it cannot represent. Two consecutive actual appends across sequence wrap, full capacity refusal and a maximum extent append preserving the exact footer are exercised. Refusals retain both buffers byte for byte.

Parent #412 exact 5e1bf8152a11e9c4a5dc0655940b584aafca7f17. Both specialized runs 46902952383 and 46902967449 completed successfully. Original ZIPs 15615993221 and 15617495449 were downloaded and checked against the API SHA256 and ZIP CRC. All 53 entries agree except commit.txt; data-first.json agrees with the local report.

Locked compiler SHA256 87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54. Source/object/text SHA256:
917d9f55ee55c126cf7ecda70f2b72383fa9369a90310abb8b827fb5313f39e2 /
f710e920bdb794c8a5355d50bbd767565b71d990aac3e86f531be2079585bcec /
2df6fa74ef822781cb08c8b1c576ea8bd1a9c04f91063bd944a6e426b80e101a.

The caller must supply disjoint exclusively owned buffers and provision the immutable footer. The tuple is not an authentication or incarnation authority; the same tuple can recur after reconnection. Dequeue integration, atomic multi-buffer publication, actual device receive/transmit and Linux socket ABI remain open. No claim of general Linux compatibility is made. All 17 HOLD gates, 422 syscall obligations, historical failures, budgets and production locks are retained. Independent CI and artifacts for this new candidate are pending.
