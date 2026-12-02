# Native IPv6 TCP tuple-bound FIFO dequeue (HOLD)

The receive FIFO footer introduced in #413 is incompatible with the original four-byte count-only dequeue: that interface cannot distinguish connection identities and treats the footer as payload capacity. The new native HIA entry accepts exactly 40 request bytes (big-endian count followed by the same 36-byte local/remote address and port tuple). It validates the full footer even for a zero count, before any mutable buffer stores. The original header and payload layout remain intact: the legal extent is 48..65583, and free+used must equal extent minus 48. The positive operation preserves RCV.NXT, the immutable footer, the destination suffix and prior unused payload suffix, compacts the remaining used bytes and zeros the vacated used region. All rejected requests leave both mutable buffers unchanged.

Two identical local locked-compiler runs: 2451 accepted and 6927 refused, 92 protected-page probes, four independently compiled mutants detected, and actual #413 append/dequeue/append/dequeue across sequence wrap. Every tuple byte is independently wrong-tested for positive and zero-count requests; the old count-only ABI actually accepts the corresponding request after stripping the footer. Maximum-capacity and malformed extent cases are exercised. The parent translation unit is byte-identical after the new entry. Earlier compile rejections are retained in the local work directory; an SSA-name collision with the existing publish block was isolated by incremental compilation and repaired without changing the operation or weakening tests.

Parent #413 exact 111ade1b426264188ddb8dfc17a10dfad0934ea0. Specialized push 46915405980 and PR 46915460098 succeeded. Both original ZIPs were downloaded and verified against API SHA256 and ZIP CRC: 15624967556 d49ff5d42e6e68c1fd0411a28cf858d058b9760424b615275d44a04e2ea46a1c; 15623662804 c1185ddd5b0682bb3226362f35b4b1d21a3503104c941806da3289ef7bda7314. All 59 entries agree except commit.txt; the receive report agrees byte-for-byte with the local parent report.

Locked compiler SHA256 87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54.
New source/object/text SHA256:
4e5becd348e0f4466d0eac48cf10748cfce74d4cf90ca82ede40e55f6ba75a1e /
1c14a4008f952e649c88a355c741a9bca1c1c496771f25f31665b6e9b36cfedf /
47b06dfc2b542f8fe8a24a4cf19c9d782fb43d8a2ac1a8a6ca0b19da14693a6c.

The request tuple must be supplied by the trusted owner, and all buffers must remain disjoint, exclusively owned and stable. The same tuple may recur; this is not an incarnation or authentication authority. No concurrent state transaction, usercopy, socket, NIC, DMA, or full Linux acceptance is asserted. All 17 HOLD gates, 422 syscall obligations, prior failures, original budgets and production locks are unchanged. Independent CI for this candidate is pending.
