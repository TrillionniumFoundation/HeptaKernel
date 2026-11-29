# Bounded RAM-file positional write (experimental HOLD)

This unit extends the exact positional-read candidate #313. Operation 8
accepts four little-endian u64 words (operation, expected generation, count,
nonnegative signed-64-bit offset), then exactly count payload bytes. Counts
above 4096 or malformed wire/state return 2, invalid offset returns 8, stale
generation returns 5. Positive writes at or beyond capacity return 7;
otherwise the actual transfer is min(count, capacity-offset). Exhausted
generation returns 6 before any write. Zero count preserves the whole state,
including cursor and generation, even at maximum generation or beyond EOF.
Short reply (<32 bytes) does not write anything.

The HIA path zero-fills any gap from old EOF to write offset, copies exactly
the admitted payload, preserves all other backing bytes, sets logical size to
max(old size, offset+amount), advances generation once, and preserves the
saved cursor. The inherited commit writes the state header and response.
No host shim performs the transfer. Disjoint buffers and exclusive owner
remain caller requirements. This is not a concurrent atomic write, live
Linux VFS, a Linux pwrite syscall, or persistent storage.

Two local runs with original locked native compiler each passed 320141
full-byte calls, including inherited campaigns, deterministic mixed operation
and replay cases, guard-page boundary with a read-only 4128-byte request,
short write of 4095 bytes, zero gap, and stale replay. Eight independently
compiled mutation controls distinguish stale, offset, sign, wire, gap,
cursor, generation and overflow. The initial 320138-call report is retained
separately; final reports are identical. Independent CI required. Native
source/object/text SHA256:
679df623a78a213913a4d248fe994cc83daa2961ff2db42862224343dfda2f7b /
e872462e376cdeb246e1b576fdc533b11950ce444aa9b8d4f94f9fcc089b44a9 /
8ec560f3a30061ada5be45e184e52b3e080423a9f3e7cfd85378acb8b300c8b5.

Full 17 HOLD gates, all 422 syscall obligations, historical failures,
production toolchain lock, and original 3s/5s/60s budgets remain unchanged.
