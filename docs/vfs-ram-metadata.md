# Bounded RAM-file metadata observation (experimental HOLD)

Operation 9 is a read-only, exact-generation observation of a single
caller-owned bounded file. The request is exactly 24 little-endian bytes
(op=9, expected generation, reserved=0). The original state header contains
generation, logical size and saved cursor; the actual backing extent determines
capacity. A successful reply is 40 bytes (status=0, size, cursor, generation,
capacity). Invalid state/wire returns 2; stale generation returns 5.
The original reply header is 32 bytes on rejection. A successful observation
with fewer than 40 reply bytes returns 1 without a write. Maximum generation
does not prohibit observation. No payload or metadata is modified.

The test uses the original locked compiler, inherited native pwrite campaign,
full byte comparisons, read-only state and request pages, reply guard pages,
and eight independently compiled negative controls. It additionally observes
metadata between actual native positional writes and rejects stale observations.

This does not implement Linux stat/fstat ABI, persistent storage, descriptors,
or concurrent snapshot consistency. A read-side snapshot still requires
exclusive ownership (or a separately proved synchronization protocol) and
disjoint buffers. Do not count this as an implemented syscall. All 17 HOLD
gates, 422 syscall obligations, historical failures, original time budgets,
and production toolchain lock remain unchanged. Native qualification pending
until exact-head independent reports are verified.
