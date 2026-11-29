# Native bounded RAM-file truncate lifecycle (experimental HOLD)

Parent #310 exact 8800b3168e6bebf85862466924deeee90e3ffa7f. Adds a separate
native HIA subject retaining the read/write/seek implementation and
24-byte state header; existing subjects and original tests are unchanged.
Operation 5 accepts an exact 24-byte request with an unsigned new size
in word three, bounded by the actual backing capacity (0..4096 bytes).
Malformed wire/state returns 2; stale generation returns 5; out-of-range
size returns 8; exhausted generation returns 6 on a change. An unchanged
size is a no-op even at maximum generation. Changing the size zeroes
the interval [min(old,new), max(old,new)) in actual native memory before
committing size and incremented generation. The file position remains
unchanged, including when past EOF; transfer count is zero. All bytes
outside that interval remain unchanged. The zeroing on shrink is an
explicit bounded RAM-object policy, not a physical-storage erasure promise.
Exclusive ownership, stable disjoint buffers and sequential state commit
remain preconditions; no concurrent or Linux ftruncate ABI/LSM claim.

Two independent local output directories, exact locked compiler rebuilt
from a clean pinned sparse checkout with B1/B2/B3 and two empty-PATH
rebuilds, each ran 56,051 native differential calls and eight independently
compiled semantic controls (stale, range, no-op, generation increment,
overflow, missing zero, extension zero, position). Reports and all
source/object/text hashes matched byte for byte. Protected buffers test
a full 4096-byte expansion and shrink across a hardware guard boundary;
mixed truncate -> extend -> seek -> read -> truncate -> sparse write
checks actual bytes and position without externally editing it.
Inherited seek and RAM-file campaigns also ran unchanged (113357/8 and
64201/6, respectively), and their primary objects match the original CI.
New CI must repeat all three campaigns twice and compare reports.

Source/object/text SHA-256:
78440516e445c8cf441640b46d0f78767d1537b29f3c230f1bf7e82472959f13 /
a6490d2ff9402ef3530529d8a9b42914d0323573608dda57d63f06f8e4632e5e /
475f1b48d38bc4d15a04806c210c21a2d7257c0e579373660619868920e1981c.
Compiler 87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54.
Full Linux 17 HOLD gates and 422 syscall obligations, both main locks,
production toolchain, 3s/5s/60s budgets, post-IRET stale and every original
failure remain unchanged.
