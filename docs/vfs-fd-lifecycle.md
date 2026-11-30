# Native serialized descriptor lifecycle (HOLD)

Parent: a4617827651a8b8a1bb0b8507639e68ac9dd63c2 (#347).
This is a separate HIA subject; the existing route and all inherited files are unchanged.

Request: five little-endian u64 words (fd, expected generation, operation, object ID, mode).
Operation 0 installs a nonzero object and mode 1..3 into a closed slot. Operation 1 closes an active slot and requires zero object/mode request words. Both advance the generation exactly once. The selected slot is validated before mutation; stale/out-of-range/closed returns EBADF, busy installation EBUSY, generation exhaustion EOVERFLOW, malformed wire/slot status 2. Short reply returns status 1 without writing. Reply retains the existing route layout: status, signed errno, object ID, generation, mode. The table consists of up to 64 32-byte slots; the last word of each slot is reserved zero. At generation exhaustion the transition is refused without wrapping.

The caller must supply exclusive serialized access and disjoint valid request/reply/table extents. The three field writes are not atomic; no claim of concurrent descriptor authority, file reference counting, Linux open/close syscall implementation, or guest FD integration is made.

Two local persistent-table native runs each checked 26,064 calls across eight seeds and 4,096 randomized transitions, including live Linux same-number FD reuse and permissions. All other table bytes, request and reply guards were verified after each call. Four separately compiled mutations detected through actual native response/state differences (stale check, increment, overflow guard, object write). Original route object unchanged. Local report SHA256 52bc3b2e5d38a68960a056a0315718d1bd147f26360060ca51cc8888af7cc903.
Initial native compile rejections retained locally (extra export/SSA and discarded nonvoid calls); final compiled subject and two reports are byte-identical. The independent hosted workflow must pass before qualification.
All 17 Linux gates and 422 syscall obligations remain HOLD.
