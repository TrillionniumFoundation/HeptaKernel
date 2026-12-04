# Native bounded RAM-file keep-size zero range

Operation 10 uses exactly 32 little-endian request bytes: operation, expected generation, byte count (0..4096), unsigned encoding of a nonnegative signed-64 offset. The original 24-byte state header is generation, logical size, saved cursor; capacity is the remaining state length, at most 4096 bytes. Buffers must be disjoint and exclusively owned.

After wire, state, offset and exact-generation validation, the actual byte count is min(count,max(0,size-offset)). Zero count is an immutable no-op even at maximum generation. A positive count requires generation headroom, zeros exactly that existing range, preserves size and cursor, then publishes generation+1 and the original four-word success reply. Stale, invalid and exhausted requests leave all state unchanged. No extension, hole allocation, block-device discard or Linux fallocate syscall is credited.

Parent #315 exact 667c9c98a009178087280e172359142b6cd575de: original push/PR zips 15333275746 / 15332956631 separately downloaded; SHA256 ddea65b54af8a3b9f96731e9a9fc73501b9c44498cb180fdb378e36ff9754a6a / 319eb01a1f3b749daec3474d80bfefee8adb6b5d067b7cbfdcd613f6f0760c05, CRC valid; extracted report trees identical excluding distinct commit and bootstrap reports. All 380 parent blobs checked against Git tree.

Two isolated desktop campaigns using unchanged locked native compiler each passed 399553 native calls (347478 inherited, 52075 new) and 9 separately compiled mutation controls. Full buffer/canary comparisons, stale replay and metadata observation, exact end-of-page clipping and read-only no-op included. Independent CI required; no local result substitutes for that gate.

Native source/object/text SHA256: ee0de6e72c8ac64749b76c26d2a7f6f3e7e8eab99121b5b991b9e4e8066f178f / 73a820462e6ef2768349aa6c416c57959fae5e4c5a368aec8b9da2fbf2014d8a / cfdf6bb556faa3d01cd9f7e9bf5d2ec836d6fa91c8b7327572b2dd16816d84a6.

Full Linux acceptance remains HOLD: all 17 gates, all 422 syscall rows, production locks, original budgets and historical failures unchanged.
