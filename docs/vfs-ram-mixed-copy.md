# Persistent mixed file copy (HOLD)

Stacked on #322 exact 15e35c2c04ad048aecffccea62cb9835b93f716d. No production HIA source or inherited test changes. Actual Linux copy_file_range and fallocate64 without fallback, persistent native state and independent file bytes, size and cursor after each operation; stale replay after mutation and read-only metadata/full payload checks. Host count is clipped to model capacity; native no-space is separate. Effective overlap checked against Linux EINVAL.

Two byte-identical local reports: 16,000 mixed requests, 53,536 native calls each; 1,391 copy requests. All 24 separately compiled mutations detected (17 inherited, 7 copy). Source/object/text and locked compiler identical to #322. Copy categories: {'copy_capacity_short': 128, 'copy_eof': 343, 'copy_eof_short': 124, 'copy_extend': 26, 'copy_gap': 23, 'copy_inside': 150, 'copy_no_space': 239, 'copy_overlap': 139, 'copy_zero': 219}.

Original #322 wire and exhaustion controls remain intact. No guest syscall dispatch, general multi-file authority, extents, durability, SMP or full VFS claim. All 17 gates/422 syscall obligations, historical failures, original budgets, production lock and both mains unchanged. Independent CI pending.
