# Compact physical memory manager for disk-init

Add `--compact-pmm` alongside `--compact12-compiler` in a build using
the compact memory-start and first-claim profiles. It selects all three
PMM objects together. Without the flag the archived PMM remains selected.

```sh
python3 -I -S -B tests/test_disk_init_compact_pmm.py \
  --compact12-compiler "$COMPACT12"
```

The build first reproduces the archived coordinator, discovery and page
objects from their HIA sources. It changes the layout profile, preserving
the public ABI, and checks the private and export frames against both
compilations. The ordinary eight-object admission includes the three new
hashes in slots 2, 4 and 5. The full guest uses slots 053 through 055.
Verification relocates both coordinator calls and compares the resulting
machine code to both guest images.

## Stack usage

| Reachable path | Previous bytes | Compact bytes |
| --- | ---: | ---: |
| PMM initialization | 15544 | 12136 |
| Memory discovery | 9944 | 8056 |
| Page operations | 10584 | 8696 |
| Initial user claim | 15496 | 13608 |
| Whole boot with ownership spans | 20080 | 18992 |

The boot bound including reserves is 61,072 bytes of 65,536. The longest
boot path now goes through the ext2 importer. The halt, callback and
syscall bounds are unchanged.

## Verification

Host model comparisons passed 222 publication attempts, 2,543 allocator
operations after publication, 2,861 discovery cases with 1,246 follow-on
operations, 7,741 page-management cases and 676 guard cases.

PC and Q35 passed 20 fresh boots, 1,322 replayed CPU boundaries and
8,297 rejection checks. The trace checks both discovery calls and the
first free-page query. For a successful claim it also checks a query,
six allocations and a closing query. With insufficient memory the claim
returns before those eight calls. The request extents are specific to
these two firmware maps. The previous image passed 940 replay boundaries
and 7,836 rejection checks. Full Linux acceptance remains on hold.
