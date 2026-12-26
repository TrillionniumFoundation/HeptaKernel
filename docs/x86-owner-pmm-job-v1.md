# Work-page allocation after owner retirement

The [lease transition guest](x86-owner-lease-transition-v1.md) can run
two fresh HIA jobs after timer retirement. This guest links the original
HIA multi-arena allocator and supplies each job with a temporary 4 KiB
page. All owner stacks remain permanently allocated.

## Memory and call sequence

The original 66,280-byte BSS remains at its fixed relative offsets. The
linker reserves a 248-byte aligned control record and a page-aligned 8 KiB
pool in the same writable load segment. The new BSS size is 77,824 bytes.
The first page is reserved and the second can be allocated. The allocator
receives its usual 32-byte request, 24-byte reply and 105-byte metadata
view. Seven trailing padding bytes allow aligned access to the bitmap.

1. HIA validates the first job and initializes the pool metadata with one
   available page. On job two it checks the previous free state and clears
   the old response addresses.
2. The unchanged `src/pmm_multi_arena.hepta` allocates a page. The HIA copy
   gate checks its reply, bitmap, available count, lease, progress, exact
   frame address and every word of the destination page.
3. The job copies its last 160-byte hardware frame, progress and token
   into the allocated page. The next gate consumes the copied RIP,
   compares and clears the frame word by word and clears both tags.
   It then requires the entire page to be zero before it publishes a
   five-word record containing the token, counter, page, RIP and source.
4. The original allocator receives a release request for that work page.
   HIA checks the reply and free metadata. No guest access to the released
   page occurs until successful allocation in the next job. The ordinary
   off-stack owner release still follows each job.

The allocation and release requests reside in the immutable image. The
PMM never receives either task stack as a release target. A late failure
can leave a partially cleared page. The guest quarantines it and never
tries to free it on that path. All calls assume stable, mapped normal RAM
and one cooperating CPU. This fixture uses a linker-owned pool with a
preseeded arena. Boot-map discovery, reclaiming task stacks, asynchronous
exceptions and the default disk-init runtime are outside its scope.

## Verification

Use both locked compilers, the kernel-tlb profile and the core v8 profile.
The latter's SHA-256 is
`87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54`.
Give each new build a fresh output folder.

~~~sh
python3 tests/test_x86_owner_pmm_job.py \
  --compiler "$HIA_COMPILER" --core "$CORE_COMPILER" --output build/pmm-host
python3 tests/test_x86_owner_pmm_job_qemu.py \
  --compiler "$HIA_COMPILER" --core "$CORE_COMPILER" --qemu "$QEMU" --output build/pmm-irq
python3 tests/test_x86_owner_pmm_job_qemu.py \
  --verify --qemu "$QEMU" --output build/pmm-irq
python3 tests/test_x86_owner_pmm_job_controls.py --output build/pmm-irq
python3 tests/test_x86_owner_composed_stack.py build/pmm-irq
~~~

The host test compared all 77,824 bytes at each step on guarded memory.
The two jobs completed 12 accepted operations. The 669 refusals include
allocation exhaustion, attempts to release the reserved page, duplicate
releases, stale tokens, dirty pages and 40 deliberate partial scrubs.

The guest ELF32 SHA-256 was
`a8c68775e4373c7a4662882fc8309762ad82a1f1909eed6e8b6c490efb3793b7`.
The reader binds both ELF images and all 11 native providers. It verifies
the job register arguments and results, physical metadata, both retained
frame records and all 8,192 bytes of the final pool. The
[stack checker](x86-owner-composed-stack.md) binds both allocator call
sites to job stacks and measures 10,704 bytes including the retained frame.

| Board | IRQs | Fresh jobs | Allocations | Releases | Unique work pages |
| --- | ---: | ---: | ---: | ---: | ---: |
| PC | 9 | 2 | 2 | 2 | 1 |
| Q35 | 9 | 2 | 2 | 2 | 1 |

Both saved replays passed. The evidence controls rejected 71 altered
copies per board. Earlier PC and Q35 attempts refused the unchanged PIT
ratio check before any owner IRQ. Another PC trace reported an unexecuted
translation block before the final lease call. The reader now binds a
stopped block to its marker, address, symbol, immediate retry, matching
header and full architectural CPU dump. It credits only the actual retry.
Controls check the valid case and reject altered states and markers.
