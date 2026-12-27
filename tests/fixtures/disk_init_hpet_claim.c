/* SPDX-License-Identifier: GPL-2.0-only */
#define main poll_trials
#include "disk_init_poll_hpet.c"
#undef main

WORDS(test_flush, 1);

int main(void)
{
    void *page = (void *)(uintptr_t)0xfed00000;
    void *mapped = mmap(page, 4096, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    assert(mapped == page);
    device = mapped;
    for (int cause = 0; cause < 9; ++cause) {
        initialize(1, 35);
        test_flush[0] = 0;
        switch (cause) {
        case 0: device[0] = 0; break;
        case 1: device[1] = 10000001; break;
        case 2: device[4] = 1; break;
        case 3: set_count(UINT64_MAX-10); break;
        case 4: set_count(UINT64_MAX-50000); break;
        case 5: test_pdpt[3] = 17; break;
        case 6: test_pd[502] = 19; break;
        case 7: test_pt[256] = 21; break;
        case 8: wait_clock[4] = 7; break;
        }
        refuse(0, 0);
        assert(test_flush[0] == (cause < 5 ? 0xfed00000 : 0));
        assert(device[4] == (cause == 2));
        assert(test_pdpt[3] == (cause == 5 ? 17u : 0u));
        assert(test_pd[502] == (cause == 6 ? 19u : 0u));
        assert(test_pt[256] == (cause == 7 ? 21u : 0u));
        /* Resolve the obstacle and retry without resetting the caller. */
        device[0] = 8192;
        device[1] = 10000000;
        device[4] = 0;
        set_count(345);
        if (cause == 5) test_pdpt[3] = 0;
        if (cause == 6) test_pd[502] = 0;
        if (cause == 7) test_pt[256] = 0;
        if (cause == 8) wait_clock[4] = 0;
        assert(request() == 0 && wait_clock[4] == 345 && wait_clock[1] == 100345);
        assert(test_pdpt[3] == 0x4d3003 && test_pd[502] == 0x4d4003);
        assert(test_pt[256] == UINT64_C(0x80000000fed0001b));
    }
    assert(munmap(mapped, 4096) == 0);
    assert(refusals == 9);
    puts("9 clean retries");
    refusals = 0;
    return poll_trials();
}
