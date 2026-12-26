// SPDX-License-Identifier: GPL-2.0-only
// Position-independent process with isolated scratch pages at the guest roots.
#define _GNU_SOURCE
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#define PAGE 4096
#define FRAME 0x440f30ULL
#define STACK 0x43d000ULL
#define TOP 0x441000ULL
#define RECORD 0x4c10d0ULL
#define RUNTIME 0x400070ULL
#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

extern uint64_t f0(uint64_t, uint64_t, uint64_t);
extern uint64_t native_disk_init_fault_publish(const void *, uint64_t, void *, uint64_t, void *, uint64_t);

static const uintptr_t pages[] = {FRAME & -PAGE, RECORD & -PAGE, RUNTIME & -PAGE};
static unsigned char before[3][PAGE], after[3][PAGE];

static void reset(void)
{
    for (size_t i = 0; i < COUNT(pages); ++i)
        memcpy((void *)pages[i], before[i], PAGE);
}

static void check(const unsigned char expected[3][PAGE])
{
    for (size_t i = 0; i < COUNT(pages); ++i)
        assert(memcmp((void *)pages[i], expected[i], PAGE) == 0);
}

int main(int argc, char **argv)
{
    assert(argc == 5);
    uint64_t words[4];
    for (size_t i = 0; i < COUNT(words); ++i)
        words[i] = strtoull(argv[i + 1], NULL, 10);
    for (size_t i = 0; i < COUNT(pages); ++i) {
        void *p = (void *)pages[i];
        assert(mmap(p, PAGE, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0) == p);
        memset(before[i], 0xa5 + i, PAGE);
    }
    unsigned refused = 0, published = 0;
    reset();
    for (size_t i = 0; i < 3; ++i) {
        for (size_t bit = 0; bit < 64; ++bit) {
            uint64_t values[] = {FRAME, STACK, TOP};
            values[i] ^= UINT64_C(1) << bit;
            assert(f0(values[0], values[1], values[2]) == UINT64_MAX - 21);
            check(before);
            ++refused;
        }
    }
    const uint64_t vectors[] = {0, 1, 6, 14, 31, 255, UINT64_C(1) << 32, UINT64_MAX};
    const uint64_t errors[] = {0, 1, UINT32_MAX, UINT64_C(1) << 32, UINT64_C(1) << 63, UINT64_MAX};
    for (size_t i = 0; i < COUNT(vectors); ++i) {
        for (size_t j = 0; j < COUNT(errors); ++j) {
            unsigned char frame[176];
            for (size_t k = 0; k < sizeof(frame); ++k)
                frame[k] = (unsigned char)k;
            memcpy(frame + 120, &vectors[i], 8);
            memcpy(frame + 128, &errors[j], 8);
            reset();
            memcpy((void *)(FRAME + 32), frame, sizeof(frame));
            uint64_t diagnostic = f0(FRAME, STACK, TOP);
            for (size_t k = 0; k < COUNT(pages); ++k)
                memcpy(after[k], (const void *)pages[k], PAGE);
            reset();
            memcpy((void *)FRAME, words, sizeof(words));
            memcpy((void *)(FRAME + 32), frame, sizeof(frame));
            uint64_t expected = native_disk_init_fault_publish(
                    (void *)FRAME, 208, (void *)RECORD, 256, (void *)RUNTIME, 512);
            assert(diagnostic == expected && expected == ((vectors[i] << 32) | errors[j]));
            check(after);
            ++published;
        }
    }
    for (size_t i = 0; i < COUNT(pages); ++i)
        assert(munmap((void *)pages[i], PAGE) == 0);
    printf("%u %u\n", refused, published);
    return 0;
}
