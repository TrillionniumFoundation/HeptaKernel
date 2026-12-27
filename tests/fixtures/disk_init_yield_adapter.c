/* SPDX-License-Identifier: GPL-2.0-only */
/* Host only. The guest links the actual HIA bridge and scheduler. */
#include <assert.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

typedef unsigned char byte;
static byte frame[160], window[4096], context[122880];
static uint64_t number;
static uint32_t status;
static int phase;

extern uint32_t native_disk_init_yield_adapter(
    byte *, size_t, byte *, size_t, byte *, size_t);

uint32_t native_disk_init_usercopy_frame(
    byte *f, size_t nf, byte *u, size_t nu, byte *c, size_t nc)
{
    uint64_t saved;
    assert(phase == 0);
    assert(f == frame && nf == sizeof frame);
    assert(u == window && nu == sizeof window);
    assert(c == context && nc == sizeof context);
    memcpy(&saved, f + 112, 8);
    assert(saved == number);
    saved = ~saved;
    memcpy(f + 112, &saved, 8);
    phase = 1;
    return status;
}

uint64_t native_disk_init_yield(byte *f, size_t nf, uint64_t nr, uint64_t code)
{
    uint64_t saved;
    assert(phase == 1 && f == frame && nf == sizeof frame);
    memcpy(&saved, f + 112, 8);
    assert(saved == ~number && nr == number && code == status);
    phase = 2;
    return UINT64_C(0xdeadbeef00000000) | (uint32_t)(nr ^ code);
}

int main(void)
{
    const uint64_t numbers[] = {0, 24, 60, 186, 231, UINT64_MAX, UINT64_C(0x123456789abcdef0)};
    const uint32_t codes[] = {0, 16, 22, UINT32_MAX, UINT32_C(0x81234567)};
    const size_t good[] = {sizeof frame, sizeof window, sizeof context};
    for (size_t i = 0; i < sizeof numbers / sizeof numbers[0]; ++i) {
        for (size_t j = 0; j < sizeof codes / sizeof codes[0]; ++j) {
            number = numbers[i];
            status = codes[j];
            phase = 0;
            memcpy(frame + 112, &number, 8);
            uint32_t answer = native_disk_init_yield_adapter(
                frame, good[0], window, good[1], context, good[2]);
            assert(phase == 2 && answer == (uint32_t)(number ^ status));
        }
    }
    for (int lane = 0; lane < 3; ++lane) {
        const size_t bad[] = {0, good[lane]-1, good[lane]+1, SIZE_MAX};
        for (int i = 0; i < 4; ++i) {
            size_t sizes[3] = {good[0], good[1], good[2]};
            sizes[lane] = bad[i];
            phase = 0;
            assert(native_disk_init_yield_adapter(
                NULL, sizes[0], NULL, sizes[1], NULL, sizes[2]) == 22);
            assert(phase == 0);
        }
    }
    puts("35 forward 12 length refusals");
}
