/* SPDX-License-Identifier: GPL-2.0-only */
/* Host-only import observer; no filesystem implementation or guest authority. */
#include <stddef.h>
#include <stdint.h>

static unsigned char *startup_root;
static const unsigned char *image_root;
static const unsigned char *request_root;
static uint64_t selected_status;
static uint64_t selected_payload;
static uint64_t previous_phase;
static uint64_t previous_count;
static uint64_t observed[22];

static uint64_t read_word(const unsigned char *p)
{
    uint64_t value = 0;
    for (unsigned int i = 0; i != 8; ++i)
        value |= (uint64_t)p[i] << (i * 8);
    return value;
}

static void write_word(unsigned char *p, uint64_t value)
{
    for (unsigned int i = 0; i != 8; ++i)
        p[i] = (unsigned char)(value >> (i * 8));
}

void configure(const unsigned char *image, const unsigned char *request,
               unsigned char *startup, uint64_t status, uint64_t payload)
{
    image_root = image;
    request_root = request;
    startup_root = startup;
    selected_status = status;
    selected_payload = payload;
    previous_phase = read_word(startup + 48);
    previous_count = read_word(startup + 88);
    for (unsigned int i = 0; i != 22; ++i)
        observed[i] = 0;
}

const uint64_t *observations(void)
{
    return observed;
}

uint64_t ext2_vfs_import(const unsigned char *image, size_t image_bytes,
                        const unsigned char *request, size_t request_bytes,
                        unsigned char *state, size_t state_bytes)
{
    const uint64_t bad = (image != image_root) |
                        (request != request_root) |
                        (state != startup_root + 74128) |
                        (image_bytes != 4194304) |
                        (request_bytes != 107) |
                        (state_bytes != 9024);
    observed[0] += 1;
    observed[1] |= bad;
    observed[2] = read_word(startup_root + 48);
    observed[3] = read_word(startup_root + 88);
    observed[4] = image_bytes;
    observed[5] = request_bytes;
    observed[6] = state_bytes;
    observed[7] = (uint64_t)(uintptr_t)image;
    observed[8] = (uint64_t)(uintptr_t)request;
    observed[9] = (uint64_t)(uintptr_t)startup_root;
    observed[10] = (uint64_t)(uintptr_t)state;
    observed[11] = selected_status;
    observed[19] = read_word(startup_root + 96);
    observed[20] = previous_phase;
    observed[21] = previous_count;
    /* Reject wrong borrowed pointers or lengths before reading their contents. */
    if (bad)
        return UINT64_C(0xdeadbeefcafef00d);
    observed[12] = read_word(image);
    observed[13] = read_word(image + 4194304 - 8);
    observed[14] = read_word(request);
    observed[15] = read_word(request + 107 - 8);
    observed[16] = read_word(state);
    observed[17] = read_word(state + 128);
    observed[18] = read_word(state + 9024 - 8);
    write_word(state, selected_payload);
    write_word(state + 128, UINT64_MAX ^ selected_status);
    write_word(state + 9024 - 8, selected_payload + selected_status);
    return selected_status;
}
