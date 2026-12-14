/* SPDX-License-Identifier: GPL-2.0-only */
/* Host import-boundary observer; never linked into the HIA runtime image. */
#include <stdint.h>
#include <stddef.h>

static const uint8_t *expected_disk;
static const uint8_t *expected_request;
static uint8_t *expected_startup;
static uint64_t returned_status;
static uint64_t observed[20];

static uint64_t read_word(const uint8_t *p) {
    uint64_t value = 0;
    for (unsigned i = 0; i < 8; ++i) value |= (uint64_t)p[i] << (i * 8);
    return value;
}

void configure(const void *disk, const void *request, void *startup, uint64_t status) {
    expected_disk = disk;
    expected_request = request;
    expected_startup = startup;
    returned_status = status;
    for (unsigned i = 0; i < 20; ++i) observed[i] = 0;
}

const uint64_t *observations(void) { return observed; }

uint64_t ext2_vfs_import(const uint8_t *disk, uint64_t disk_bytes,
                        const uint8_t *request, uint64_t request_bytes,
                        uint8_t *state, uint64_t state_bytes) {
    ++observed[0];
    observed[1] = disk != expected_disk || request != expected_request ||
                  state != expected_startup + 74096 || disk_bytes != 4194304 ||
                  request_bytes != 107 || state_bytes != 9024;
    observed[2] = (uintptr_t)disk;
    observed[3] = disk_bytes;
    observed[4] = (uintptr_t)request;
    observed[5] = request_bytes;
    observed[6] = (uintptr_t)state;
    observed[7] = state_bytes;
    observed[8] = read_word(expected_startup + 16);
    observed[9] = read_word(expected_startup + 56);
    observed[10] = read_word(expected_startup + 24);
    observed[17] = returned_status;
    if (!observed[1]) {
        observed[11] = read_word(disk);
        observed[12] = read_word(disk + disk_bytes - 8);
        observed[13] = read_word(request);
        observed[14] = read_word(request + request_bytes - 8);
        observed[15] = read_word(state);
        observed[16] = read_word(state + state_bytes - 8);
        state[0] = 0xa1;
        state[4000] = 0xb2;
        state[9023] = 0xc3;
    }
    return returned_status;
}
