/* SPDX-License-Identifier: GPL-2.0-only */
/* Controlled arithmetic import only; this is not a SHA-256 implementation. */
#include <stdint.h>

#define SHA_DIGEST_MAX_MESSAGE 4096u
#define SHA_DIGEST_MAX_EVENTS 128u
#define SHA_DIGEST_ROOT_BYTES (SHA_DIGEST_MAX_MESSAGE + 32u + 352u)
#define SHA_DIGEST_REFUSAL UINT64_C(18446744073709551593)

struct sha_digest_event {
    uint64_t arguments[6];
    uint64_t result;
    uint64_t bad_shape;
    uint8_t before[SHA_DIGEST_ROOT_BYTES];
    uint8_t after[SHA_DIGEST_ROOT_BYTES];
};

volatile uint64_t sha_digest_config[4];
volatile uint64_t sha_digest_statuses[SHA_DIGEST_MAX_EVENTS];
volatile uint64_t sha_digest_stats[3];
volatile struct sha_digest_event sha_digest_events[SHA_DIGEST_MAX_EVENTS];

static void snapshot(volatile uint8_t *target)
{
    const volatile uint8_t *message = (const volatile uint8_t *)(uintptr_t)sha_digest_config[0];
    const volatile uint8_t *digest = (const volatile uint8_t *)(uintptr_t)sha_digest_config[2];
    const volatile uint8_t *scratch = (const volatile uint8_t *)(uintptr_t)sha_digest_config[3];
    uint64_t length = sha_digest_config[1];
    for (uint64_t i = 0; i < length; ++i)
        target[i] = message[i];
    for (uint64_t i = 0; i < 32; ++i)
        target[length + i] = digest[i];
    for (uint64_t i = 0; i < 352; ++i)
        target[length + 32 + i] = scratch[i];
}

uint64_t native_sha256_compress(const uint8_t *block, uint64_t block_bytes,
    uint8_t *state, uint64_t state_bytes, uint8_t *schedule, uint64_t schedule_bytes)
{
    uint64_t index = sha_digest_stats[0]++;
    if (index >= SHA_DIGEST_MAX_EVENTS || sha_digest_config[1] > SHA_DIGEST_MAX_MESSAGE) {
        sha_digest_stats[1]++;
        return SHA_DIGEST_REFUSAL;
    }
    volatile struct sha_digest_event *event = &sha_digest_events[index];
    event->arguments[0] = (uint64_t)(uintptr_t)block;
    event->arguments[1] = block_bytes;
    event->arguments[2] = (uint64_t)(uintptr_t)state;
    event->arguments[3] = state_bytes;
    event->arguments[4] = (uint64_t)(uintptr_t)schedule;
    event->arguments[5] = schedule_bytes;
    snapshot(event->before);
    uint64_t root = sha_digest_config[3];
    if ((uint64_t)(uintptr_t)block != root || block_bytes != 64 ||
        (uint64_t)(uintptr_t)state != root + 64 || state_bytes != 32 ||
        (uint64_t)(uintptr_t)schedule != root + 96 || schedule_bytes != 256) {
        event->bad_shape = 1;
        event->result = SHA_DIGEST_REFUSAL;
        sha_digest_stats[2]++;
        snapshot(event->after);
        return SHA_DIGEST_REFUSAL;
    }
    for (uint64_t i = 0; i < 32; ++i)
        state[i] = (uint8_t)(state[i] ^ block[(7 * i + index) % 64] ^ (0x35 + index + i));
    for (uint64_t i = 0; i < 256; ++i)
        schedule[i] = (uint8_t)(block[i % 64] + i + 3 * index + 0x67);
    event->result = sha_digest_statuses[index];
    snapshot(event->after);
    return event->result;
}
