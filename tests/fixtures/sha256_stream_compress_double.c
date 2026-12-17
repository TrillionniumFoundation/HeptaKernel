/* SPDX-License-Identifier: GPL-2.0-only */
/* Test-only observer. It is never part of an admitted production HIA graph. */
#include <stdint.h>
#include <stddef.h>

#define STREAM_EVENTS 128
#define STREAM_CONTEXT 384

struct stream_event {
    uint64_t arguments[6];
    uint64_t result;
    uint64_t bad_shape;
    uint8_t before[STREAM_CONTEXT];
    uint8_t after[STREAM_CONTEXT];
    uint8_t digest_before[32];
    uint8_t digest_after[32];
};

uint64_t sha_stream_config[2];
uint64_t sha_stream_statuses[STREAM_EVENTS];
uint64_t sha_stream_stats[3];
struct stream_event sha_stream_events[STREAM_EVENTS];

uint64_t native_sha256_compress(const uint8_t *block, uint64_t block_size,
                               uint8_t *state, uint64_t state_size,
                               uint8_t *workspace, uint64_t workspace_size)
{
    uint64_t index = sha_stream_stats[0]++;
    if (index >= STREAM_EVENTS) {
        sha_stream_stats[1]++;
        return UINT64_MAX;
    }
    struct stream_event *event = &sha_stream_events[index];
    uint8_t *context = (uint8_t *)(uintptr_t)sha_stream_config[0];
    uint8_t *digest = (uint8_t *)(uintptr_t)sha_stream_config[1];
    event->arguments[0] = (uintptr_t)block;
    event->arguments[1] = block_size;
    event->arguments[2] = (uintptr_t)state;
    event->arguments[3] = state_size;
    event->arguments[4] = (uintptr_t)workspace;
    event->arguments[5] = workspace_size;
    for (size_t at = 0; at < STREAM_CONTEXT; ++at)
        event->before[at] = context[at];
    for (size_t at = 0; at < 32; ++at)
        event->digest_before[at] = digest ? digest[at] : 0;
    if (block != context || state != context + 64 || workspace != context + 96 ||
        block_size != 64 || state_size != 32 || workspace_size != 256) {
        event->bad_shape = 1;
        sha_stream_stats[2]++;
        event->result = UINT64_MAX - 21;
    } else {
        for (size_t at = 0; at < 32; ++at)
            state[at] ^= (uint8_t)(block[(7 * at + index) % 64] ^ (0x35 + index + at));
        for (size_t at = 0; at < 256; ++at)
            workspace[at] = (uint8_t)(block[at % 64] + at + 3 * index + 0x67);
        event->result = sha_stream_statuses[index];
    }
    for (size_t at = 0; at < STREAM_CONTEXT; ++at)
        event->after[at] = context[at];
    for (size_t at = 0; at < 32; ++at)
        event->digest_after[at] = digest ? digest[at] : 0;
    return event->result;
}
