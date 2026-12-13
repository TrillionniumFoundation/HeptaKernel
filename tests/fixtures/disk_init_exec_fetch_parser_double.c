/* SPDX-License-Identifier: GPL-2.0-only
 * Test-only parser double. The real-parser campaign uses the retained HIA
 * parser object instead. No expected outcomes are part of the HIA caller.
 */
#include <stdint.h>
#include <stddef.h>
#include <string.h>

static uint64_t cfg[5], calls;
static unsigned char *context;
static unsigned char trace[256];

static uint64_t word(const unsigned char *p) {
    uint64_t value = 0;
    for (unsigned i = 0; i != 8; ++i) value |= (uint64_t)p[i] << (8*i);
    return value;
}

void fetch_double_configure(const uint64_t *values, unsigned char *work) {
    memcpy(cfg, values, sizeof cfg);
    context = work;
    calls = 0;
    memset(trace, 0, sizeof trace);
}

uint64_t fetch_double_calls(void) { return calls; }
const unsigned char *fetch_double_trace(void) { return trace; }

uint64_t native_disk_exec_parser(const unsigned char *disk, uint64_t disk_bytes,
    const unsigned char *request, uint64_t request_bytes,
    unsigned char *output, uint64_t output_bytes) {
    (void)disk;
    uint64_t index = calls++;
    if (index >= 2 || request_bytes != 41) return UINT64_MAX;
    unsigned char *entry = trace + index*128;
    uint64_t observations[10] = {word(request), disk_bytes, request_bytes,
        output_bytes, word(context+16), word(context+64), word(context+160),
        word(context+264), word(context+272), word(context+280)};
    memcpy(entry, observations, sizeof observations);
    memcpy(entry+80, request, 41);
    if (index == 0) {
        uint64_t reply[6] = {17, 0100644, cfg[1], 4096, 2, 1};
        uint64_t count = cfg[3] < output_bytes ? cfg[3] : output_bytes;
        if (count > sizeof reply) count = sizeof reply;
        memcpy(output, reply, count);
        return cfg[0];
    }
    uint64_t count = cfg[4] < output_bytes ? cfg[4] : output_bytes;
    for (uint64_t i = 0; i < count; ++i) output[i] = (unsigned char)(i*37+11);
    return cfg[2];
}
