// SPDX-License-Identifier: GPL-2.0-only
// Record publication attempts and return synthetic full-width provider statuses.
#include <stdint.h>

uint64_t publication_result;
uint64_t publication_trace[5];

uint64_t native_disk_init_exit_publish(const void *process, uint64_t bytes,
                                       void *runtime, uint64_t length)
{
    publication_trace[0]++;
    publication_trace[1] = (uintptr_t)process;
    publication_trace[2] = bytes;
    publication_trace[3] = (uintptr_t)runtime;
    publication_trace[4] = length;
    return publication_result;
}
