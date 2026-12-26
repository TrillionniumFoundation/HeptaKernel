/* SPDX-License-Identifier: GPL-2.0-only */
/* Host-only probes. The HIA page coordinator runs, its hardware terminal does not. */
#include <stdint.h>
#include <stddef.h>

uint64_t image_trace[19];
uint64_t image_results[3];

uint64_t native_disk_init_exec_result(const unsigned char *disk, size_t a,
                                      unsigned char *early, size_t b,
                                      unsigned char *late, size_t c)
{
    image_trace[0]++;
    image_trace[1] = (uintptr_t)disk;
    image_trace[2] = a;
    image_trace[3] = (uintptr_t)early;
    image_trace[4] = b;
    image_trace[5] = (uintptr_t)late;
    image_trace[6] = c;
    if (a != 4194304 || b != 83120 || c != 66792)
        return (uint64_t)-22;
    return image_results[0];
}

uint64_t native_disk_init_pages_start(unsigned char *early, size_t a,
                                      unsigned char *late, size_t b,
                                      unsigned char *pages, size_t c)
{
    image_trace[7]++;
    image_trace[8] = (uintptr_t)early;
    image_trace[9] = a;
    image_trace[10] = (uintptr_t)late;
    image_trace[11] = b;
    image_trace[12] = (uintptr_t)pages;
    image_trace[13] = c;
    return image_results[1];
}

uint64_t native_disk_init_loader_views(unsigned char *early, size_t a,
                                       unsigned char *late, size_t b)
{
    image_trace[14]++;
    image_trace[15] = (uintptr_t)early;
    image_trace[16] = a;
    image_trace[17] = (uintptr_t)late;
    image_trace[18] = b;
    return image_results[2];
}
