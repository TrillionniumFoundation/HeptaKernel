/* SPDX-License-Identifier: GPL-2.0-only
 * Controlled ABI providers, never substitutes for the original native graph. */
#include <stdint.h>
#include <string.h>

uint64_t import_start_observed[12];
static uint64_t prepared_status, imported_status, mutation;

void import_start_configure(uint64_t prepared, uint64_t imported, uint64_t marker)
{
    prepared_status = prepared;
    imported_status = imported;
    mutation = marker;
    memset(import_start_observed, 0, sizeof(import_start_observed));
}

uint64_t native_disk_init_import_prepare(unsigned char *runtime, uint64_t bytes)
{
    import_start_observed[0]++;
    import_start_observed[1] = (uintptr_t)runtime;
    import_start_observed[2] = bytes;
    import_start_observed[3] = prepared_status;
    if (bytes == 512) runtime[511] ^= (unsigned char)mutation;
    return prepared_status;
}

uint64_t ext2_vfs_import(const unsigned char *disk, uint64_t disk_bytes,
                         const unsigned char *request, uint64_t request_bytes,
                         unsigned char *state, uint64_t state_bytes)
{
    import_start_observed[4]++;
    import_start_observed[5] = (uintptr_t)disk;
    import_start_observed[6] = disk_bytes;
    import_start_observed[7] = (uintptr_t)request;
    import_start_observed[8] = request_bytes;
    import_start_observed[9] = (uintptr_t)state;
    import_start_observed[10] = state_bytes;
    import_start_observed[11] = imported_status;
    if (state_bytes == 9024) state[9023] ^= (unsigned char)(mutation >> 8);
    return imported_status;
}
