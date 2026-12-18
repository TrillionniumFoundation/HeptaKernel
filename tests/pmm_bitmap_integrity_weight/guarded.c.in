/* SPDX-License-Identifier: GPL-2.0-only
 * The complete original 608-state driver is included unchanged; only its C entry
 * name is remapped locally so the packed-capacity phase follows its exact run. */
#define main pbfi_saved_608_main
#include "original-pmm-608.c"
#undef main

extern uint32_t native_linux_bitmap_weight_packed(const void *, uint64_t, uint32_t);
extern uint32_t __bitmap_weight(const void *, uint64_t, uint32_t);

enum { PWW_CASES = 1414, PWW_MAX_FIXTURE = 1048576, PWW_MAX_WORD_EXTENT = 8200 };

static uint32_t pww_bits(const unsigned char *data, uint32_t begin, uint32_t end) {
    uint32_t result = 0;
    for (uint32_t bit = begin; bit < end; ++bit)
        result += (data[bit / 8] >> (bit % 8)) & 1u;
    return result;
}
static void pww_packed_phase(const char *name) {
    FILE *file = fopen(name, "rb");
    pbfi_need(file != NULL, "packed fixture open");
    unsigned char *fixture = malloc(PWW_MAX_FIXTURE + 1u);
    pbfi_need(fixture != NULL, "packed fixture allocation");
    size_t bytes = fread(fixture, 1, PWW_MAX_FIXTURE + 1u, file);
    pbfi_need(!ferror(file) && feof(file) && bytes <= PWW_MAX_FIXTURE, "complete packed fixture");
    pbfi_need(fclose(file) == 0, "packed fixture close");
    pbfi_need(bytes >= 16 && memcmp(fixture, "BWGT01\0\0", 8) == 0 &&
              pbfi_u32(fixture + 8) == PWW_CASES &&
              pbfi_u32(fixture + 12) == PWW_MAX_WORD_EXTENT, "fixed packed fixture header");
    pbfi_need(sysconf(_SC_PAGESIZE) == 4096, "packed guard page");
    const size_t page = 4096;
    size_t at = 16;
    uint64_t packed_entries = 0, prefix_entries = 0;
    puts("PACKED_WEIGHT_EXACT_CAPACITY_V1");
    pbfi_need(fflush(stdout) == 0, "packed header flush");
    for (uint32_t index = 0; index < PWW_CASES; ++index) {
        pbfi_need(at <= bytes && bytes - at >= 16, "packed row header");
        uint32_t row = pbfi_u32(fixture + at), nbits = pbfi_u32(fixture + at + 4);
        uint32_t extent = pbfi_u32(fixture + at + 8), expected = pbfi_u32(fixture + at + 12);
        at += 16;
        pbfi_need(row == index && nbits <= 65537 &&
                  extent == 8u * ((nbits + 63u) / 64u) &&
                  extent <= PWW_MAX_WORD_EXTENT && expected <= nbits,
                  "bounded word fixture row");
        pbfi_need(at <= bytes && extent <= bytes - at, "complete packed row payload");
        const unsigned char *data = fixture + at;
        at += extent;
        uint32_t packed_bytes = (nbits + 7u) / 8u;
        uint32_t prefix_bits = (nbits / 64u) * 64u;
        uint32_t oracle = pww_bits(data, 0, nbits);
        uint32_t prefix = pww_bits(data, 0, prefix_bits);
        uint32_t tail = pww_bits(data, prefix_bits, nbits);
        pbfi_need(packed_bytes <= extent && oracle == expected && prefix + tail == expected,
                  "independent full, prefix and tail bit counts");
        for (unsigned placement = 0; placement < PBFI_PLACEMENTS; ++placement) {
            struct pbfi_guard g = pbfi_make(data, packed_bytes, placement, 0x96, page);
            ++packed_entries;
            uint32_t result = native_linux_bitmap_weight_packed(g.data, packed_bytes, nbits);
            pbfi_unchanged(&g);
            ++prefix_entries;
            uint32_t prefix_result = __bitmap_weight(g.data, packed_bytes, prefix_bits);
            pbfi_unchanged(&g);
            printf("PW,%" PRIu32 ",%u,%" PRIu32 ",%" PRIu32 ",%" PRIu32
                   ",%" PRIu32 ",%" PRIu32 ",%" PRIu32 ",%" PRIu32 "\n",
                   index, placement, nbits, packed_bytes, prefix_bits,
                   expected, prefix, result, prefix_result);
            pbfi_need(fflush(stdout) == 0, "complete packed result flush");
            pbfi_need(result == expected && prefix_result == prefix &&
                      prefix_result + tail == result, "packed and provider-prefix results");
            pbfi_drop(&g);
        }
    }
    pbfi_need(at == bytes && packed_entries == 4242 && prefix_entries == 4242,
              "complete packed rows and call counts");
    void *inaccessible = mmap(NULL, page, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    pbfi_need(inaccessible != MAP_FAILED, "zero inaccessible pointer");
    const void *pointers[2] = { NULL, inaccessible };
    for (unsigned pointer = 0; pointer < 2; ++pointer) {
        ++packed_entries;
        uint32_t packed = native_linux_bitmap_weight_packed(pointers[pointer], 0, 0);
        printf("PZ,%u,0,%" PRIu32 "\n", pointer, packed);
        pbfi_need(fflush(stdout) == 0 && packed == 0, "zero packed must not access pointer");
        ++prefix_entries;
        uint32_t prefix = __bitmap_weight(pointers[pointer], 0, 0);
        printf("PZ,%u,1,%" PRIu32 "\n", pointer, prefix);
        pbfi_need(fflush(stdout) == 0 && prefix == 0, "zero provider must not access pointer");
    }
    pbfi_need(munmap(inaccessible, page) == 0, "zero pointer unmap");
    pbfi_need(packed_entries == 4244 && prefix_entries == 4244, "exact packed phase entries");
    printf("PACKED_DONE,%u,%u,%" PRIu64 ",%" PRIu64 ",%" PRIu64 "\n",
           (unsigned)PWW_CASES, (unsigned)PBFI_PLACEMENTS,
           packed_entries, prefix_entries, packed_entries + prefix_entries);
    pbfi_need(fflush(stdout) == 0, "final packed counts");
    free(fixture);
}
int main(int argc, char **argv) {
    pbfi_need(argc == 3, "two exact fixed fixtures");
    pbfi_need(pbfi_saved_608_main(2, argv) == 0, "complete original 608-state phase");
    pww_packed_phase(argv[2]);
    return 0;
}
