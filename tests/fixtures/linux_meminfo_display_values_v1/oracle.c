// SPDX-License-Identifier: GPL-2.0-only
#include <stdint.h>
#include <assert.h>
#include <string.h>
_Static_assert(sizeof(unsigned long)==8,"LP64");
enum { NR_FILE_PAGES };
#define global_node_page_state(k) (file_pages)
#define total_swapcache_pages() (swap_pages)
uint64_t cached_value(unsigned long file_pages,unsigned long swap_pages,unsigned long buffer_pages) {
    struct sysinfo { unsigned long bufferram; } i={.bufferram=buffer_pages};
    long cached;
#include "cached.inc"
    return (uint64_t)cached;
}
struct seq_file { unsigned long long copied_number; unsigned callbacks; };
static void seq_put_decimal_ull_width(struct seq_file *m, const char *s,unsigned long long v,unsigned width) {
    assert(!strcmp(s,"fixture") && width==8 && m->callbacks==0);
    m->copied_number=v;++m->callbacks;
}
static void seq_write(struct seq_file *m,const char *s,unsigned n) {
    assert(n==4 && !memcmp(s," kB\n",4) && m->callbacks==1);
    ++m->callbacks;
}
#include "page_shift.inc"
#include "show_kb.inc"
uint64_t kib_value(unsigned long pages) {
    struct seq_file f={0};
    show_val_kb(&f,"fixture",pages);assert(f.callbacks==2);
    return f.copied_number;
}
