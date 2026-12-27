/* SPDX-License-Identifier: GPL-2.0-only */
#define main poll_trials
#include "disk_init_poll_hpet.c"
#undef main
WORDS(test_flush, 1);

static void site(uint64_t ip, uint64_t nr)
{
    initialize(0,35);
    packet[9] = nr == 35 ? 0x600010 : 1;
    packet[11] = nr == 35 ? 0x1234 : 0x600010;
    packet[12] = packet[15] = ip;
    packet[14] = nr;
    uint64_t tag = (UINT64_C(1)<<63) | 11;
    packet[12] ^= 1;
    assert(f31(packet,sizeof packet,nr,tag)==22);
    packet[12] ^= 1;
    assert(!test_pdpt[3] && !wait_clock[7] && !tasks[280]);
    ++refusals;
    uint64_t result = f31(packet,sizeof packet,nr,tag);
    if (ip < 0x40000102 || ip >= 0x40001000) {
        assert(result==22 && !test_pdpt[3] && !wait_clock[7] && !tasks[280]);
        ++refusals;
        return;
    }
    assert(result==0 && tasks[280]==1 && packet[0]==0x102);
    assert(wait_clock[140]==ip && wait_clock[141]==0x600010 && wait_clock[142]==nr);
    assert(tasks[76]==ip && tasks[79]==ip);
    memcpy(interrupt,packet,sizeof interrupt);
    set_count(wait_clock[1]);
    clock_state[1] = 36;
    for (size_t i=140; i<=142; ++i) {
        wait_clock[i] ^= 1;
        refuse(1,35);
        wait_clock[i] ^= 1;
    }
    size_t words[] = {76,79,nr==35 ? 73 : 75};
    for (size_t i=0; i<3; ++i) {
        tasks[words[i]] ^= 1;
        refuse(1,35);
        tasks[words[i]] ^= 1;
    }
    tasks[76] ^= 8;
    tasks[79] ^= 8;
    refuse(1,35);
    tasks[76] ^= 8;
    tasks[79] ^= 8;
    assert(f32(interrupt,clock_state,35)==0 && tasks[280]==2);
    assert(interrupt[12]==ip && interrupt[15]==ip && interrupt[14]==0);
    ++accepted;
}

int main(void)
{
    void *page=(void *)(uintptr_t)0xfed00000;
    void *mapped=mmap(page,4096,PROT_READ|PROT_WRITE,
        MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE,-1,0);
    assert(mapped==page && (uintptr_t)test_flush==0x4d5000);
    device=mapped;
    const uint64_t extra[] = {0, 0x400000ff, 0x40000100, 0x40000101, 0x40001000,
                              0x40004000, UINT64_MAX, 0x80000000400001e7ULL};
    for (unsigned i=0;i<2;++i) {
        uint64_t nr=i ? 230 : 35;
        for (uint64_t ip=0x40000102;ip<0x40001000;++ip)
            site(ip,nr);
        for (size_t j=0;j<sizeof extra/sizeof extra[0];++j)
            site(extra[j],nr);
    }
    assert(munmap(mapped,4096)==0);
    printf("%u sleep sites, %u refused\n",accepted,refusals);
    return 0;
}
