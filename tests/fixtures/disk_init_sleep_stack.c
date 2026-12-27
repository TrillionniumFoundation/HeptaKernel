/* SPDX-License-Identifier: GPL-2.0-only */
#define main poll_trials
#include "disk_init_poll_hpet.c"
#undef main
WORDS(test_flush, 1);

static void context(uint64_t sp, uint64_t flags, uint64_t old, int valid)
{
    initialize(0,35);
    packet[4] = old;
    packet[9] = 0x600018;
    packet[12] = packet[15] = 0x40000292;
    packet[14] = 35;
    packet[17] = flags;
    packet[18] = sp;
    const uint64_t arg = (UINT64_C(1)<<63) | 13;
    uint64_t before[20];
    memcpy(before,packet,sizeof packet);
    uint64_t rc=f31(packet,sizeof packet,35,arg);
    if (!valid) {
        assert(rc==22 && !tasks[280] && !test_pdpt[3] && !wait_clock[143] && !wait_clock[144]);
        assert(!memcmp(before,packet,sizeof packet));
        ++refusals;
        return;
    }
    assert(rc==0 && packet[0]==0x102 && tasks[280]==1);
    assert(wait_clock[143]==sp && wait_clock[144]==flags);
    before[14]=0;
    assert(!memcmp(before,tasks+64,sizeof before));
    memcpy(interrupt,packet,sizeof interrupt);
    set_count(wait_clock[1]);
    clock_state[1]=36;
    for (int k=143;k<=144;++k) {
        wait_clock[k] ^= 1;
        refuse(1,35);
        wait_clock[k] ^= 1;
    }
    const int fields[] = {68,81,82};
    for (int k=0;k<3;++k) {
        tasks[fields[k]] ^= 1;
        refuse(1,35);
        tasks[fields[k]] ^= 1;
    }
    tasks[68] ^= 1;
    tasks[81] ^= 1;
    refuse(1,35);
    tasks[68] ^= 1;
    tasks[81] ^= 1;
    assert(f32(interrupt,clock_state,35)==0);
    assert(!memcmp(before,interrupt,sizeof before));
    ++accepted;
}

int main(void)
{
    void *page=(void *)(uintptr_t)0xfed00000;
    void *mapped=mmap(page,4096,PROT_READ|PROT_WRITE,
        MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE,-1,0);
    assert(mapped==page && (uintptr_t)test_flush==0x4d5000);
    device=mapped;
    for (unsigned i=0;i<4096;++i) {
        uint64_t flags=0x202 | (i & 0x8d5);
        context(0x40006000+i,flags,flags,1);
        context(0x40006000+i,flags,flags^1,0);
    }
    for (unsigned i=0;i<64;++i) {
        uint64_t bit=UINT64_C(1)<<i;
        if (bit & 0x8d5) continue;
        uint64_t state=0x246 ^ bit;
        context(0x40006fe8,state,state,0);
    }
    const uint64_t outside[] = {0,0x40005fff,0x40007000,0x40007ff0,0x8000000040006ff0ULL,UINT64_MAX};
    for (size_t i=0;i<sizeof outside/sizeof outside[0];++i)
        context(outside[i],0x246,0x246,0);
    assert(munmap(mapped,4096)==0);
    printf("%u user stacks, %u refused\n",accepted,refusals);
    return 0;
}
