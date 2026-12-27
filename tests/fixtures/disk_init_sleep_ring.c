/* SPDX-License-Identifier: GPL-2.0-only */
#define main poll_trials
#include "disk_init_poll_hpet.c"
#undef main
WORDS(test_flush, 1);

static void sequence(unsigned int n)
{
    initialize(0,35);
    const uint64_t times[] = {1, 1000001, 10, 11, 60000000, 9, 999999, 59};
    const unsigned int ids[] = {0, 1, 7, 11};
    unsigned int tick = 35;
    for (unsigned int i = 0; i < n; ++i) {
        uint64_t ns = times[(n+i)%8];
        uint64_t call = i%3 ? 230 : 35;
        uint64_t ptr = 0x600000+3*(i%512);
        packet[9] = call==35 ? ptr : ids[i%4];
        packet[10] = call==35 ? 0x600080 : 0;
        packet[11] = call==35 ? 0x1234 : ptr;
        packet[14] = call;
        uint64_t before[20];
        memcpy(before, packet, sizeof packet);
        uint64_t tag = (UINT64_C(1)<<63) | ns;
        if (i != 0) {
            const int last = 8+4*((i-1)&31);
            const int stale[] = {1, 4, 5, 6, 7, 136, last, last+1, last+2, last+3};
            for (size_t k=0; k < sizeof stale / sizeof stale[0]; ++k) {
                wait_clock[stale[k]] ^= 1;
                assert(f31(packet, sizeof packet, call, tag)==22);
                wait_clock[stale[k]] ^= 1;
                assert(!memcmp(packet,before,sizeof before));
                ++refusals;
            }
            set_count(wait_clock[3]+15);
        }
        assert(f31(packet,sizeof packet,call,tag)==0);
        before[14] = 0;
        assert(tasks[280]==2*i+1 && packet[0]==0x102 && !packet[2]);
        assert(!memcmp(before,tasks+64,sizeof before));
        assert(wait_clock[7]==i && wait_clock[0]==ns && wait_clock[136]==ns);
        assert(wait_clock[137]==(call==35 ? 0 : 230));
        assert(wait_clock[138]==(call==35 ? 0 : before[9]));
        assert(wait_clock[139]==(call==35 ? 0 : ptr));
        memcpy(interrupt,packet,sizeof interrupt);
        uint64_t due = wait_clock[1];
        assert(due-wait_clock[4]==(ns+9)/10);
        clock_state[1] = tick+1;
        set_count(due-1);
        assert(f32(interrupt,clock_state,tick)==0 && tasks[280]==2*i+1);
        ++tick;
        clock_state[1] = tick+1;
        set_count(due);
        assert(f32(interrupt,clock_state,tick)==0 && tasks[280]==2*i+2);
        ++tick;
        assert(!memcmp(before,interrupt,sizeof before));
        assert(wait_clock[7]==i+1 && wait_clock[10+4*(i&31)]==due && wait_clock[11+4*(i&31)]==tick);
        memcpy(packet,interrupt,sizeof packet);
        ++accepted;
    }
}

int main(void)
{
    assert((uintptr_t)test_flush==0x4d5000);
    void *page=(void *)(uintptr_t)0xfed00000;
    void *mapped=mmap(page,4096,PROT_READ|PROT_WRITE,
        MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE,-1,0);
    assert(mapped==page);
    device=mapped;
    const unsigned counts[] = {1,2,31,32,33,63,64,65,99,128,255,256,257,1025};
    for (size_t i=0; i<sizeof counts / sizeof counts[0]; ++i)
        sequence(counts[i]);
    assert(munmap(mapped,4096)==0);
    printf("%u ring waits, %u refused\n",accepted,refusals);
    return 0;
}
