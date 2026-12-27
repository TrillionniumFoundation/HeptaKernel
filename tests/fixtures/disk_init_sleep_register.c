/* SPDX-License-Identifier: GPL-2.0-only */
#define main poll_trials
#include "disk_init_poll_hpet.c"
#undef main
WORDS(test_flush, 1);

static void run(uint64_t value, unsigned int alternate)
{
    initialize(0,35);
    for (unsigned i=0;i<3;++i) {
        unsigned nr=(alternate+i)&1 ? 230 : 35;
        uint64_t ns=11+i;
        uint64_t tag=(UINT64_C(1)<<63)|ns;
        uint64_t prior[20];
        packet[3] = value+i;
        packet[9] = nr==35 ? 0x600010 : 1;
        packet[10] = 0;
        packet[11] = nr==35 ? 0 : 0x600020;
        packet[14] = nr;
        memcpy(prior,packet,sizeof packet);
        if (i) {
            set_count(wait_clock[3]+10);
            wait_clock[145] ^= 1;
            assert(f31(packet,sizeof packet,nr,tag)==22);
            assert(!memcmp(prior,packet,sizeof packet));
            ++refusals;
            wait_clock[145] ^= 1;
        }
        assert(f31(packet,sizeof packet,nr,tag)==0 && tasks[280]==2*i+1);
        assert(wait_clock[145]==value+i && tasks[67]==value+i);
        assert(tasks[286]==0 && packet[0]==0x102);
        prior[14]=0;
        assert(!memcmp(tasks+64,prior,sizeof prior));
        memcpy(interrupt,packet,sizeof interrupt);
        clock_state[1]=36+i;
        set_count(wait_clock[1]);
        tasks[67] ^= 1;
        refuse(1,35+i);
        tasks[67] ^= 1;
        wait_clock[145] ^= 1;
        refuse(1,35+i);
        wait_clock[145] ^= 1;
        assert(f32(interrupt,clock_state,35+i)==0 && tasks[280]==2*i+2);
        assert(!memcmp(prior,interrupt,sizeof prior));
        memcpy(packet,interrupt,sizeof packet);
        ++accepted;
    }
}

int main(void)
{
    void *page=(void *)(uintptr_t)0xfed00000;
    void *mapped=mmap(page,4096,PROT_READ|PROT_WRITE,
        MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE,-1,0);
    assert(mapped==page && (uintptr_t)test_flush==0x4d5000);
    device=mapped;
    const uint64_t values[]={0,1,2,32,60,61,UINT32_MAX,UINT64_MAX,UINT64_C(0xa59f6bd310ed4801)};
    for (unsigned nr=0;nr<=1;++nr) {
        for (size_t i=0;i<sizeof values/sizeof values[0];++i)
            run(values[i],nr);
        for (unsigned j=0;j<64;++j)
            run(UINT64_C(1)<<j,nr);
    }
    assert(munmap(mapped,4096)==0);
    printf("%u register waits, %u refused\n",accepted,refusals);
    return 0;
}
