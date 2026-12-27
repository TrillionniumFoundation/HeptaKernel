/* SPDX-License-Identifier: GPL-2.0-only */
#define main poll_trials
#include "disk_init_poll_hpet.c"
#undef main
WORDS(test_flush, 1);

static void run(unsigned int nr, uint64_t pattern)
{
    initialize(0,35);
    const unsigned fields[] = {0,1,2,3,5,6,7,8,13};
    for (size_t j=0; j<sizeof fields/sizeof fields[0]; ++j)
        packet[fields[j]]=pattern ^ (UINT64_C(0x5ab15987ea8af23b) * j);
    packet[9]=nr==35 ? 0x600010 : 1;
    packet[10]=nr==35 ? pattern : 0;
    packet[11]=nr==35 ? ~pattern : 0x600020;
    packet[14]=nr;
    uint64_t prior[20];
    memcpy(prior,packet,sizeof packet);
    const uint64_t duration=(UINT64_C(1)<<63)|11;
    tasks[0]^=1<<24;
    assert(f31(packet,sizeof packet,nr,duration)==22 && !tasks[280]);
    assert(!memcmp(packet,prior,sizeof packet));
    ++refusals;
    tasks[0]^=1<<24;
    assert(f31(packet,sizeof packet,nr,duration)==0 && tasks[280]==1);
    prior[14]=0;
    assert(!memcmp(prior,tasks+64,sizeof prior));
    assert(!memcmp(prior,wait_clock+146,14*sizeof(uint64_t)));
    memcpy(interrupt,packet,sizeof interrupt);
    clock_state[1]=36;
    set_count(wait_clock[1]);
    for (unsigned j=0;j<14;++j) {
        uint64_t mask=UINT64_C(1)<<(j+49);
        tasks[64+j]^=mask;
        refuse(1,35);
        tasks[64+j]^=mask;
        wait_clock[146+j]^=mask;
        refuse(1,35);
        wait_clock[146+j]^=mask;
    }
    assert(f32(interrupt,clock_state,35)==0 && tasks[280]==2);
    assert(!memcmp(prior,interrupt,sizeof prior));
    ++accepted;
}

int main(void)
{
    void *page=(void *)(uintptr_t)0xfed00000;
    void *mapped=mmap(page,4096,PROT_READ|PROT_WRITE,
        MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE,-1,0);
    assert(mapped==page && (uintptr_t)test_flush==0x4d5000);
    device=mapped;
    for (int i=0;i<2;++i) {
        unsigned nr=i ? 230 : 35;
        run(nr,0);
        run(nr,UINT64_MAX);
        for (unsigned j=0;j<64;++j) {
            run(nr,UINT64_C(1)<<j);
            run(nr,~(UINT64_C(1)<<j));
        }
    }
    assert(munmap(mapped,4096)==0);
    printf("%u GPR waits, %u refused\n",accepted,refusals);
    return 0;
}
