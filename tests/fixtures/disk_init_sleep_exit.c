/* SPDX-License-Identifier: GPL-2.0-only */
#define main poll_trials
#include "disk_init_poll_hpet.c"
#undef main
WORDS(test_flush, 1);
WORDS(process_state, 4);

static void reject_exit(void)
{
    uint64_t frames[288], input[20], page[512];
    memcpy(frames,tasks,sizeof tasks);
    memcpy(input,packet,sizeof packet);
    memcpy(page,wait_clock,sizeof wait_clock);
    assert(f31(packet,sizeof packet,231,16)==22);
    assert(!memcmp(frames,tasks,sizeof tasks));
    assert(!memcmp(input,packet,sizeof packet));
    assert(!memcmp(page,wait_clock,sizeof wait_clock));
    ++refusals;
}

static void run(unsigned nr, unsigned offset)
{
    initialize(0,35);
    packet[9]=nr==35 ? 0x600010 : 1;
    packet[10]=0;
    packet[11]=nr==35 ? 0 : 0x600020;
    packet[14]=nr;
    assert(f31(packet,sizeof packet,nr,(UINT64_C(1)<<63)|11)==0);
    memcpy(interrupt,packet,sizeof interrupt);
    clock_state[1]=36;
    set_count(wait_clock[1]);
    assert(f32(interrupt,clock_state,35)==0);
    memcpy(packet,interrupt,sizeof packet);
    packet[0]=UINT64_MAX-offset;
    packet[2]=offset;
    packet[9]=42;
    packet[12]=packet[15]=0x40000000+offset;
    packet[14]=231;
    packet[18]=0x40006000+(offset & 4095);
    const unsigned fields[]={4,12,14,15,16,17,18,19};
    for (unsigned i=0;i<sizeof fields/sizeof fields[0];++i) {
        unsigned j=fields[i];
        packet[j]^=UINT64_C(1)<<63;
        reject_exit();
        packet[j]^=UINT64_C(1)<<63;
    }
    const unsigned stale[]={0,1,64,66,107,108,109,111,280};
    for (unsigned i=0;i<sizeof stale/sizeof stale[0];++i) {
        unsigned j=stale[i];
        tasks[j]^=UINT64_C(1)<<24;
        reject_exit();
        tasks[j]^=UINT64_C(1)<<24;
    }
    if (offset<258 || offset>4095) {
        reject_exit();
        return;
    }
    process_state[0]=0;
    reject_exit();
    process_state[0]=1;
    process_state[2]=60;
    reject_exit();
    process_state[2]=231;
    process_state[3]=1;
    reject_exit();
    process_state[3]=0;
    assert(f31(packet,sizeof packet,231,16)==16);
    assert(tasks[0]==0x0b000180 && tasks[1]==0x0b000280 && tasks[287]==231);
    ++accepted;
}

int main(void)
{
    void *page=(void *)(uintptr_t)0xfed00000;
    void *mapped=mmap(page,4096,PROT_READ|PROT_WRITE,
        MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE,-1,0);
    assert(mapped==page && (uintptr_t)test_flush==0x4d5000);
    assert((uintptr_t)process_state==0x4145b0);
    process_state[0]=1;
    process_state[1]=42;
    process_state[2]=231;
    device=mapped;
    for (unsigned i=0;i<=4096;++i)
        run(i&1 ? 35 : 230,i);
    assert(munmap(mapped,4096)==0);
    printf("%u leaf exits, %u refused\n",accepted,refusals);
    return 0;
}
