/* SPDX-License-Identifier: GPL-2.0-only */
/* Explicit normal-host FROM_USER copy double. It never executes the kernel
 * terminal and does not interpret virtual addresses as host addresses. */
#include <stdint.h>
#include <stddef.h>
#define CAP 8192
static struct { uint64_t virtual_page; const unsigned char *data; } pages[128];
static size_t page_count, call_count;
static uint64_t fault_call, fault_return;
static unsigned char plans[CAP][192];
static uint64_t trace[CAP][3];
static uint64_t load64(const unsigned char *p) {
    uint64_t value=0;
    for (unsigned i=0;i<8;i++) value|=(uint64_t)p[i]<<(8*i);
    return value;
}
void exec_vectors_double_reset(uint64_t at,uint64_t result) {
    page_count=0;call_count=0;fault_call=at;fault_return=result;
}
int exec_vectors_double_page(uint64_t page,const void *data) {
    if (page_count==128 || (page&4095) || !data) return 0;
    for(size_t i=0;i<page_count;i++) if(pages[i].virtual_page==page) return 0;
    pages[page_count].virtual_page=page;pages[page_count++].data=data;return 1;
}
uint64_t exec_vectors_double_calls(void) { return call_count; }
const void *exec_vectors_double_plan(uint64_t index) {
    return index<call_count && index<CAP ? plans[index] : NULL;
}
uint64_t exec_vectors_double_field(uint64_t index,uint64_t field) {
    return index<call_count && index<CAP && field<3 ? trace[index][field] : UINT64_MAX;
}
uint64_t native_disk_init_usercopy(const unsigned char *plan,uint64_t plan_bytes,
        const unsigned char *owners,uint64_t owner_bytes,unsigned char *stage,uint64_t stage_bytes) {
    (void)owners;
    if(plan_bytes!=192 || owner_bytes!=65600 || stage_bytes!=4096 || call_count>=CAP)
        return (uint64_t)-5;
    uint64_t magic=load64(plan),version=load64(plan+8),direction=load64(plan+16);
    uint64_t address=load64(plan+24),count=load64(plan+32),prefix=load64(plan+40),segments=load64(plan+48);
    if(magic!=UINT64_C(3544386028025760584) || version!=1 || direction!=0 || count>8 || prefix!=count || segments>2)
        return (uint64_t)-5;
    size_t ordinal=call_count++;
    for(size_t i=0;i<192;i++)plans[ordinal][i]=plan[i];
    trace[ordinal][0]=address;trace[ordinal][1]=count;trace[ordinal][2]=(uint64_t)-5;
    if(fault_call==call_count) { trace[ordinal][2]=fault_return;return fault_return; }
    const unsigned char *sources[2]={NULL,NULL};uint64_t offsets[2]={0,0},sizes[2]={0,0},positions[2]={0,0};
    uint64_t total=0;
    for(uint64_t i=0;i<segments;i++) {
        const unsigned char *row=plan+64+i*64;
        uint64_t page=load64(row),offset=load64(row+16),length=load64(row+24),position=load64(row+32);
        if(offset>=4096 || !length || length>4096-offset || position!=total || length>count-total)
            return (uint64_t)-5;
        for(size_t j=0;j<page_count;j++) if(pages[j].virtual_page==page)sources[i]=pages[j].data;
        if(!sources[i])return (uint64_t)-5;
        offsets[i]=offset;sizes[i]=length;positions[i]=position;total+=length;
    }
    if(total!=count)return (uint64_t)-5;
    for(uint64_t i=0;i<segments;i++)for(uint64_t j=0;j<sizes[i];j++)
        stage[positions[i]+j]=sources[i][offsets[i]+j];
    trace[ordinal][2]=count;return count;
}
