/* SPDX-License-Identifier: GPL-2.0-only
 * Observer only. The complete qualified HIA object implements every owner call.
 * No expected native return values occur in this guest.
 */
typedef unsigned long long u64;
typedef unsigned char u8;
#include "owner_lifecycle_plan.h"

struct Region {
    volatile u64 prefix[4];
    volatile u64 registration[10];
    volatile u64 between_r_e[4];
    volatile u64 epoch;
    volatile u64 between_e_c[3];
    volatile u64 triad[3];
    volatile u64 between_c_stacks[3];
    volatile u64 task0[2050];
    volatile u64 task1[2050];
    volatile u64 suffix[4];
} __attribute__((aligned(16)));

struct Region owner_regions[CASE_COUNT];
struct Region owner_initial[CASE_COUNT];
volatile u64 owner_lifecycle_records[PLAN_COUNT][RECORD_WORDS];
volatile u64 owner_lifecycle_record_count;
volatile u64 owner_lifecycle_fault;
volatile u64 owner_lifecycle_done_flag;
volatile u64 owner_lifecycle_text_size;
volatile u64 owner_lifecycle_baseline_context[32];
volatile u8 owner_lifecycle_text_before[TEXT_CAPACITY];
volatile u8 owner_lifecycle_text_after[TEXT_CAPACITY];
const u64 owner_lifecycle_geometry[]={
    sizeof(struct Region),__builtin_offsetof(struct Region,registration),
    __builtin_offsetof(struct Region,epoch),__builtin_offsetof(struct Region,triad),
    __builtin_offsetof(struct Region,task0),__builtin_offsetof(struct Region,task1),
    CASE_COUNT,PLAN_COUNT,RECORD_WORDS,TEXT_CAPACITY
};
extern u8 __text_start[],__text_end[],control_stack[],control_stack_top[];
extern void owner_lifecycle_unused_task(void);
extern u64 owner_lifecycle_invoke(void *,const u64 *);
extern u64 hia_owner_lease_initialize(u64,u64,u64,u64,u64);
extern u64 hia_owner_lease_step(u64,u64,u64);

static inline void outb(u8 value,u64 port){__asm__ volatile("outb %0,%w1"::"a"(value),"d"(port));}
static inline u64 rdmsr(u64 number){
    unsigned int low,high;__asm__ volatile("rdmsr":"=a"(low),"=d"(high):"c"((unsigned int)number));
    return ((u64)high<<32)|low;
}
static inline void wrmsr(u64 number,u64 value){
    __asm__ volatile("wrmsr"::"c"((unsigned int)number),"a"((unsigned int)value),
                     "d"((unsigned int)(value>>32)):"memory");
}
static inline u64 mmio(u64 offset){return *(volatile unsigned int *)(0xfee00000ULL+offset);}
static void panic(u64 code){
    owner_lifecycle_fault=code;outb('F',0xe9);
    for(;;)__asm__ volatile("cli; hlt":::"memory");
}
static void context(volatile u64 *out,u64 mode){
    u64 value;
    __asm__ volatile("mov %%rsp,%0":"=r"(value));out[0]=value;
    __asm__ volatile("pushfq; popq %0":"=r"(value));out[1]=value;
    __asm__ volatile("mov %%cr0,%0":"=r"(value));out[2]=value;
    __asm__ volatile("mov %%cr2,%0":"=r"(value));out[3]=value;
    __asm__ volatile("mov %%cr3,%0":"=r"(value));out[4]=value;
    __asm__ volatile("mov %%cr4,%0":"=r"(value));out[5]=value;
    out[6]=rdmsr(0xc0000080);out[7]=rdmsr(27);
    for(u64 i=8;i<32;i++)out[i]=0;
    if((out[7]&0xfffffffffffffc00ULL)==0xfee00800ULL){
        out[8]=1;out[9]=mmio(0x20);out[10]=mmio(0x320);out[11]=mmio(0x380);
        out[12]=mmio(0x390);out[13]=mmio(0xf0);out[14]=mmio(0x80);
        for(u64 i=0;i<8;i++){out[15+i]=mmio(0x100+16*i);out[23+i]=mmio(0x200+16*i);}
    }
    out[31]=mode;
}
static void core(struct Region *region,volatile u64 *out){
    for(u64 i=0;i<10;i++)out[i]=region->registration[i];
    out[10]=region->epoch;
    for(u64 i=0;i<3;i++)out[11+i]=region->triad[i];
}
static u64 address(struct Region *region,struct Argument argument){
    u64 base=0;
    switch(argument.base){
    case 0:return argument.value;
    case 1:base=(u64)region->registration;break;
    case 2:base=(u64)&region->epoch;break;
    case 3:base=(u64)region->triad;break;
    case 4:base=(u64)&region->task0[2048];break;
    case 5:base=(u64)&region->task1[2048];break;
    default:panic(1);
    }
    return base+argument.delta;
}
static void initialize_region(struct Region *region,u64 ordinal){
    volatile u64 *words=(volatile u64 *)region;
    for(u64 i=0;i<sizeof(*region)/8;i++)words[i]=0x5aa5000000000000ULL^(ordinal<<24)^i;
    for(u64 i=0;i<10;i++)region->registration[i]=0;
    region->epoch=0;region->triad[0]=0;
    region->triad[1]=(u64)&region->task1[2048]-160;region->triad[2]=0;
    for(u64 task=0;task<2;task++){
        volatile u64 *frame=task?&region->task1[2028]:&region->task0[2028];
        for(u64 i=0;i<15;i++)frame[14-i]=((task+1)<<20)+1+273*i;
        frame[15]=(u64)&owner_lifecycle_unused_task;frame[16]=24;frame[17]=0x202;
        frame[18]=task?(u64)&region->task1[2048]:(u64)&region->task0[2048];frame[19]=16;
    }
}
static void copy_text(volatile u8 *out){
    u64 size=(u64)(__text_end-__text_start);
    if(size>TEXT_CAPACITY)panic(2);
    owner_lifecycle_text_size=size;
    for(u64 i=0;i<size;i++)out[i]=__text_start[i];
}
void owner_lifecycle_main(void){
    __asm__ volatile("cli; cld":::"memory");
    for(u64 i=0;i<4;i++){
        ((volatile u64 *)control_stack)[i]=0x1234567800000000ULL+i;
        ((volatile u64 *)control_stack_top)[i]=0x8765432100000000ULL+i;
    }
    context(owner_lifecycle_baseline_context,0);
    if(owner_lifecycle_baseline_context[1]&0x200 ||
       owner_lifecycle_baseline_context[8]!=1 ||
       owner_lifecycle_baseline_context[9]!=0)panic(3);
    u64 baseline_msr=owner_lifecycle_baseline_context[7];
    copy_text(owner_lifecycle_text_before);
    for(u64 i=0;i<CASE_COUNT;i++){
        initialize_region(&owner_regions[i],i);
        volatile u64 *src=(volatile u64 *)&owner_regions[i];
        volatile u64 *dst=(volatile u64 *)&owner_initial[i];
        for(u64 j=0;j<sizeof(struct Region)/8;j++)dst[j]=src[j];
    }
    for(u64 i=0;i<PLAN_COUNT;i++){
        const struct Plan *plan=&plans[i];struct Region *region=&owner_regions[plan->region];
        volatile u64 *record=owner_lifecycle_records[i];u64 arguments[6];
        record[0]=i;record[1]=plan->region;record[2]=plan->action;record[3]=plan->kind;
        for(u64 j=0;j<6;j++){arguments[j]=address(region,plan->args[j]);record[4+j]=arguments[j];}
        core(region,record+10);
        if(plan->kind==1){
            if(plan->mode==2)wrmsr(27,baseline_msr&~0x800ULL);
            if(plan->mode==1)__asm__ volatile("sti":::"memory");
            context(record+39,plan->mode);
            void *entry=plan->entry==19?(void *)&hia_owner_lease_initialize:
                        plan->entry==21?(void *)&hia_owner_lease_step:(void *)0;
            if(!entry)panic(4);
            record[38]=owner_lifecycle_invoke(entry,arguments);
            __asm__ volatile("cli":::"memory");
            if(plan->mode==2){
                /* Hardware APIC disable also clears software enable. Restore
                 * the observed quiet configuration; never arm the timer. */
                wrmsr(27,baseline_msr);
                *(volatile unsigned int *)0xfee00320ULL=(unsigned int)owner_lifecycle_baseline_context[10];
                *(volatile unsigned int *)0xfee00380ULL=0;
                *(volatile unsigned int *)0xfee00080ULL=(unsigned int)owner_lifecycle_baseline_context[14];
                *(volatile unsigned int *)0xfee000f0ULL=(unsigned int)owner_lifecycle_baseline_context[13];
            }
        }else if(plan->kind==2){
            context(record+39,0);
            if(plan->field==1 && plan->index<10)region->registration[plan->index]=arguments[0];
            else if(plan->field==2 && plan->index==0)region->epoch=arguments[0];
            else if(plan->field==3 && plan->index<3)region->triad[plan->index]=arguments[0];
            else panic(5);
            record[38]=0xffffffffffffffffULL;
        }else panic(6);
        core(region,record+24);context(record+71,0);
        record[103]=0x4c49464552454331ULL;
        owner_lifecycle_record_count=i+1;
    }
    copy_text(owner_lifecycle_text_after);
    owner_lifecycle_done_flag=0x4c494645444f4e45ULL;
}

