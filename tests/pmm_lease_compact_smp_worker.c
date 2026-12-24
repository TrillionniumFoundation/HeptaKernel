// SPDX-License-Identifier: GPL-2.0-only
// Independent freestanding x86 SMP observer; native HIA handles all lease decisions.
#include <stdint.h>
#include <stddef.h>
#include <stdatomic.h>
#define ROUNDS 512
#define LIMIT UINT64_C(10000000)
#define B0 UINT64_C(0x800000)
#define B1 UINT64_C(0x900000)
#define PAGE UINT64_C(4096)
#define PACK_INIT UINT64_C(0x760103)
#define GUARD0 UINT64_C(0x13579bdf2468ace0)
#define GUARD1 UINT64_C(0xfedcba9876543210)
#define MASK ((UINT64_C(1)<<52)-1)
#define STATUS(n) (UINT64_C(n)<<52)
struct owner_memory {uint64_t pre;uint64_t words[22];uint64_t post;};
struct owner_memory owner_memory __attribute__((aligned(8)))={GUARD0,{0,PACK_INIT,B0,B1,0x102,1},GUARD1};
// Assembly symbol aliases just the interior 176-byte owner, not its guards.
__asm__(".global owner\n.set owner,owner_memory+8");
extern uint64_t owner[22],guard_faults[2],low_untouched_bytes[2],irq_total,irq_inside,irq_nested_busy;
extern unsigned char ap_trampoline_start[],ap_trampoline_end[],tables[],idt[],gdt[],gdt_end[];
extern uint64_t smp_native_call(uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t);
static _Atomic uint64_t online,done,barrier_count;
static uint64_t ids[2],tokens[2],addresses[2],frozen_results[2],calls[2],claims[2],releases[2],frozen_stale[2],query_busy[2],claim_busy[2],release_busy[2],stale_busy[2],stales[2],cancels[2],physical[2],cross_reads[2],mode_checks[2],recoveries,state_checks;
static inline void pause_cpu(void){__asm__ volatile("pause" ::: "memory");}
static inline void out8(uint16_t port,uint8_t value){__asm__ volatile("outb %0,%1"::"a"(value),"Nd"(port));}
static inline uint8_t in8(uint16_t port){uint8_t v;__asm__ volatile("inb %1,%0":"=a"(v):"Nd"(port));return v;}
static inline void debug_exit(uint32_t value){__asm__ volatile("outl %0,$0xf4"::"a"(value));}
static void print(const char *s){while(*s)out8(0xe9,(uint8_t)*s++);}
static void number(const char *label,uint64_t n){print(label);for(int shift=60;shift>=0;shift-=4){unsigned v=(n>>shift)&15;out8(0xe9,v<10?'0'+v:'a'+v-10);}out8(0xe9,'\n');}
static __attribute__((noreturn)) void fail(unsigned code){__asm__ volatile("cli");number("LEASESMP:ERROR=",code);print("LEASESMP:FAIL\n");debug_exit(0x11);for(;;)__asm__ volatile("hlt");}
#define MUST(x,n) do{if(!(x))fail(n);}while(0)
static uint64_t read_word(const volatile uint64_t *p){return *p;}
static volatile uint32_t *lapic(uint64_t off){return (volatile uint32_t*)(uintptr_t)(0xfee00000+off);}
static void verify_cpu(unsigned id){
    uint32_t a=1,b,c,d;__asm__ volatile("cpuid":"+a"(a),"=b"(b),"=c"(c),"=d"(d));
    MUST(d&(1U<<9),1);uint32_t lo,hi;__asm__ volatile("rdmsr":"=a"(lo),"=d"(hi):"c"(0x1b));
    MUST(hi==0&&(lo&0xfffff000U)==0xfee00000U&&!(lo&(1U<<10)),2);
    lo|=1U<<11;__asm__ volatile("wrmsr"::"c"(0x1b),"a"(lo),"d"(hi));
    *lapic(0xf0)=0x1ff;
    unsigned initial=b>>24,actual=*lapic(0x20)>>24;
#ifdef SMP_WRONG_AP_ID
    if(id==1)MUST(initial==2&&actual==2,3);
#endif
    MUST(initial==id&&actual==id,4);
    ids[id]=((uint64_t)initial<<32)|actual;
    uint64_t cr0,cr3,cr4;uint16_t cs,ss;
    struct __attribute__((packed)){uint16_t limit;uint64_t base;} gdtr,idtr;
    __asm__ volatile("mov %%cr0,%0":"=r"(cr0));
    __asm__ volatile("mov %%cr3,%0":"=r"(cr3));
    __asm__ volatile("mov %%cr4,%0":"=r"(cr4));
    __asm__ volatile("mov %%cs,%0":"=r"(cs));
    __asm__ volatile("mov %%ss,%0":"=r"(ss));
    __asm__ volatile("sgdt %0":"=m"(gdtr));
    __asm__ volatile("sidt %0":"=m"(idtr));
    __asm__ volatile("rdmsr":"=a"(lo),"=d"(hi):"c"(0xc0000080U));
    MUST((cr0&UINT64_C(0x80000001))==UINT64_C(0x80000001)&&cr3==(uintptr_t)tables&&(cr4&0x20),50);
    MUST(cs==0x18&&ss==0x10&&(lo&0xd00)==0xd00,51);
    MUST(gdtr.base==(uintptr_t)gdt&&gdtr.limit==(uintptr_t)(gdt_end-gdt)-1&&idtr.base==(uintptr_t)idt&&idtr.limit==4095,52);
    mode_checks[id]++;
}
static void verify_ram(uint32_t mbi){
    const volatile uint32_t *m=(const volatile uint32_t*)(uintptr_t)mbi;
    MUST(mbi<0x40000000&&(m[0]&0x40),5);
    uint64_t bytes=m[11],pos=m[12],end=pos+bytes;
    MUST(bytes&&bytes<=65536&&end<=0x40000000,6);
    unsigned covered=0;const uint64_t starts[3]={B0,B1,0x8000},ends[3]={B0+8*PAGE,B1+8*PAGE,0x9000};
    while(pos<end){
        const volatile uint32_t *e=(const volatile uint32_t*)(uintptr_t)pos;
        uint32_t size=e[0];uint64_t next=pos+4+size;
        MUST(size>=20&&next<=end,7);
        uint64_t base=(uint64_t)e[1]|(uint64_t)e[2]<<32,length=(uint64_t)e[3]|(uint64_t)e[4]<<32,limit=base+length;
        MUST(limit>=base,8);
        for(unsigned i=0;i<3;i++){
            if(e[5]==1&&base<=starts[i]&&limit>=ends[i])covered|=1U<<i;
            if(e[5]!=1&&base<ends[i]&&limit>starts[i])fail(9);
        }
        pos=next;
    }
    MUST(pos==end&&covered==7,10);
}
static void pit_delay(uint16_t divisor){
    uint8_t g=in8(0x61);out8(0x61,g&~3U);out8(0x43,0xb0);out8(0x42,divisor);out8(0x42,divisor>>8);out8(0x61,(g&~2U)|1U);
    for(uint64_t i=0;i<LIMIT;i++)if(in8(0x61)&0x20){out8(0x61,g&~1U);return;}
    fail(11);
}
static void icr(uint32_t low){
    for(uint64_t i=0;*lapic(0x300)&(1U<<12);i++){if(i>=LIMIT)fail(12);pause_cpu();}
    *lapic(0x310)=1U<<24;*lapic(0x300)=low;
    for(uint64_t i=0;*lapic(0x300)&(1U<<12);i++){if(i>=LIMIT)fail(13);pause_cpu();}
}
void bsp_prepare(uint32_t mbi){
    verify_cpu(0);verify_ram(mbi);
    size_t count=(size_t)(ap_trampoline_end-ap_trampoline_start);MUST(count>0&&count<4096,14);
    volatile unsigned char *dest=(volatile unsigned char*)(uintptr_t)0x8000;
    for(size_t i=0;i<count;i++)dest[i]=ap_trampoline_start[i];
    for(size_t i=0;i<count;i++)MUST(dest[i]==ap_trampoline_start[i],15);
    icr(0xc500);pit_delay(11932);icr(0x8500);pit_delay(239);
#ifndef SMP_MISSED_SIPI
    icr(0x4608);pit_delay(239);if(!atomic_load(&online))icr(0x4608);
#endif
    for(unsigned i=0;!atomic_load(&online)&&i<100;i++)pit_delay(11932);
    MUST(atomic_load(&online)==1,16);
    /* Legacy virtual-wire PIT on BSP only. */
    *lapic(0x350)=0x700;
    out8(0x21,0xff);out8(0xa1,0xff);
    out8(0x20,0x11);out8(0xa0,0x11);out8(0x21,0x20);out8(0xa1,0x28);out8(0x21,4);out8(0xa1,2);out8(0x21,1);out8(0xa1,1);
    out8(0x43,0x34);out8(0x40,119);out8(0x40,0);
#ifdef SMP_NO_IRQ
    out8(0x21,0xff);
#else
    out8(0x21,0xfe);
#endif
    out8(0xa1,0xff);
}
static void barrier(uint64_t *stage){
    uint64_t target=2*(++*stage);
    atomic_fetch_add_explicit(&barrier_count,1,memory_order_seq_cst);
    for(uint64_t i=0;atomic_load_explicit(&barrier_count,memory_order_seq_cst)<target;i++){if(i>=LIMIT)fail(17);pause_cpu();}
}
static uint64_t call(unsigned id,unsigned op,uint64_t addr,uint64_t tok,unsigned cancel){
    calls[id]++;return smp_native_call((uintptr_t)owner,176,op,addr,tok,cancel);
}
static uint64_t query(unsigned id){
    for(uint64_t i=0;i<LIMIT;i++){uint64_t r=call(id,2,0,0,0);if(r==STATUS(7)){query_busy[id]++;pause_cpu();continue;}MUST(r>>52==0&&r,18);return r;}fail(19);
}
static uint64_t frozen_claim(unsigned id,uint64_t tok){
    for(uint64_t i=0;i<LIMIT;i++){uint64_t r=call(id,0,0,tok,0);if(r==STATUS(7)){claim_busy[id]++;pause_cpu();continue;}MUST(r==STATUS(9)||r>>52==0,20);return r;}fail(21);
}
static void release(unsigned id,uint64_t addr,uint64_t tok){
    for(uint64_t i=0;i<LIMIT;i++){uint64_t r=call(id,1,addr,tok,0);if(r==STATUS(7)){release_busy[id]++;pause_cpu();continue;}MUST(r==addr,22);releases[id]++;return;}fail(23);
}
static void stale(unsigned id,uint64_t addr,uint64_t tok){
    for(uint64_t i=0;i<LIMIT;i++){uint64_t r=call(id,1,addr,tok,0);if(r==STATUS(7)){stale_busy[id]++;pause_cpu();continue;}MUST(r==STATUS(9),24);stales[id]++;return;}fail(25);
}
static void state(uint64_t packed,uint64_t inc,unsigned live){
    MUST(owner_memory.pre==GUARD0&&owner_memory.post==GUARD1,26);
    MUST(read_word(owner)==0&&read_word(owner+1)==packed&&read_word(owner+2)==B0&&read_word(owner+3)==B1&&read_word(owner+4)==0x102&&read_word(owner+5)==inc,27);
    unsigned count=0;
    for(unsigned i=0;i<16;i++){
        uint64_t t=read_word(owner+6+i);
        if(t){MUST(i==2||i==3,28);MUST(t>>40==inc,29);count++;}
    }
    MUST(count==live,30);state_checks++;
}
void smp_worker(unsigned id){
    MUST(id<2,31);verify_cpu(id);
    uint64_t flags;__asm__ volatile("pushfq;popq %0":"=r"(flags));MUST(((flags>>9)&1U)==(id==0),53);
    if(id==1)atomic_store_explicit(&online,1,memory_order_seq_cst);
    uint64_t stage=0;
    for(unsigned round=0;round<ROUNDS;round++){
        uint64_t inc=round+1;
        tokens[id]=query(id);MUST(tokens[id]==(inc<<40|1),32);
        barrier(&stage);
        frozen_results[id]=frozen_claim(id,tokens[id]);
        barrier(&stage);
        if(id==0){
            MUST(tokens[0]==tokens[1],33);
            MUST((frozen_results[0]==B0+2*PAGE&&frozen_results[1]==STATUS(9))||(frozen_results[1]==B0+2*PAGE&&frozen_results[0]==STATUS(9)),34);
            state(UINT64_C(0x1750107),inc,1);MUST(owner[8]==tokens[0],35);
        }
        barrier(&stage);
        uint64_t addr=frozen_results[id],tok=tokens[id];
        if(addr==STATUS(9)){frozen_stale[id]++;tok=query(id);MUST(tok==(inc<<40|2),36);addr=frozen_claim(id,tok);MUST(addr==B0+3*PAGE,37);}
        claims[id]++;tokens[id]=tok;addresses[id]=addr;
        barrier(&stage);
        if(id==0){
            MUST(addresses[0]!=addresses[1]&&((addresses[0]==B0+2*PAGE&&addresses[1]==B0+3*PAGE)||(addresses[1]==B0+2*PAGE&&addresses[0]==B0+3*PAGE)),38);
            for(unsigned i=0;i<2;i++)MUST(owner[6+(addresses[i]-B0)/PAGE]==tokens[i],39);
            state(UINT64_C(0x274010f),inc,2);
        }
        barrier(&stage);
        uint64_t pattern=UINT64_C(0x89abcdef12345678)^((uint64_t)round<<8)^id;
        *(volatile uint64_t*)(uintptr_t)addr=pattern;
        barrier(&stage);
        MUST(*(volatile uint64_t*)(uintptr_t)addr==pattern,40);physical[id]++;
        uint64_t other_pattern=UINT64_C(0x89abcdef12345678)^((uint64_t)round<<8)^(id^1U);
        MUST(*(volatile uint64_t*)(uintptr_t)addresses[id^1U]==other_pattern,54);cross_reads[id]++;
        MUST(call(id,1,addr,tok,1)==STATUS(10),41);cancels[id]++;
        release(id,addr,tok);
        barrier(&stage);
        if(id==0)state(UINT64_C(0x4760103),inc,0);
        barrier(&stage);
        if(id==0){MUST(call(0,3,0,inc,0)==inc+1,42);recoveries++;state(PACK_INIT,inc+1,0);}
        barrier(&stage);
        stale(id,addr,tok);
        barrier(&stage);
        if(id==0)state(PACK_INIT,inc+1,0);
        barrier(&stage);
    }
}
void ap_done(unsigned id){MUST(id==1,43);atomic_store_explicit(&done,1,memory_order_seq_cst);}
void bsp_report(void){
    for(uint64_t i=0;!atomic_load(&done);i++){if(i>=LIMIT)fail(44);pause_cpu();}
    MUST(ids[0]==0&&ids[1]==UINT64_C(0x100000001),45);
    MUST(guard_faults[0]==2&&guard_faults[1]==2&&low_untouched_bytes[0]>0&&low_untouched_bytes[1]>0,46);
    MUST(claims[0]==ROUNDS&&claims[1]==ROUNDS&&releases[0]==ROUNDS&&releases[1]==ROUNDS&&frozen_stale[0]+frozen_stale[1]==ROUNDS,47);
    MUST(stales[0]==ROUNDS&&stales[1]==ROUNDS&&cancels[0]==ROUNDS&&cancels[1]==ROUNDS&&physical[0]==ROUNDS&&physical[1]==ROUNDS&&cross_reads[0]==ROUNDS&&cross_reads[1]==ROUNDS&&recoveries==ROUNDS,48);
    MUST(irq_total>=irq_inside&&irq_inside>=irq_nested_busy&&irq_nested_busy>0,49);
    state(PACK_INIT,ROUNDS+1,0);
    number("LEASESMP:BSP_ID=",ids[0]);number("LEASESMP:AP_ID=",ids[1]);number("LEASESMP:BARRIER=",atomic_load(&barrier_count));number("LEASESMP:BSP_MODE=",mode_checks[0]);number("LEASESMP:AP_MODE=",mode_checks[1]);
    number("LEASESMP:BSP_CALLS=",calls[0]);number("LEASESMP:AP_CALLS=",calls[1]);
    number("LEASESMP:CLAIMS=",claims[0]+claims[1]);number("LEASESMP:RELEASES=",releases[0]+releases[1]);number("LEASESMP:FROZEN_STALE=",frozen_stale[0]+frozen_stale[1]);
    number("LEASESMP:STALE=",stales[0]+stales[1]);number("LEASESMP:CANCEL=",cancels[0]+cancels[1]);number("LEASESMP:PHYSICAL=",physical[0]+physical[1]);number("LEASESMP:CROSS_READS=",cross_reads[0]+cross_reads[1]);number("LEASESMP:RECOVERY=",recoveries);number("LEASESMP:STATE=",state_checks);
    number("LEASESMP:QUERY_BUSY=",query_busy[0]+query_busy[1]);number("LEASESMP:CLAIM_BUSY=",claim_busy[0]+claim_busy[1]);number("LEASESMP:RELEASE_BUSY=",release_busy[0]+release_busy[1]);number("LEASESMP:STALE_BUSY=",stale_busy[0]+stale_busy[1]);
    number("LEASESMP:IRQ=",irq_total);number("LEASESMP:INSIDE=",irq_inside);number("LEASESMP:NESTED_BUSY=",irq_nested_busy);
    number("LEASESMP:BSP_GUARD=",guard_faults[0]);number("LEASESMP:AP_GUARD=",guard_faults[1]);number("LEASESMP:BSP_LOW=",low_untouched_bytes[0]);number("LEASESMP:AP_LOW=",low_untouched_bytes[1]);
    print("LEASESMP:PASS\n");debug_exit(0x10);for(;;)__asm__ volatile("hlt");
}
