// SPDX-License-Identifier: GPL-2.0-only
// Metadata-only two-CPU observer with prior fixed BSP PIT IRQ transport.
#include <stdint.h>
#include <stddef.h>
#include <stdatomic.h>
#define ROUNDS 64
#define LIMIT UINT64_C(10000000)
#define B0 UINT64_C(0x800000)
#define B1 UINT64_C(0x900000)
#define PAGE UINT64_C(4096)
#define GUARD UINT64_C(0xa55aa55a5aa55aa5)
#define CAPACITY 8256
#define PAGES 1024
#define RESERVED 8
#define BUSY UINT32_C(0x80000007)
#define MAGIC UINT64_C(0x314d4d504b484941)
static struct {uint64_t pre;uint64_t words[CAPACITY/8];uint64_t post;} state={GUARD,{0},GUARD};
extern uint64_t guard_faults[2],low_untouched_bytes[2];
extern unsigned char ap_trampoline_start[],ap_trampoline_end[],tables[],idt[],gdt[],gdt_end[];
extern uint64_t smp_native_call(uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t);
extern uintptr_t default_pmm_owner_fixture_address(void);
extern unsigned char default_core_text_start[],default_core_text_end[];
static uint64_t irq_total_calls,irq_core_calls,irq_busy_calls;
static _Atomic uint64_t online,done,barrier_count,attempts,accepted,busy;
static _Atomic unsigned live[PAGES];
static uint64_t ids[2],mode_checks[2],claims[2],releases[2],double_frees[2],checks,partial_rollbacks;
static uint64_t snapshot[CAPACITY/8];
static inline void pause_cpu(void){__asm__ volatile("pause" ::: "memory");}
static inline void out8(uint16_t port,uint8_t value){__asm__ volatile("outb %0,%1"::"a"(value),"Nd"(port));}
static inline uint8_t in8(uint16_t port){uint8_t v;__asm__ volatile("inb %1,%0":"=a"(v):"Nd"(port));return v;}
static inline void debug_exit(uint32_t value){__asm__ volatile("outl %0,$0xf4"::"a"(value));}
static void print(const char *s){while(*s)out8(0xe9,(uint8_t)*s++);}
static void number(const char *label,uint64_t n){print(label);for(int shift=60;shift>=0;shift-=4){unsigned v=(n>>shift)&15;out8(0xe9,v<10?'0'+v:'a'+v-10);}out8(0xe9,'\n');}
static __attribute__((noreturn)) void fail(unsigned code){__asm__ volatile("cli");number("DEFAULTPMMIRQ:ERROR=",code);print("DEFAULTPMMIRQ:FAIL\n");debug_exit(0x11);for(;;)__asm__ volatile("hlt");}
#define MUST(x,n) do{if(!(x))fail(n);}while(0)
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
    // Same fixed legacy virtual-wire PIT setup as the qualified compact SMP observer.
    *lapic(0x350)=0x700;
    out8(0x21,0xff);out8(0xa1,0xff);
    out8(0x20,0x11);out8(0xa0,0x11);out8(0x21,0x20);out8(0xa1,0x28);out8(0x21,4);out8(0xa1,2);out8(0x21,1);out8(0xa1,1);
    out8(0x43,0x34);out8(0x40,119);out8(0x40,0);
#ifdef DEFAULT_NO_IRQ
    out8(0x21,0xff);
#else
    out8(0x21,0xfe);
#endif
    out8(0xa1,0xff);
}
/* The original core is reachable only under this CPU's wrapper lease.
 * IRQ outside the exact core interval is not evidence of owner admission. */
void default_irq_observe(uint64_t rip){
    irq_total_calls++;
    if(rip<(uintptr_t)default_core_text_start||rip>=(uintptr_t)default_core_text_end)return;
    irq_core_calls++;
    volatile uint64_t *d=(volatile uint64_t*)default_pmm_owner_fixture_address();
    uint64_t before[5];for(unsigned i=0;i<5;i++)before[i]=d[(int)i-1];
    MUST(before[0]==GUARD&&before[4]==GUARD&&(before[1]&1023)==3&&before[2]==(uintptr_t)state.words&&before[3]==CAPACITY,90);
    uint64_t before_state[CAPACITY/8];volatile uint64_t *w=state.words;
    for(unsigned i=0;i<CAPACITY/8;i++)before_state[i]=w[i];
    struct {uint64_t pre,words[4],post;} req={GUARD,{3,0,0,0},GUARD};
    struct {uint64_t pre,words[2],post;} rep={GUARD,{UINT64_MAX,UINT64_MAX},GUARD};
    uint64_t rc=smp_native_call((uintptr_t)req.words,32,(uintptr_t)rep.words,16,(uintptr_t)state.words,CAPACITY);
#ifdef DEFAULT_IRQ_WRONG_REPLY
    rep.words[0]=0;
#endif
    MUST(rc==BUSY&&req.pre==GUARD&&req.post==GUARD&&req.words[0]==3&&!req.words[1]&&!req.words[2]&&!req.words[3]&&rep.pre==GUARD&&rep.post==GUARD&&rep.words[0]==UINT64_MAX&&rep.words[1]==UINT64_MAX,91);
    for(unsigned i=0;i<5;i++)MUST(before[i]==d[(int)i-1],92);
    for(unsigned i=0;i<CAPACITY/8;i++)MUST(before_state[i]==w[i],93);
    MUST(state.pre==GUARD&&state.post==GUARD,94);irq_busy_calls++;
}
struct response {uint64_t status,value;};
static struct response call(uint64_t op,uint64_t a,uint64_t b,uint64_t c){
    for(uint64_t i=0;i<LIMIT;i++){
        struct {uint64_t pre,words[4],post;} req={GUARD,{op,a,b,c},GUARD};
        struct {uint64_t pre,words[2],post;} rep={GUARD,{UINT64_MAX,UINT64_MAX},GUARD};
        atomic_fetch_add(&attempts,1);
        uint64_t rc=smp_native_call((uintptr_t)req.words,32,(uintptr_t)rep.words,16,(uintptr_t)state.words,CAPACITY);
        MUST(req.pre==GUARD&&req.post==GUARD&&req.words[0]==op&&req.words[1]==a&&req.words[2]==b&&req.words[3]==c&&rep.pre==GUARD&&rep.post==GUARD,60);
        if(rc==BUSY){MUST(rep.words[0]==UINT64_MAX&&rep.words[1]==UINT64_MAX,61);atomic_fetch_add(&busy,1);pause_cpu();continue;}
        MUST(rc==rep.words[0]&&rc<9,62);atomic_fetch_add(&accepted,1);return (struct response){rc,rep.words[1]};
    }
    fail(63);
}
static void barrier(uint64_t *stage){uint64_t target=2*(++*stage);atomic_fetch_add(&barrier_count,1);for(uint64_t i=0;atomic_load(&barrier_count)<target;i++){if(i>=LIMIT)fail(64);pause_cpu();}}
static void verify_state(unsigned extra){
    uint64_t *w=state.words;MUST(state.pre==GUARD&&state.post==GUARD&&w[0]==MAGIC&&w[1]==PAGES&&w[2]==B0&&w[3]==RESERVED&&w[4]==PAGES-RESERVED-extra&&!w[5]&&!w[6]&&!w[7],65);
    const unsigned char *bm=(const unsigned char*)w+64;
    for(unsigned i=0;i<PAGES;i++)MUST(((bm[i/8]>>(i%8))&1)==(i<RESERVED||atomic_load(&live[i])!=0),66);
    for(unsigned i=64+PAGES/8;i<CAPACITY;i++)MUST(((const unsigned char*)w)[i]==0,67);
    uint64_t *d=(uint64_t*)default_pmm_owner_fixture_address();MUST(d[-1]==GUARD&&d[3]==GUARD&&!(d[0]&1023)&&!d[1]&&!d[2]&&(d[0]>>10)==atomic_load(&accepted),68);checks++;
}
void smp_worker(unsigned id){
    MUST(id<2,69);verify_cpu(id);uint64_t flags;__asm__ volatile("pushfq;popq %0":"=r"(flags));MUST(((flags>>9)&1U)==(id==0),70);
    if(id==1)atomic_store(&online,1);
    uint64_t stage=0;
    if(!id){struct response r=call(0,PAGES,B0,RESERVED);MUST(!r.status&&r.value==PAGES-RESERVED,71);verify_state(0);}
    barrier(&stage);
    for(unsigned i=0;i<ROUNDS;i++){
        barrier(&stage);struct response r=call(4,2,1,0);MUST(!r.status&&r.value>=B0+RESERVED*PAGE&&r.value<B0+(PAGES-1)*PAGE&&!(r.value%PAGE),72);
        unsigned n=(r.value-B0)/PAGE;for(unsigned j=0;j<2;j++){unsigned z=0;MUST(atomic_compare_exchange_strong(&live[n+j],&z,id+1),73);}claims[id]++;
        barrier(&stage);if(!id)verify_state(4);barrier(&stage);
        for(unsigned j=0;j<2;j++){unsigned z=id+1;MUST(atomic_compare_exchange_strong(&live[n+j],&z,0),74);}
        struct response rel=call(5,r.value,2,0);MUST(!rel.status&&!rel.value,75);releases[id]++;
        barrier(&stage);if(!id)verify_state(0);barrier(&stage);
        rel=call(5,r.value,2,0);MUST(rel.status==7&&!rel.value,76);double_frees[id]++;barrier(&stage);if(!id)verify_state(0);barrier(&stage);
    }
    // One CPU verifies rejected partial-double-free preserves every byte;
    // the other CPU remains at the barrier, not an unobserved concurrent writer.
    barrier(&stage);
    if(!id){
        struct response a=call(4,2,1,0);MUST(!a.status,81);
        unsigned n=(a.value-B0)/PAGE;MUST(n==RESERVED,82);atomic_store(&live[n],1);atomic_store(&live[n+1],1);
        struct response b=call(2,a.value,0,0);MUST(!b.status&&!b.value,83);atomic_store(&live[n],0);verify_state(1);
        for(unsigned i=0;i<CAPACITY/8;i++)snapshot[i]=state.words[i];
        b=call(5,a.value,2,0);MUST(b.status==7&&!b.value,84);
        for(unsigned i=0;i<CAPACITY/8;i++)MUST(snapshot[i]==state.words[i],85);
        partial_rollbacks++;b=call(2,a.value+PAGE,0,0);MUST(!b.status&&!b.value,86);atomic_store(&live[n+1],0);verify_state(0);
    }
    barrier(&stage);
}
void ap_done(unsigned id){MUST(id==1,77);atomic_store(&done,1);}
void bsp_report(void){for(uint64_t i=0;!atomic_load(&done);i++){if(i>=LIMIT)fail(78);pause_cpu();}
    MUST(ids[0]==0&&ids[1]==UINT64_C(0x100000001)&&guard_faults[0]==2&&guard_faults[1]==2&&low_untouched_bytes[0]>0&&low_untouched_bytes[1]>0,79);
    MUST(claims[0]==ROUNDS&&claims[1]==ROUNDS&&releases[0]==ROUNDS&&releases[1]==ROUNDS&&double_frees[0]==ROUNDS&&double_frees[1]==ROUNDS,80);
    MUST(irq_total_calls>=irq_core_calls&&irq_core_calls==irq_busy_calls&&irq_busy_calls>0,95);
    verify_state(0);number("DEFAULTPMMIRQ:IRQ_TOTAL=",irq_total_calls);number("DEFAULTPMMIRQ:IRQ_CORE=",irq_core_calls);number("DEFAULTPMMIRQ:IRQ_BUSY=",irq_busy_calls);number("DEFAULTPMMIRQ:BSP_ID=",ids[0]);number("DEFAULTPMMIRQ:AP_ID=",ids[1]);number("DEFAULTPMMIRQ:ATTEMPTS=",atomic_load(&attempts));number("DEFAULTPMMIRQ:ACCEPTED=",atomic_load(&accepted));number("DEFAULTPMMIRQ:BUSY=",atomic_load(&busy));number("DEFAULTPMMIRQ:CLAIMS=",claims[0]+claims[1]);number("DEFAULTPMMIRQ:RELEASES=",releases[0]+releases[1]);number("DEFAULTPMMIRQ:DOUBLE_FREE=",double_frees[0]+double_frees[1]);number("DEFAULTPMMIRQ:CHECKS=",checks);number("DEFAULTPMMIRQ:PARTIAL_ROLLBACK=",partial_rollbacks);number("DEFAULTPMMIRQ:BSP_LOW=",low_untouched_bytes[0]);number("DEFAULTPMMIRQ:AP_LOW=",low_untouched_bytes[1]);print("DEFAULTPMMIRQ:PASS\n");debug_exit(0x10);for(;;)__asm__ volatile("hlt");}
