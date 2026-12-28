/* SPDX-License-Identifier: GPL-2.0-only
 * Isolated non-HIA caller/observer. It never implements an HIA provider.
 * Every authority-bearing record below is produced by the original HIA graph
 * from the actual Multiboot low memory, then retained through the experiment.
 */
typedef unsigned long long u64;
typedef unsigned char u8;
#define ALIGNED(n) __attribute__((aligned(n)))
#define NOINLINE __attribute__((noinline))
#define LENGTH 1339392ULL
#define BASE ((volatile u8 *)0x620000ULL)
#define NX (1ULL << 63)
#define DECL3(n) extern u64 n(const void *,u64,void *,u64,void *,u64)
#define DECL2(n) extern u64 n(const void *,u64,void *,u64)
DECL3(native_disk_boot_memory);
DECL3(native_default_task_pool_pair_init);
DECL3(native_default_task_pool_pair_validate);
DECL3(native_disk_init_directory_workspace327_claim);
DECL2(native_directory_workspace327_admit);
DECL2(native_default_task_domain_owner_init);
DECL3(native_default_task_pair_owner_check);
DECL3(native_default_task_domain_paging_init);
DECL3(native_directory_workspace327_mapping_prepare);
DECL3(native_directory_workspace327_mapping_check);
DECL2(native_directory_workspace327_retirement_check);
DECL3(native_directory_workspace327_retirement_prepare);
DECL3(native_directory_workspace327_retirement_validate);
extern u64 directory327_alias_retire(u64,u64,u64,u64);
extern u64 directory327_activate(u64,u64,u64,u64);
extern u64 directory327_lease(u64,u64,u64,u64);
extern u64 probe_read(u64),probe_nx(u64);
extern u64 multiboot_magic,multiboot_info,probe_cr2,probe_error,probe_rip;
extern u8 resident_end[],bootstrap_root[],stack_bottom[],stack_top[];

u8 boot[16384] ALIGNED(64);
u8 pool_work[53504] ALIGNED(64);
u8 pair[49408] ALIGNED(64);
u8 claim[24640] ALIGNED(64);
u8 contexts[2][122880] ALIGNED(4096);
u8 images[2][28672] ALIGNED(4096);
u8 copies[2][8192] ALIGNED(4096);
u8 guards[2][4096] ALIGNED(4096);
u64 configs[2][8] ALIGNED(64);
u8 ramwork[24576] ALIGNED(64);
u8 mapping_input[221696] ALIGNED(64);
u8 mapping_record[271104] ALIGNED(64);
u8 phase_input[320320] ALIGNED(64);
u8 retirement_record[369728] ALIGNED(64);
u64 before_tables[2][3072] ALIGNED(4096);
u64 candidate_tables[2][3072] ALIGNED(4096);
u64 lease_config[16] ALIGNED(64);
u64 lease_state[32] ALIGNED(64);
struct event { u64 id,result,wanted,cr3_before,cr3_after,token_before,token_after,complete;
               u64 cr0,cr4,efer,rflags;
               u8 state_before[256],state_after[256]; };
struct observation { u64 magic,version,events,faults,done,failed,zero_bytes,pattern_checks;
 u64 root0,root1,ref0,ref1,claim_address,config_address,state_address,end;
 u64 rows[32][4]; struct event event[64]; };
struct observation observations ALIGNED(64);
u64 active_event;

NOINLINE u64 read_cr3(void) { u64 x; __asm__ volatile("mov %%cr3,%0":"=r"(x)); return x; }
NOINLINE void switch_root(void *p) { __asm__ volatile("mov %0,%%cr3"::"r"((u64)p):"memory"); }
NOINLINE void bytes_copy(void *d,const void *s,u64 n) {
 volatile u8 *dst=d; const volatile u8 *src=s;
 for (u64 i=0;i<n;i++) dst[i]=src[i];
}
NOINLINE void emit(const char *p) { for (;*p;p++) __asm__ volatile("outb %0,$0xe9"::"a"(*p)); }
NOINLINE void fatal(u64 reason) {
 observations.failed=reason; emit("D327:FAIL\n"); __builtin_trap();
}
NOINLINE void require(u64 value,u64 reason) { if (!value) fatal(reason); }
NOINLINE void begin(u64 id,u64 wanted) {
 require(observations.events<64,9000); active_event=observations.events++;
 struct event *e=&observations.event[active_event]; e->id=id; e->wanted=wanted;
 e->cr3_before=read_cr3(); e->token_before=lease_state[8];
 __asm__ volatile("mov %%cr0,%0":"=r"(e->cr0));
 __asm__ volatile("mov %%cr4,%0":"=r"(e->cr4));
 __asm__ volatile("pushfq;popq %0":"=r"(e->rflags)::"memory");
 unsigned int lo,hi;__asm__ volatile("rdmsr":"=a"(lo),"=d"(hi):"c"(0xc0000080));
 e->efer=((u64)hi<<32)|lo;
 bytes_copy(e->state_before,lease_state,256);
}
NOINLINE void end(u64 result) {
 struct event *e=&observations.event[active_event]; e->result=result;
 e->cr3_after=read_cr3(); e->token_after=lease_state[8];
 bytes_copy(e->state_after,lease_state,256); e->complete=1;
 require(result==e->wanted,10000+e->id);
 require(e->cr3_before==e->cr3_after,11000+e->id);
}
#define CALL(id,expr,want) do { begin((id),(u64)(want)); end((expr)); } while(0)
NOINLINE u64 payload_byte(u64 i) { return (i*37+11)&255; }
NOINLINE void pattern_check(void) {
 for (u64 i=0;i<LENGTH;i++) require(BASE[i]==payload_byte(i),12000);
 observations.pattern_checks++;
}
NOINLINE void lease_call(u64 id,u64 expected,u64 operation,u64 wanted) {
 CALL(id,directory327_lease((u64)lease_config,(u64)lease_state,expected,operation),wanted);
 pattern_check();
}
NOINLINE void hardware_fault(u64 address,u64 fetch) {
 u64 got=fetch?probe_nx(address):probe_read(address);
 require(got==1,13000); require(observations.faults<32,13001);
 u64 *r=observations.rows[observations.faults++];
 r[0]=probe_cr2;r[1]=probe_error;r[2]=probe_rip;r[3]=read_cr3();
 require(probe_cr2==address,13002);
 require(fetch?((probe_error&31)==17):((probe_error&31)==0),13003);
}
NOINLINE void phase_snapshot(u64 phase) {
 u64 *h=(u64 *)phase_input; h[0]=3551430469906352968ULL;
 h[1]=1;h[2]=320320;h[3]=phase;h[4]=phase;h[5]=24576;h[6]=2;h[7]=0;
 bytes_copy(phase_input+64,mapping_record,271104);
 bytes_copy(phase_input+271168,images[0],24576);
 bytes_copy(phase_input+295744,images[1],24576);
}
NOINLINE void directory327_guest_main(void) {
 observations.magic=0x3156473732334b48ULL;observations.version=1;
 observations.root0=(u64)images[0];observations.root1=(u64)images[1];
 observations.ref0=(u64)candidate_tables[0];observations.ref1=(u64)candidate_tables[1];
 observations.claim_address=(u64)claim;observations.config_address=(u64)lease_config;
 observations.state_address=(u64)lease_state;observations.end=(u64)resident_end;
 emit("D327:BOOT\n");
 ((u64 *)boot)[0]=multiboot_magic;((u64 *)boot)[1]=multiboot_info;
 ((u64 *)boot)[2]=0x100000;((u64 *)boot)[3]=(u64)resident_end;
 CALL(1,native_disk_boot_memory(0,1048576,resident_end,0x5df000-(u64)resident_end,boot,16384),0);
 CALL(2,native_default_task_pool_pair_init(boot,16384,pool_work,53504,pair,49408),0);
 CALL(3,native_default_task_pool_pair_validate(boot,16384,pair,49408,pool_work,53504),0);
 CALL(4,native_directory_workspace327_admit(boot,16384,ramwork,24576),0);
 /* Test initialization only after actual RAM admission. */
 for(u64 i=0;i<LENGTH;i++) BASE[i]=0xa7;
 CALL(5,native_disk_init_directory_workspace327_claim(boot,16384,claim,24640,(void *)BASE,LENGTH),0);
 for(u64 i=0;i<LENGTH;i++) require(BASE[i]==0,14000);
 observations.zero_bytes=LENGTH;
 CALL(6,native_disk_init_directory_workspace327_claim(boot,16384,claim,24640,(void *)BASE,LENGTH),-16);
 for(u64 task=0;task<2;task++) {
  bytes_copy(contexts[task]+40960,pair+(task?33024:16640),16384);
  CALL(10+task,native_default_task_domain_owner_init(contexts[task]+40960,16384,contexts[task]+4096,4640),0);
  configs[task][0]=1;configs[task][1]=0x100000;configs[task][2]=(u64)resident_end;
  configs[task][3]=(u64)images[task];configs[task][4]=(u64)copies[task];
  configs[task][5]=(u64)guards[task];configs[task][6]=(u64)contexts[task];configs[task][7]=task;
  CALL(12+task,native_default_task_domain_paging_init(configs[task],64,contexts[task],65600,images[task],24704),0);
  for(u64 role=0;role<6;role++) {
   u64 phys=((u64 *)(contexts[task]+40960+128))[role];
   volatile u64 *p=(void *)phys;
   for(u64 q=0;q<512;q++) p[q]=0x5245414c00000000ULL+(task<<20)+(role<<12)+q;
  }
 }
 CALL(14,native_default_task_pair_owner_check(pair,49408,contexts[0]+4096,4640,contexts[1]+4096,4640),0);
 bytes_copy(mapping_input,boot,16384);bytes_copy(mapping_input+16384,claim+64,24576);
 for(u64 task=0;task<2;task++) {
  u64 at=task?131328:40960;
  bytes_copy(mapping_input+at,configs[task],64);
  bytes_copy(mapping_input+at+64,contexts[task],65600);
  bytes_copy(mapping_input+at+65664,images[task],24704);
 }
 CALL(15,native_directory_workspace327_mapping_prepare(mapping_input,221696,mapping_record,271104,ramwork,24576),0);
 CALL(16,native_directory_workspace327_mapping_check(mapping_input,221696,mapping_record,271104,ramwork,24576),0);
 phase_snapshot(0);
 CALL(17,native_directory_workspace327_retirement_check(phase_input,320320,ramwork,24576),0);
 emit("D327:OWNED\n");
 for(u64 task=0;task<2;task++) {
  bytes_copy(before_tables[task],images[task],24576);
  bytes_copy(candidate_tables[task],images[task],24576);
  for(u64 w=1552;w<1557;w++) candidate_tables[task][w]=0;
  switch_root(images[task]);
  for(u64 role=0;role<6;role++) {
   u64 virt=role==0?0x40000000:(role==1?0x40002000:0x40004000+(role-2)*4096);
   require(*(volatile u64 *)virt==0x5245414c00000000ULL+(task<<20)+(role<<12),15000+role);
  }
  for(u64 alias=0;alias<5;alias++) {
   u64 role=alias?alias+1:0;
   require(*(volatile u64 *)(0x610000+alias*4096)==0x5245414c00000000ULL+(task<<20)+(role<<12),15100+alias);
  }
  CALL(20+task,directory327_alias_retire((u64)images[task],(u64)before_tables[task],(u64)candidate_tables[task],(u64)resident_end),0);
  for(u64 alias=0;alias<5;alias++) hardware_fault(0x610000+alias*4096,0);
 }
 phase_snapshot(1);
 CALL(22,native_directory_workspace327_retirement_check(phase_input,320320,ramwork,24576),0);
 CALL(23,native_directory_workspace327_retirement_prepare(phase_input,320320,retirement_record,369728,ramwork,24576),0);
 CALL(24,native_directory_workspace327_retirement_validate(phase_input,320320,retirement_record,369728,ramwork,24576),0);
 for(u64 task=0;task<2;task++) {
  bytes_copy(before_tables[task],images[task],24576);
  bytes_copy(candidate_tables[task],retirement_record+(task?345152:320576),24576);
  switch_root(images[task]);
  CALL(25+task,directory327_activate((u64)images[task],(u64)before_tables[task],(u64)candidate_tables[task],(u64)resident_end),0);
  for(u64 i=0;i<LENGTH;i++) require(BASE[i]==0,16000);
  hardware_fault(0x61f000,0);hardware_fault(0x767000,0);hardware_fault(0x620000,1);
 }
 for(u64 i=0;i<LENGTH;i++) BASE[i]=(u8)payload_byte(i);
 lease_config[0]=0x3143373233444b48ULL;lease_config[1]=1;lease_config[2]=(u64)resident_end;
 lease_config[3]=(u64)images[0];lease_config[4]=(u64)images[1];
 lease_config[5]=(u64)candidate_tables[0];lease_config[6]=(u64)candidate_tables[1];
 lease_config[7]=(u64)claim;lease_config[8]=0x620000;lease_config[9]=LENGTH;
 lease_config[10]=1336192;lease_config[11]=0x61f000;lease_config[12]=0x767000;
 lease_config[13]=(u64)lease_state;
 switch_root(images[0]);
 lease_call(30,0,1,-5);lease_call(31,1,0,-22);lease_call(32,0,0,0);
 lease_call(33,0,0,-16);lease_call(34,0,4,-22);
 lease_call(35,0,1,0);lease_call(36,1,2,0);lease_call(37,0,1,-11);
 switch_root(images[1]);
 lease_call(38,1,2,-11);lease_call(39,1,3,-11);lease_call(40,0,1,-11);
 switch_root(images[0]);lease_call(41,1,3,0);lease_call(42,1,2,-11);
 switch_root(images[1]);lease_call(43,4,1,0);lease_call(44,7,2,0);
 switch_root(images[0]);lease_call(45,7,3,-11);
 switch_root(images[1]);lease_call(46,7,3,0);
 switch_root(images[0]);lease_call(47,8,1,0);
 /* These isolated negative probes restore private input after each call.
  * Inputs remain immutable during every provider invocation. */
 candidate_tables[1][3071]=1;lease_call(48,9,2,-5);candidate_tables[1][3071]=0;
 ((u64 *)claim)[0]=4;lease_call(49,9,2,-5);((u64 *)claim)[0]=3;
 switch_root(bootstrap_root);lease_call(50,9,2,-11);switch_root(images[0]);
 __asm__ volatile("sti":::"memory");lease_call(51,9,2,-16);__asm__ volatile("cli":::"memory");
 u64 cr0;__asm__ volatile("mov %%cr0,%0":"=r"(cr0));
 __asm__ volatile("mov %0,%%cr0"::"r"(cr0&~0x10000ULL):"memory");
 lease_call(52,9,2,-22);__asm__ volatile("mov %0,%%cr0"::"r"(cr0):"memory");
 lease_call(53,~3ULL,1,-75);lease_call(54,9,1,-22);lease_call(55,9,3,0);
 switch_root(images[1]);lease_call(56,12,1,0);lease_call(57,15,2,0);lease_call(58,15,3,0);
 require(lease_state[8]==16,17000);pattern_check();observations.done=1;emit("D327:DONE\n");
}
