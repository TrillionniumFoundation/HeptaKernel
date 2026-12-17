/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Pinned Linux PID1 supervisor for the unchanged raw NONBLOCK history observer.
 * The observer consumes only authored requests/payloads. Its real exit status,
 * raw output and both final files are collected without inserting answers.
 * This executable is only run inside the separately locked Linux QEMU guest.
 */
typedef unsigned long u64;
typedef long i64;
_Static_assert(sizeof(u64)==8 && sizeof(int)==4,"x86-64 Linux ABI");
static unsigned char observation[1048576],alpha[4096],beta[4096];
static int ports;
static long call(long n,long a,long b,long c,long d,long e,long f){
 register long r10 __asm__("r10")=d;
 register long r8 __asm__("r8")=e;
 register long r9 __asm__("r9")=f;
 __asm__ volatile("syscall":"+a"(n):"D"(a),"S"(b),"d"(c),"r"(r10),"r"(r8),"r"(r9):"rcx","r11","memory");
 return n;
}
static void message(const char *s){
 u64 n=0;while(s[n])n++;
 while(n){long r=call(1,1,(long)s,n,0,0,0);if(r<=0)return;s+=r;n-=(u64)r;}
}
static __attribute__((noreturn)) void finish(int ok){
 if(ports)__asm__ volatile("outl %%eax,%%dx"::"a"(ok?0x10:0x11),"d"((unsigned short)0xf4));
 call(60,125,0,0,0,0,0);
 for(;;)call(34,0,0,0,0,0,0);
}
static void need(int condition,const char *why){
 if(!condition){
  message("HEPTAKERNEL_NONBLOCK_PINNED_HISTORY COLLECTION_FAIL ");
  message(why);message("\n");finish(0);
 }
}
static void emit(const void *data,u64 bytes){
 const unsigned char *p=data;
 while(bytes--){__asm__ volatile("outb %0,$0xe8"::"a"(*p));p++;}
}
static u64 collect(long fd,unsigned char *data,u64 capacity){
 u64 info[18]={0};
 need(call(5,fd,(long)info,0,0,0,0)==0,"fstat");
 u64 bytes=info[6];
 need(bytes<=capacity,"file-size-bound");
 need(call(8,fd,0,0,0,0,0)==0,"rewind");
 u64 done=0;
 while(done<bytes){
  long got=call(0,fd,(long)(data+done),bytes-done,0,0,0);
  need(got>0 && (u64)got<=bytes-done,"readback");
  done+=(u64)got;
 }
 unsigned char extra;
 need(call(0,fd,(long)&extra,1,0,0,0)==0,"readback-extra");
 return bytes;
}
static long open_read(const char *path){
 long fd=call(257,-100,(long)path,0,0,0,0);
 need(fd>=0,"open-final-file");return fd;
}
__attribute__((noreturn)) void probe_main(void){
 /* Refuse ordinary host invocation before requesting either emulated port. */
 if(call(39,0,0,0,0,0,0)!=1)finish(0);
 long console=call(257,-100,(long)"/dev/console",2,0,0,0);
 if(console<0)finish(0);
 for(long fd=0;fd<3;fd++)need(call(33,console,fd,0,0,0,0)==fd,"console-dup");
 if(console>2)need(call(3,console,0,0,0,0,0)==0,"console-close");
 need(call(173,0xf4,4,1,0,0,0)==0,"emulated-exit-port");ports=1;
 need(call(173,0xe8,1,1,0,0,0)==0,"emulated-record-port");
 long input=open_read("/inputs.bin");
 long output=call(257,-100,(long)"/observation.bin",2|64|128,0600,0,0);
 need(output>=0 && output!=input,"observation-file");
 long child=call(57,0,0,0,0,0,0);
 need(child>=0,"fork");
 if(child==0){
  if(call(80,(long)"/work",0,0,0,0,0)!=0)call(60,125,0,0,0,0,0);
  if(call(33,input,0,0,0,0,0)!=0)call(60,125,0,0,0,0,0);
  if(call(33,output,1,0,0,0,0)!=1)call(60,125,0,0,0,0,0);
  for(long fd=3;fd<8;fd++)call(3,fd,0,0,0,0,0);
  const char *argv[]={"/observer",0};
  const char *envp[]={0};
  call(59,(long)argv[0],(long)argv,(long)envp,0,0,0);
  call(60,125,0,0,0,0,0);
  for(;;)call(34,0,0,0,0,0,0);
 }
 need(call(3,input,0,0,0,0,0)==0,"parent-input-close");
 int wait_status=0;
 long waited;
 do {waited=call(61,child,(long)&wait_status,0,0,0,0);} while(waited==-4);
 need(waited==child,"wait4");
 u64 observed=collect(output,observation,sizeof(observation));
 long alpha_fd=open_read("/work/alpha"),beta_fd=open_read("/work/beta");
 u64 alpha_bytes=collect(alpha_fd,alpha,sizeof(alpha));
 u64 beta_bytes=collect(beta_fd,beta,sizeof(beta));
 need(call(3,output,0,0,0,0,0)==0,"observation-close");
 need(call(3,alpha_fd,0,0,0,0,0)==0,"alpha-close");
 need(call(3,beta_fd,0,0,0,0,0)==0,"beta-close");
 u64 header[8]={1,(u64)child,(u64)waited,(u64)(unsigned)wait_status,
                observed,alpha_bytes,beta_bytes,0};
 emit("NBPIN001",8);emit(header,sizeof(header));
 emit(observation,observed);emit(alpha,alpha_bytes);emit(beta,beta_bytes);
 emit("NBPEND01",8);
 message("HEPTAKERNEL_NONBLOCK_PINNED_HISTORY COLLECTION_COMPLETE\n");
 finish(1);
}
__asm__(".global _start\n.type _start,@function\n_start:\nxor %rbp,%rbp\nand $-16,%rsp\ncall probe_main\nud2\n");
