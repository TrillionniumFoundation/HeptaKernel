/* SPDX-License-Identifier: GPL-2.0-only */
/* Independent Linux userspace collector. Inputs contain no expected results. */
typedef unsigned long u64;
typedef long s64;
#define LIMIT 4096UL
#define U64_MAX (~0UL)
struct operation {
    u64 nr,mode,append,cursor,logical_fd,address,count,offset,mapped_offset,backing_bytes;
};
struct observation {
    u64 phase;
    struct operation input;
    s64 result;
    u64 actual_fd,actual_address;
    s64 cursor,alias_cursor,flags,file_size,file_bytes;
    u64 changed_user_bytes,filesystem;
};
struct identity { u64 pid,cpuid7_ecx,cpuid80000008_eax,cmdline_bytes; char uts[392],cmdline[512]; };
_Static_assert(sizeof(struct operation)==80,"input ABI");
_Static_assert(sizeof(struct observation)==168,"output ABI");
_Static_assert(sizeof(struct identity)==936,"identity ABI");
static unsigned char original[LIMIT],user[LIMIT],backing[LIMIT+1];
static struct operation operation;
static struct observation observed;
static struct identity identity;
static int ports_ready;
static long call(long n,long a,long b,long c,long d,long e,long f)
{
    register long r10 __asm__("r10")=d;
    register long r8 __asm__("r8")=e;
    register long r9 __asm__("r9")=f;
    __asm__ volatile("syscall" : "+a"(n)
        : "D"(a),"S"(b),"d"(c),"r"(r10),"r"(r8),"r"(r9)
        : "rcx","r11","memory");
    return n;
}
static void copy(void *p,const void *s,u64 n)
{ unsigned char *q=p;const unsigned char *r=s;while(n--)*q++=*r++; }
static void text(const char *s)
{
    u64 n=0;while(s[n])++n;
    while(n){long r=call(1,1,(long)s,n,0,0,0);if(r<=0)break;s+=r;n-=r;}
}
static void emit(const void *data,u64 n)
{
    const unsigned char *p=data;
    while(n--){__asm__ volatile("outb %0,$0xe8"::"a"(*p));++p;}
}
static __attribute__((noreturn)) void finish(int okay)
{
    if(ports_ready)__asm__ volatile("outl %%eax,%%dx"::"a"(okay?0x10:0x11),"d"((unsigned short)0xf4));
    for(;;)call(34,0,0,0,0,0,0);
}
static __attribute__((noreturn)) void fatal(const char *stage)
{ text("HEPTAKERNEL_LINUX_IO_MATRIX FAIL ");text(stage);text("\n");finish(0); }
static void zero_result(long result,const char *stage) { if(result)fatal(stage); }
static void read_exact(long fd,void *data,u64 size)
{
    unsigned char *p=data;
    while(size){long n=call(0,fd,(long)p,size,0,0,0);if(n<=0)fatal("input-read");p+=n;size-=n;}
}
static void close_fd(long fd) { zero_result(call(3,fd,0,0,0,0,0),"close"); }
static void observe(u64 phase,long input)
{
    read_exact(input,&operation,sizeof(operation));
    const struct operation *o=&operation;
    if((o->nr!=0&&o->nr!=1&&o->nr!=17&&o->nr!=18)||o->mode<1||o->mode>3||
       (o->append!=0&&o->append!=1024)||o->backing_bytes>LIMIT||o->count>LIMIT||
       (o->logical_fd!=U64_MAX&&(unsigned int)o->logical_fd!=0)||
       (o->mapped_offset!=U64_MAX&&(o->mapped_offset>=LIMIT||o->count>LIMIT-o->mapped_offset)))
        fatal("input-shape");
    read_exact(input,backing,o->backing_bytes);
    long keeper=call(319,(long)"hepta-io-matrix",1,0,0,0,0);
    if(keeper<0)fatal("memfd");
    if(call(18,keeper,(long)backing,o->backing_bytes,0,0,0)!=(long)o->backing_bytes)fatal("seed");
    char path[64]="/proc/self/fd/",digits[24];unsigned at=0,end=14;u64 value=keeper;
    do {digits[at++]=(char)('0'+value%10);value/=10;} while(value);
    while(at)path[end++]=digits[--at];path[end]=0;
    long fd=call(257,-100,(long)path,(o->mode-1)|o->append|02000000,0,0,0);
    if(fd<0)fatal("reopen");
    long alias=call(32,fd,0,0,0,0,0);if(alias<0)fatal("dup");
    if(call(8,fd,o->cursor,0,0,0,0)!=(s64)o->cursor)fatal("cursor-setup");
    copy(user,original,LIMIT);
    u64 actual_fd=o->logical_fd==U64_MAX?U64_MAX:o->logical_fd|(u64)fd;
    u64 actual_address=o->mapped_offset==U64_MAX?o->address:(u64)(user+o->mapped_offset);
    observed.phase=phase;observed.input=*o;
    observed.result=call(o->nr,actual_fd,actual_address,o->count,o->offset,0,0);
    observed.actual_fd=actual_fd;observed.actual_address=actual_address;
    observed.cursor=call(8,fd,0,1,0,0,0);observed.alias_cursor=call(8,alias,0,1,0,0,0);
    observed.flags=call(72,fd,3,0,0,0,0);
    u64 statbuf[32]={0},statfs[32]={0};
    zero_result(call(5,keeper,(long)statbuf,0,0,0,0),"fstat");
    zero_result(call(138,keeper,(long)statfs,0,0,0,0),"fstatfs");
    observed.file_size=(s64)statbuf[6];observed.filesystem=statfs[0];
    observed.file_bytes=call(17,keeper,(long)backing,LIMIT+1,0,0,0);
    if(observed.file_bytes<0||observed.file_bytes>LIMIT+1)fatal("file-readback");
    observed.changed_user_bytes=0;
    for(u64 i=0;i<LIMIT;++i)if(user[i]!=original[i])++observed.changed_user_bytes;
    emit(&observed,sizeof(observed));
    /* Lossless sorted differences reconstruct all 4 KiB against original input. */
    for(unsigned i=0;i<LIMIT;++i)if(user[i]!=original[i]){
        unsigned record=i|((unsigned)user[i]<<16);emit(&record,sizeof(record));
    }
    emit(backing,(u64)observed.file_bytes);
    close_fd(alias);close_fd(fd);close_fd(keeper);
}
__attribute__((noreturn)) void probe_main(void)
{
    identity.pid=call(39,0,0,0,0,0,0);
    if(identity.pid!=1){call(60,78,0,0,0,0,0);for(;;){}}
    long console=call(257,-100,(long)"/dev/console",2,0,0,0);if(console<0)finish(0);
    for(int i=0;i<3;++i)if(call(33,console,i,0,0,0,0)!=i)fatal("console-dup");
    if(console>2)close_fd(console);
    zero_result(call(173,0xf4,4,1,0,0,0),"ioperm-exit");ports_ready=1;
    zero_result(call(173,0xe8,1,1,0,0,0),"ioperm-record");
    zero_result(call(63,(long)identity.uts,0,0,0,0,0),"uname");
    unsigned a=7,b,c=0,d;
    __asm__ volatile("cpuid":"+a"(a),"=b"(b),"+c"(c),"=d"(d));identity.cpuid7_ecx=c;
    a=0x80000008U;__asm__ volatile("cpuid":"+a"(a),"=b"(b),"=c"(c),"=d"(d));identity.cpuid80000008_eax=a;
    zero_result(call(165,(long)"proc",(long)"/proc",(long)"proc",0,0,0),"mount-proc");
    long command=call(257,-100,(long)"/proc/cmdline",0,0,0,0);if(command<0)fatal("cmdline-open");
    long n=call(0,command,(long)identity.cmdline,sizeof(identity.cmdline)-1,0,0,0);
    if(n<0)fatal("cmdline-read");identity.cmdline_bytes=n;close_fd(command);
    long input=call(257,-100,(long)"/inputs.bin",0,0,0,0);if(input<0)fatal("input-open");
    u64 header[5];read_exact(input,header,sizeof(header));
    const char magic[8]="LIO734I1";
    for(unsigned i=0;i<8;++i)if(((char *)header)[i]!=magic[i])fatal("input-magic");
    if(header[1]!=1||!header[2]||header[2]>10000||header[3]!=sizeof(operation)||header[4]!=LIMIT)fatal("input-header");
    read_exact(input,original,LIMIT);
    u64 output[6]={0,1,header[2],sizeof(struct operation),sizeof(struct observation),sizeof(identity)};
    copy(output,"LIO734O1",8);emit(output,sizeof(output));emit(&identity,sizeof(identity));
    for(u64 i=0;i<header[2];++i)observe(i,input);
    unsigned char extra;if(call(0,input,(long)&extra,1,0,0,0)!=0)fatal("input-extra");close_fd(input);
    emit("LIOEND01",8);text("HEPTAKERNEL_LINUX_IO_MATRIX COMPLETE\n");finish(1);
}
__asm__(".global _start\n.type _start,@function\n_start:\n"
        "xor %rbp,%rbp\nand $-16,%rsp\ncall probe_main\nud2\n");
