/* SPDX-License-Identifier: GPL-2.0-only */
/* Independent Linux reference userspace. No modeled outputs enter the VM. */
typedef unsigned long u64;
typedef long s64;
#define PAGE 4096UL
#define BASE 0x600000UL
struct input_case {
    u64 number, fd, pointer, count, mode, flags, cursor, size, offset, pos_h;
    unsigned char file[PAGE], page[PAGE];
};
struct metadata {
    u64 index, arguments[10];
    s64 actual_fd, opened_fd, alias_fd, seed_write, seed_close, initial_seek;
    s64 fd_flags, alias_flags, fd_status, alias_status;
};
_Static_assert(sizeof(struct input_case)==8272, "input ABI");
_Static_assert(sizeof(struct metadata)==168, "metadata ABI");
static struct input_case selected;
static struct metadata metadata;
static unsigned char contents[8193];
static char uts[390];
static int ports_ready;
static u64 completed;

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
static void copy(void *destination,const void *source,u64 length)
{unsigned char *d=destination;const unsigned char *s=source;while(length--)*d++=*s++;}
static void zero(void *destination,u64 length)
{unsigned char *d=destination;while(length--)*d++=0;}
static void text(const char *s)
{
    long length=0,done=0;while(s[length])++length;
    while(done<length){long n=call(1,1,(long)(s+done),length-done,0,0,0);if(n<=0)break;done+=n;}
}
static void number(s64 n)
{
    char buffer[32];unsigned at=31;u64 value=n<0?(u64)(-(n+1))+1:(u64)n;buffer[at]=0;
    do{buffer[--at]=(char)('0'+value%10);value/=10;}while(value);
    if(n<0)buffer[--at]='-';
    text(buffer+at);
}
static void emit(const void *data,u64 size,unsigned short port)
{
    const unsigned char *at=data;
    while(size--)__asm__ volatile("outb %0,%1"::"a"(*at++),"d"(port));
}
static __attribute__((noreturn)) void finish(int complete)
{
    if(ports_ready)__asm__ volatile("outl %%eax,%%dx"::"a"(complete?0x10:0x11),"d"((unsigned short)0xf4));
    for(;;)call(34,0,0,0,0,0,0);
}
static void setup(const char *name,long result)
{
    text("HEPTAKERNEL_LINUX_PREADV {\"kind\":\"setup\",\"name\":\"");text(name);
    text("\",\"result\":");number(result);text("}\n");
}
static __attribute__((noreturn)) void fatal(const char *stage,long result)
{
    text("HEPTAKERNEL_LINUX_PREADV {\"kind\":\"summary\",\"status\":\"FAIL\",\"stage\":\"");
    text(stage);text("\",\"result\":");number(result);text(",\"records\":");number(completed);text("}\n");
    finish(0);
}
static void require(const char *stage,long result,long expected)
{setup(stage,result);if(result!=expected)fatal(stage,result);}
static void input(long fd,void *buffer,u64 length)
{
    unsigned char *at=buffer;
    while(length){long got=call(0,fd,(long)at,length,0,0,0);if(got<=0)fatal("input-read",got);at+=got;length-=(u64)got;}
}
static void checked_close(long fd)
{long result=call(3,fd,0,0,0,0,0);if(result)fatal("close",result);}
static u64 snapshot(void)
{
    long fd=call(257,-100,(long)"/directed",0,0,0,0);if(fd<0)fatal("observer-open",fd);
    u64 length=0;
    while(length<sizeof(contents)){
        long got=call(0,fd,(long)(contents+length),sizeof(contents)-length,0,0,0);
        if(got<0)fatal("observer-read",got);
        if(!got)break;
        length+=(u64)got;
    }
    unsigned char extra;
    long eof=call(0,fd,(long)&extra,1,0,0,0);
    if(eof)fatal("observer-file-exceeds-declared-maximum",eof);
    checked_close(fd);
    return length;
}

__attribute__((noreturn)) void probe_main(void)
{
    /* Safe ordinary-host guard precedes file, mapping and permission changes. */
    if(call(39,0,0,0,0,0,0)!=1){call(60,78,0,0,0,0,0);for(;;){}}
    long console=call(257,-100,(long)"/dev/console",2,0,0,0);
    if(console<0)finish(0);
    for(int i=0;i<3;++i)if(call(33,console,i,0,0,0,0)!=i)fatal("console",i);
    if(console>2)checked_close(console);
    long result=call(173,0xf4,4,1,0,0,0);
    if(result)fatal("exit-permission",result);
    ports_ready=1;
    require("record-permission",call(173,0xe7,2,1,0,0,0),0);
    require("uname",call(63,(long)uts,0,0,0,0,0),0);
    const char *release=uts+130,*wanted="7.3.4";
    for(int i=0;i<5;++i)if(release[i]!=wanted[i])fatal("kernel-release",i);
    if(release[5]&&release[5]!='+'&&release[5]!='-')fatal("kernel-suffix",release[5]);
    text("HEPTAKERNEL_LINUX_PREADV {\"kind\":\"identity\",\"kernel\":\"");text(release);
    text("\",\"machine\":\"");text(uts+260);text("\",\"pid\":1,\"backend\":\"initramfs-ramfs\"}\n");
    long memfd=call(319,(long)"preadv-feature",1,0,0,0,0);
    setup("memfd_create-feature",memfd);
    if(memfd>=0)checked_close(memfd);
    long stats[32];zero(stats,sizeof(stats));
    require("statfs-root",call(137,(long)"/",(long)stats,0,0,0,0),0);
    setup("statfs-root-f_type",stats[0]);
    require("mmap-private-anonymous",call(9,BASE-PAGE,3*PAGE,0,0x100022,-1,0),BASE-PAGE);
    require("mprotect-user-RW",call(10,BASE,PAGE,3,0,0,0),0);
    long pack=call(257,-100,(long)"/inputs.bin",0,0,0,0);
    if(pack<0)fatal("open-inputs",pack);
    u64 header[2];input(pack,header,sizeof(header));
    for(int i=0;i<8;++i)if(((char *)header)[i]!="HIAPREQ1"[i])fatal("input-magic",i);
    if(header[1]!=134)fatal("input-count",header[1]);
    emit("HIAPRES1",8,0xe8);emit(header+1,8,0xe8);
    emit("LPVMETA1",8,0xe7);emit(header+1,8,0xe7);
    u64 meta_size=sizeof(metadata);emit(&meta_size,8,0xe7);
    for(u64 index=0;index<header[1];++index){
        input(pack,&selected,sizeof(selected));
        if((selected.number!=295&&selected.number!=296)||selected.mode<1||selected.mode>3||
           (selected.flags!=0&&selected.flags!=1024)||selected.size>PAGE)fatal("malformed-input",index);
        zero(&metadata,sizeof(metadata));metadata.index=index;
        copy(metadata.arguments,&selected,10*sizeof(u64));
        long seed=call(257,-100,(long)"/directed",578,0600,0,0);
        if(seed<0)fatal("seed-open",seed);
        metadata.seed_write=call(1,seed,(long)selected.file,selected.size,0,0,0);
        if(metadata.seed_write!=(long)selected.size)fatal("seed-write",metadata.seed_write);
        metadata.seed_close=call(3,seed,0,0,0,0,0);
        if(metadata.seed_close)fatal("seed-close",metadata.seed_close);
        long fd=call(257,-100,(long)"/directed",(selected.mode-1)|selected.flags,0,0,0);
        metadata.opened_fd=fd;if(fd<0)fatal("subject-open",fd);
        metadata.initial_seek=call(8,fd,selected.cursor,0,0,0,0);
        if(metadata.initial_seek!=(long)selected.cursor)fatal("initial-seek",metadata.initial_seek);
        long alias=call(32,fd,0,0,0,0,0);
        metadata.alias_fd=alias;if(alias<0)fatal("subject-dup",alias);
        copy((void *)BASE,selected.page,PAGE);
        long actual=(unsigned int)selected.fd==0?(long)((u64)fd|(selected.fd&0xffffffff00000000UL)):-1;
        metadata.actual_fd=actual;
        long value=call(selected.number,actual,selected.pointer,selected.count,selected.offset,selected.pos_h,0);
        long cursor=call(8,fd,0,1,0,0,0);
        long alias_cursor=call(8,alias,0,1,0,0,0);
        metadata.fd_flags=call(72,fd,1,0,0,0,0);
        metadata.alias_flags=call(72,alias,1,0,0,0,0);
        metadata.fd_status=call(72,fd,3,0,0,0,0);
        metadata.alias_status=call(72,alias,3,0,0,0,0);
        u64 size=snapshot();
        u64 words[5]={index,(u64)value,(u64)cursor,size,(u64)alias_cursor};
        emit(words,sizeof(words),0xe8);emit(contents,size,0xe8);emit((void *)BASE,PAGE,0xe8);
        emit(&metadata,sizeof(metadata),0xe7);
        ++completed;
        checked_close(alias);checked_close(fd);
    }
    unsigned char extra;
    require("input-eof",call(0,pack,(long)&extra,1,0,0,0),0);
    checked_close(pack);
    require("munmap-user-and-guards",call(11,BASE-PAGE,3*PAGE,0,0,0,0),0);
    emit("LPV734OK",8,0xe8);emit(&completed,8,0xe8);
    emit("LPVMETAD",8,0xe7);emit(&completed,8,0xe7);
    text("HEPTAKERNEL_LINUX_PREADV {\"kind\":\"summary\",\"status\":\"COMPLETE\",\"records\":");
    number(completed);text("}\n");finish(1);
}
__asm__(".global _start\n.type _start,@function\n_start:\n"
        "xor %rbp,%rbp\nand $-16,%rsp\ncall probe_main\nud2\n");

