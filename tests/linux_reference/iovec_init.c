/* SPDX-License-Identifier: GPL-2.0-only */
/* Independent actual Linux reference userspace. No expected output is embedded. */
typedef unsigned long u64;
typedef long s64;
#define PAGE 4096
#define BASE 0x600000UL
struct directed {u64 index,op,fd,pointer,count,cursor,size,mode,flags;unsigned char page[PAGE],file[PAGE];};
struct mixed {u64 index,nr,a1,a2,a3;unsigned char page[PAGE];};
struct observation {
    u64 kind,index,nr,logical_fd,actual_fd,pointer,count;
    s64 raw_result,normalized_result,cursor;
    u64 file_length[2];
    s64 initial_write,initial_seek,actual_open;
    u64 reserved;
    s64 descriptors[8][4]; /* actual fd, cursor, FD flags, status flags */
    unsigned char page[PAGE],file[2][PAGE];
};
_Static_assert(sizeof(struct observation)==12672,"observation ABI");
_Static_assert(sizeof(struct directed)==8264,"input ABI");
_Static_assert(sizeof(struct mixed)==4136,"sequence ABI");
static struct directed directed;
static struct mixed mixed;
static struct observation observed;
static s64 fds[8];
static char uts[390];
static int ports_ready;
static u64 emitted;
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
static void text(const char *s)
{
    long n=0,done=0;while(s[n])++n;
    while(done<n){long r=call(1,1,(long)(s+done),n-done,0,0,0);if(r<=0)break;done+=r;}
}
static void number(long n)
{
    char b[32];unsigned p=31;u64 v=n<0?(u64)(-(n+1))+1:(u64)n;b[p]=0;
    do{b[--p]=(char)('0'+v%10);v/=10;}while(v);
    if(n<0)b[--p]='-';text(b+p);
}
static void bytes(void *destination,const void *source,u64 n)
{unsigned char *d=destination;const unsigned char *s=source;while(n--)*d++=*s++;}
static void zero(void *destination,u64 n)
{unsigned char *d=destination;while(n--)*d++=0;}
static void emit(const void *data,u64 count)
{
    const unsigned char *p=data;
    while(count--){__asm__ volatile("outb %0,$0xe8"::"a"(*p));++p;}
}
static __attribute__((noreturn)) void finish(int ok)
{
    if(ports_ready)__asm__ volatile("outl %%eax,%%dx"::"a"(ok?0x10:0x11),"d"((unsigned short)0xf4));
    for(;;)call(34,0,0,0,0,0,0);
}
static void syscall_record(const char *name,long value)
{
    text("HEPTAKERNEL_LINUX_IOV {\"kind\":\"setup\",\"name\":\"");text(name);
    text("\",\"result\":");number(value);text("}\n");
}
static __attribute__((noreturn)) void fatal(const char *stage,long result)
{
    text("HEPTAKERNEL_LINUX_IOV {\"kind\":\"summary\",\"status\":\"FAIL\",\"stage\":\"");text(stage);
    text("\",\"result\":");number(result);text(",\"emitted_records\":");number(emitted);text("}\n");finish(0);
}
static void require(const char *name,long result,long wanted)
{syscall_record(name,result);if(result!=wanted)fatal(name,result);}
static void input(long fd,void *data,u64 n)
{
    unsigned char *p=data;
    while(n){long got=call(0,fd,(long)p,n,0,0,0);if(got<=0)fatal("input-read",got);p+=got;n-=(u64)got;}
}
static long seed(const char *path,const unsigned char *data,u64 size)
{
    long fd=call(257,-100,(long)path,578,0600,0,0);
    if(fd<0)fatal("seed-open",fd);
    long wrote=call(1,fd,(long)data,size,0,0,0);if(wrote!=(long)size)fatal("seed-write",wrote);
    long r=call(3,fd,0,0,0,0,0);if(r)fatal("seed-close",r);return wrote;
}
static u64 snapshot_file(const char *path,unsigned char *out)
{
    long fd=call(257,-100,(long)path,0,0,0,0);if(fd<0)fatal("snapshot-open",fd);
    u64 done=0;
    while(done<PAGE){long got=call(0,fd,(long)(out+done),PAGE-done,0,0,0);if(got<0)fatal("snapshot-read",got);if(!got)break;done+=(u64)got;}
    unsigned char extra;
    long eof=call(0,fd,(long)&extra,1,0,0,0);if(eof)fatal("file-beyond-snapshot",eof);
    long r=call(3,fd,0,0,0,0,0);if(r)fatal("snapshot-close",r);return done;
}
static void reset_observation(void)
{
    zero(&observed,sizeof(observed));
    for(int i=0;i<8;++i)for(int j=0;j<4;++j)observed.descriptors[i][j]=-1;
    observed.initial_write=observed.initial_seek=observed.actual_open=-1;
}
static void descriptor(int logical,long actual)
{
    observed.descriptors[logical][0]=actual;
    observed.descriptors[logical][1]=call(8,actual,0,1,0,0,0);
    observed.descriptors[logical][2]=call(72,actual,1,0,0,0,0);
    observed.descriptors[logical][3]=call(72,actual,3,0,0,0,0);
}
static void publish(void)
{bytes(observed.page,(void *)BASE,PAGE);emit(&observed,sizeof(observed));++emitted;}
static long map_fd(u64 logical)
{
    unsigned int low=(unsigned int)logical;
    if(low>=8||fds[low]<0)return -1;
    return (long)((u64)fds[low]|(logical&0xffffffff00000000UL));
}
static long allocate_fd(long actual)
{
    for(int i=0;i<8;++i)if(fds[i]<0){fds[i]=actual;return i;}
    fatal("logical-fd-capacity",actual);
}
__attribute__((noreturn)) void probe_main(void)
{
    /* Ordinary-host execution exits before changing filesystem or memory maps. */
    if(call(39,0,0,0,0,0,0)!=1){call(60,78,0,0,0,0,0);for(;;){}}
    long console=call(257,-100,(long)"/dev/console",2,0,0,0);if(console<0)finish(0);
    for(int i=0;i<3;++i)if(call(33,console,i,0,0,0,0)!=i)fatal("dup-console",i);
    if(console>2)call(3,console,0,0,0,0,0);
    long r=call(173,0xf4,4,1,0,0,0);if(r)fatal("ioperm-exit",r);ports_ready=1;
    require("ioperm-record",call(173,0xe8,1,1,0,0,0),0);
    require("uname",call(63,(long)uts,0,0,0,0,0),0);
    const char *release=uts+130,*expected="7.3.4";
    for(int i=0;i<5;++i)if(release[i]!=expected[i])fatal("kernel-release",i);
    if(release[5]&&release[5]!='+'&&release[5]!='-')fatal("kernel-suffix",release[5]);
    text("HEPTAKERNEL_LINUX_IOV {\"kind\":\"identity\",\"kernel\":\"");text(release);
    text("\",\"machine\":\"");text(uts+260);text("\",\"pid\":1,\"backend\":\"initramfs-ramfs\"}\n");
    long memfd=call(319,(long)"iovec-feature-probe",1,0,0,0,0);syscall_record("memfd_create-feature",memfd);
    if(memfd>=0)require("close-feature-memfd",call(3,memfd,0,0,0,0,0),0);
    long stats[32];zero(stats,sizeof(stats));
    require("statfs-root",call(137,(long)"/",(long)stats,0,0,0,0),0);
    syscall_record("statfs-root-f_type",stats[0]);
    r=call(9,BASE-PAGE,3*PAGE,3,0x100022,-1,0);require("mmap-private-anonymous",r,BASE-PAGE);
    require("mprotect-leading-PROT_NONE",call(10,BASE-PAGE,PAGE,0,0,0,0),0);
    require("mprotect-trailing-PROT_NONE",call(10,BASE+PAGE,PAGE,0,0,0,0),0);
    long pack=call(257,-100,(long)"/inputs.bin",0,0,0,0);if(pack<0)fatal("open-inputs",pack);
    u64 header[3];input(pack,header,sizeof(header));
    const char magic[]="HIOV734I";for(int i=0;i<8;++i)if(((char *)header)[i]!=magic[i])fatal("input-magic",i);
    if(header[1]!=82||header[2]!=87)fatal("input-count",header[1]);
    emit("LIOV734\0",8);u64 output_header[4]={1,header[1],header[2],sizeof(observed)};emit(output_header,sizeof(output_header));
    for(u64 i=0;i<header[1];++i){
        input(pack,&directed,sizeof(directed));reset_observation();
        observed.kind=1;observed.index=directed.index;observed.nr=19+directed.op;
        observed.logical_fd=directed.fd;observed.pointer=directed.pointer;observed.count=directed.count;
        observed.initial_write=seed("/directed",directed.file,directed.size);
        long fd=call(257,-100,(long)"/directed",(directed.mode-1)|directed.flags,0,0,0);
        observed.actual_open=fd;if(fd<0)fatal("directed-open",fd);
        observed.initial_seek=call(8,fd,directed.cursor,0,0,0,0);
        if(observed.initial_seek!=(long)directed.cursor)fatal("directed-seek",observed.initial_seek);
        bytes((void *)BASE,directed.page,PAGE);
        long argfd=(unsigned int)directed.fd==0?(long)((u64)fd|(directed.fd&0xffffffff00000000UL)):-1;
        observed.actual_fd=(u64)argfd;
        observed.raw_result=call(observed.nr,argfd,directed.pointer,directed.count,0,0,0);
        observed.normalized_result=observed.raw_result;
        observed.cursor=call(8,fd,0,1,0,0,0);descriptor(0,fd);
        observed.file_length[0]=snapshot_file("/directed",observed.file[0]);publish();
        r=call(3,fd,0,0,0,0,0);if(r)fatal("directed-close",r);
    }
    require("chdir-sequence",call(80,(long)"/sequence",0,0,0,0,0),0);
    seed("alpha",(const unsigned char *)"abcdef",6);seed("beta",(const unsigned char *)"UVWXYZ",6);
    for(int i=0;i<8;++i)fds[i]=-1;
    for(u64 i=0;i<header[2];++i){
        input(pack,&mixed,sizeof(mixed));reset_observation();
        observed.kind=2;observed.index=mixed.index;observed.nr=mixed.nr;
        observed.logical_fd=mixed.a1;observed.pointer=mixed.a2;observed.count=mixed.a3;
        bytes((void *)BASE,mixed.page,PAGE);
        long actual=mixed.nr==257?(long)mixed.a1:map_fd(mixed.a1);observed.actual_fd=(u64)actual;
        long result=call(mixed.nr,actual,mixed.a2,mixed.a3,0,0,0);
        observed.raw_result=result;observed.normalized_result=result;
        if((mixed.nr==257||mixed.nr==32)&&result>=0)observed.normalized_result=allocate_fd(result);
        if(mixed.nr==3&&result==0)fds[(unsigned int)mixed.a1]=-1;
        for(int logical=0;logical<8;++logical)if(fds[logical]>=0)descriptor(logical,fds[logical]);
        observed.cursor=(unsigned int)mixed.a1<8?observed.descriptors[(unsigned int)mixed.a1][1]:-1;
        observed.file_length[0]=snapshot_file("alpha",observed.file[0]);
        observed.file_length[1]=snapshot_file("beta",observed.file[1]);publish();
    }
    unsigned char extra;require("input-eof",call(0,pack,(long)&extra,1,0,0,0),0);
    require("close-inputs",call(3,pack,0,0,0,0,0),0);
    for(int i=0;i<8;++i)if(fds[i]>=0)require("close-sequence-fd",call(3,fds[i],0,0,0,0,0),0);
    require("munmap-guards",call(11,BASE-PAGE,3*PAGE,0,0,0,0),0);
    emit("LIOVDONE",8);emit(&emitted,8);
    text("HEPTAKERNEL_LINUX_IOV {\"kind\":\"summary\",\"status\":\"COMPLETE\",\"directed\":82,\"mixed\":87,\"records\":");
    number(emitted);text("}\n");finish(1);
}
__asm__(".global _start\n.type _start,@function\n_start:\n"
        "xor %rbp,%rbp\nand $-16,%rsp\ncall probe_main\nud2\n");
