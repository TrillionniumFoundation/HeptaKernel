/* SPDX-License-Identifier: GPL-2.0-only */
/* Independent Linux PID1 collector; inputs contain no expected results. */
typedef unsigned long u64;
typedef long s64;
#define LIMIT 4096UL
#define MAX_CALLS 64UL
#define TMPFS_MAGIC 0x01021994UL
#define NAME_ALPHA 0x600f00UL
#define NAME_BETA 0x600f10UL
#define NAME_MISSING 0x600f20UL
struct operation { u64 kind,nr,a,b,c,d,payload_bytes; unsigned char payload[LIMIT]; };
struct observation { u64 phase,kind,nr,a,b,c,d,payload_bytes; s64 result; s64 fd[8][3]; };
struct identity { u64 word[32]; char uts[392],cmdline[512]; unsigned char backing[9][256]; };
_Static_assert(sizeof(struct operation)==4152,"operation ABI");
_Static_assert(sizeof(struct observation)==264,"observation ABI");
_Static_assert(sizeof(struct identity)==3464,"identity ABI");
static struct operation operations[MAX_CALLS];
static struct observation observation;
static struct identity identity;
static unsigned char alpha[LIMIT],beta[LIMIT],prefix_stream[48+MAX_CALLS*264+8232+32];
static u64 operation_count,preexec_fds[2];
static long report_fd;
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
static void zero(void *p,u64 n) { unsigned char *q=p;while(n--)*q++=0; }
static void bytes(void *p,const void *s,u64 n)
{ unsigned char *q=p;const unsigned char *r=s;while(n--)*q++=*r++; }
static void text(const char *s)
{
    u64 n=0;while(s[n])++n;
    while(n){long r=call(1,1,(long)s,n,0,0,0);if(r<=0)break;s+=r;n-=(u64)r;}
}
static void number(long value)
{
    char data[32];unsigned at=31;u64 n=value<0?(u64)(-(value+1))+1:(u64)value;data[at]=0;
    do{data[--at]=(char)('0'+n%10);n/=10;}while(n);
    if(value<0)data[--at]='-';text(data+at);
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
static __attribute__((noreturn)) void fatal(const char *stage,long value)
{
    text("HEPTAKERNEL_LINUX_SHMEM FAIL ");text(stage);text(" ");number(value);text("\n");finish(0);
}
static void require_zero(const char *stage,long value) { if(value)fatal(stage,value); }
static void read_exact(long fd,void *data,u64 size)
{
    unsigned char *p=data;
    while(size){long n=call(0,fd,(long)p,size,0,0,0);if(n<=0)fatal("input-read",n);p+=n;size-=(u64)n;}
}
static u64 read_bounded(const char *name,void *data,u64 capacity)
{
    long fd=call(257,-100,(long)name,0,0,0,0);if(fd<0)fatal("bounded-open",fd);
    u64 done=0;
    while(done<capacity){long n=call(0,fd,(long)((unsigned char *)data+done),capacity-done,0,0,0);
        if(n<0)fatal("bounded-read",n);if(!n)break;done+=(u64)n;}
    unsigned char extra;long n=call(0,fd,(long)&extra,1,0,0,0);
    if(n)fatal("bounded-extra",n);require_zero("bounded-close",call(3,fd,0,0,0,0,0));return done;
}
static u64 write_all(long fd,const void *data,u64 size,int in_child)
{
    u64 done=0;
    while(done<size){long n=call(1,fd,(long)((const unsigned char *)data+done),size-done,0,0,0);
        if(n<=0){if(in_child){call(60,110,0,0,0,0,0);for(;;){}}fatal("write",n);}done+=(u64)n;}
    return done;
}
static void seed(const char *name,const unsigned char *data,u64 size,unsigned which)
{
    long fd=call(257,-100,(long)name,577,which?0600:0700,0,0);if(fd<0)fatal("seed-open",fd);
    identity.word[13+3*which]=write_all(fd,data,size,0);
    require_zero("seed-fstat",call(5,fd,(long)identity.backing[which?6:3],0,0,0,0));
    identity.word[14+3*which]=call(3,fd,0,0,0,0,0);
    require_zero("seed-close",identity.word[14+3*which]);
    identity.word[15+3*which]=call(72,fd,1,0,0,0,0);
}
static const char *name_of(u64 value)
{
    if(value==NAME_ALPHA)return "alpha";
    if(value==NAME_BETA)return "beta";
    if(value==NAME_MISSING)return "alphb";
    fatal("unknown-name-token",value);
}
static void validate_operation(const struct operation *o)
{
    static const u64 numbers[10]={0,257,18,59,32,3,77,8,72,72};
    if(!o->kind||o->kind>9||(unsigned int)o->nr!=numbers[o->kind])fatal("operation-enum",o->kind);
    if(o->payload_bytes>LIMIT)fatal("payload-size",o->payload_bytes);
    if(o->kind==1)name_of(o->b);
    else if(o->kind==3){name_of(o->a);
        if(o->b!=0x600f40UL&&o->b!=(u64)-1)fatal("exec-argv-token",o->b);
        if(o->c&&o->c!=(u64)-1)fatal("exec-env-token",o->c);}
    else if((unsigned int)o->a>=8)fatal("descriptor-enum",o->a);
    if(o->kind==2&&o->payload_bytes!=o->c)fatal("pwrite-size",o->c);
    if(o->kind!=2&&o->payload_bytes)fatal("unexpected-payload",o->kind);
    if((o->kind==8&&(unsigned int)o->b!=2)||(o->kind==9&&(unsigned int)o->b!=1))fatal("fcntl-command",o->b);
}
static void load_operations(void)
{
    long fd=call(257,-100,(long)"/prefix.bin",0,0,0,0);if(fd<0)fatal("prefix-open",fd);
    u64 header[6];read_exact(fd,header,sizeof(header));
    const char magic[8]="SHMX734I";
    for(unsigned i=0;i<8;++i)if(((char *)header)[i]!=magic[i])fatal("input-magic",i);
    if(header[1]!=1||header[2]>MAX_CALLS||header[3]!=sizeof(struct operation))fatal("input-header",header[2]);
    operation_count=header[2];
    for(unsigned i=0;i<2;++i){preexec_fds[i]=header[4+i];
        if(preexec_fds[i]!=(u64)-1&&preexec_fds[i]>=8)fatal("preexec-fd",preexec_fds[i]);}
    for(u64 i=0;i<operation_count;++i){read_exact(fd,&operations[i],sizeof(struct operation));validate_operation(&operations[i]);}
    unsigned char extra;long n=call(0,fd,(long)&extra,1,0,0,0);if(n)fatal("prefix-extra",n);
    require_zero("prefix-close",call(3,fd,0,0,0,0,0));
}
static __attribute__((noreturn)) void child(void)
{
    for(long fd=0;fd<64;++fd)call(3,fd,0,0,0,0,0);
    u64 header[6]={0,1,operation_count,sizeof(struct observation),call(39,0,0,0,0,0,0),call(110,0,0,0,0,0,0)};
    bytes(header,"SXPREF01",8);write_all(report_fd,header,sizeof(header),1);
    char *argv[2]={(char *)"alpha",0};
    for(u64 i=0;i<operation_count;++i){
        const struct operation *o=&operations[i];long value=0;
        if(o->kind==1)value=call(o->nr,o->a,(long)name_of(o->b),o->c,o->d,0,0);
        else if(o->kind==2)value=call(o->nr,o->a,(long)o->payload,o->c,o->d,0,0);
        else if(o->kind==3)value=call(o->nr,(long)name_of(o->a),o->b==(u64)-1?-1:(long)argv,o->c,0,0,0);
        else if(o->kind==4||o->kind==5)value=call(o->nr,o->a,0,0,0,0,0);
        else if(o->kind==6)value=call(o->nr,o->a,o->b,0,0,0,0);
        else value=call(o->nr,o->a,o->b,o->c,0,0,0);
        zero(&observation,sizeof(observation));
        observation.phase=i;observation.kind=o->kind;observation.nr=o->nr;
        observation.a=o->a;observation.b=o->b;observation.c=o->c;observation.d=o->d;
        observation.payload_bytes=o->payload_bytes;observation.result=value;
        for(long fd=0;fd<8;++fd){
            observation.fd[fd][0]=call(72,fd,1,0,0,0,0);
            observation.fd[fd][1]=call(8,fd,0,1,0,0,0);
            observation.fd[fd][2]=call(72,fd,3,0,0,0,0);
        }
        write_all(report_fd,&observation,sizeof(observation),1);
    }
    /* Optional reads of the exact caller-selected existing descriptors preserve
     * the original reference's FD6/FD2 pre-exec checks without moving cursors. */
    zero(alpha,LIMIT);zero(beta,LIMIT);
    u64 before[5]={0,preexec_fds[0],preexec_fds[1],0,0};bytes(before,"SXBEFORE",8);
    if(preexec_fds[0]!=(u64)-1)before[3]=call(17,preexec_fds[0],(long)alpha,LIMIT,0,0,0);
    if(preexec_fds[1]!=(u64)-1)before[4]=call(17,preexec_fds[1],(long)beta,LIMIT,0,0,0);
    write_all(report_fd,before,sizeof(before),1);write_all(report_fd,alpha,LIMIT,1);write_all(report_fd,beta,LIMIT,1);
    u64 ready[2]={0,operation_count};bytes(ready,"SXREADY!",8);write_all(report_fd,ready,sizeof(ready),1);
    long result=call(59,(long)"alpha",(long)argv,0,0,0,0);
    u64 error[2]={0,(u64)result};bytes(error,"SXERROR!",8);write_all(report_fd,error,sizeof(error),1);
    call(60,111,0,0,0,0,0);for(;;){}
}
static u64 final_file(const char *name,void *data,unsigned which)
{
    long fd=call(257,-100,(long)name,0,0,0,0);if(fd<0)fatal("final-open",fd);
    unsigned stat_index=which?7:4,fs_index=which?8:5;
    identity.word[19+2*which]=call(5,fd,(long)identity.backing[stat_index],0,0,0,0);
    identity.word[20+2*which]=call(138,fd,(long)identity.backing[fs_index],0,0,0,0);
    require_zero("final-stat",identity.word[19+2*which]);
    require_zero("final-statfs",identity.word[20+2*which]);
    require_zero("final-close",call(3,fd,0,0,0,0,0));return read_bounded(name,data,LIMIT);
}
__attribute__((noreturn)) void probe_main(void)
{
    /* Ordinary-host execution exits before filesystem, port or process effects. */
    long pid=call(39,0,0,0,0,0,0);
    if(pid!=1){call(60,78,0,0,0,0,0);for(;;){}}
    identity.word[0]=pid;
    long console=call(257,-100,(long)"/dev/console",2,0,0,0);if(console<0)finish(0);
    for(int i=0;i<3;++i)if(call(33,console,i,0,0,0,0)!=i)fatal("console-dup",i);
    if(console>2)require_zero("console-close",call(3,console,0,0,0,0,0));
    require_zero("ioperm-exit",call(173,0xf4,4,1,0,0,0));ports_ready=1;
    require_zero("ioperm-record",call(173,0xe8,1,1,0,0,0));
    identity.word[28]=call(63,(long)identity.uts,0,0,0,0,0);require_zero("uname",identity.word[28]);
    unsigned a=7,b,c=0,d;
    __asm__ volatile("cpuid":"+a"(a),"=b"(b),"+c"(c),"=d"(d));identity.word[6]=c;
    a=0x80000008U;__asm__ volatile("cpuid":"+a"(a),"=b"(b),"=c"(c),"=d"(d));identity.word[7]=a;
    identity.word[30]=call(165,(long)"tmpfs",(long)"/work",(long)"tmpfs",0,(long)"size=1048576,mode=0700",0);
    require_zero("mount-tmpfs",identity.word[30]);
    identity.word[31]=call(165,(long)"proc",(long)"/proc",(long)"proc",0,0,0);require_zero("mount-proc",identity.word[31]);
    identity.word[29]=read_bounded("/proc/cmdline",identity.cmdline,sizeof(identity.cmdline)-1);
    identity.word[8]=call(137,(long)"/",(long)identity.backing[0],0,0,0,0);
    identity.word[9]=call(137,(long)"/work",(long)identity.backing[1],0,0,0,0);
    require_zero("statfs-root",identity.word[8]);require_zero("statfs-work",identity.word[9]);
    if(*(u64 *)identity.backing[1]!=TMPFS_MAGIC)fatal("work-fstype",*(u64 *)identity.backing[1]);
    long memfd=call(319,(long)"hepta-shmem-feature",1,0,0,0,0);identity.word[10]=memfd;
    if(memfd<0)fatal("memfd-create",memfd);
    identity.word[11]=call(138,memfd,(long)identity.backing[2],0,0,0,0);require_zero("memfd-statfs",identity.word[11]);
    if(*(u64 *)identity.backing[2]!=TMPFS_MAGIC)fatal("memfd-fstype",*(u64 *)identity.backing[2]);
    identity.word[12]=call(3,memfd,0,0,0,0,0);require_zero("memfd-close",identity.word[12]);
    u64 alpha_size=read_bounded("/subject.elf",alpha,LIMIT),beta_size=read_bounded("/beta.bin",beta,LIMIT);
    load_operations();require_zero("chdir-work",call(80,(long)"/work",0,0,0,0,0));
    seed("alpha",alpha,alpha_size,0);seed("beta",beta,beta_size,1);
    int pipefd[2];require_zero("pipe2",call(293,(long)pipefd,0x80000,0,0,0,0));
    report_fd=call(72,pipefd[1],1030,64,0,0,0);if(report_fd<64)fatal("report-fd",report_fd);
    require_zero("pipe-writer-close",call(3,pipefd[1],0,0,0,0,0));
    identity.word[4]=report_fd;identity.word[5]=call(72,report_fd,1,0,0,0,0);
    long child_pid=call(57,0,0,0,0,0,0);if(child_pid<0)fatal("fork",child_pid);if(!child_pid)child();
    identity.word[1]=child_pid;require_zero("parent-writer-close",call(3,report_fd,0,0,0,0,0));
    u64 length=0;
    while(length<sizeof(prefix_stream)){
        long n=call(0,pipefd[0],(long)(prefix_stream+length),sizeof(prefix_stream)-length,0,0,0);
        if(n<0)fatal("parent-prefix-read",n);if(!n)break;length+=(u64)n;
    }
    unsigned char extra;long more=call(0,pipefd[0],(long)&extra,1,0,0,0);if(more)fatal("prefix-overflow",more);
    require_zero("parent-reader-close",call(3,pipefd[0],0,0,0,0,0));
    int status=0;identity.word[2]=call(61,child_pid,(long)&status,0,0,0,0);
    if((long)identity.word[2]!=child_pid)fatal("wait4",identity.word[2]);identity.word[3]=(unsigned)status;
    zero(alpha,LIMIT);zero(beta,LIMIT);
    alpha_size=final_file("alpha",alpha,0);beta_size=final_file("beta",beta,1);
    identity.word[23]=alpha_size;identity.word[24]=beta_size;identity.word[25]=length;
    identity.word[26]=operation_count;identity.word[27]=sizeof(struct observation);
    emit("LSHMX734",8);u64 header[5]={1,sizeof(identity),length,alpha_size,beta_size};emit(header,sizeof(header));
    emit(&identity,sizeof(identity));emit(prefix_stream,length);emit(alpha,alpha_size);emit(beta,beta_size);emit("SXEND001",8);
    text("HEPTAKERNEL_LINUX_SHMEM COMPLETE prefix_bytes=");number(length);text(" wait_status=");number(status);text("\n");
    finish(1);
}
__asm__(".global _start\n.type _start,@function\n_start:\n"
        "xor %rbp,%rbp\nand $-16,%rsp\ncall probe_main\nud2\n");
