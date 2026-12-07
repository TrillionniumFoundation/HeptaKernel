/* SPDX-License-Identifier: GPL-2.0-only */
/* Independent Linux reference userspace; never linked into HeptaKernel. */
typedef unsigned long u64;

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
    long n=0, done=0;
    while(s[n]) ++n;
    while(done<n) {
        long r=call(1,1,(long)(s+done),n-done,0,0,0);
        if(r<=0) break;
        done+=r;
    }
}
static void number(long n)
{
    char b[32]; unsigned int p=31; u64 v;
    b[p]=0; v=n<0 ? (u64)(-(n+1))+1 : (u64)n;
    do { b[--p]=(char)('0'+v%10); v/=10; } while(v);
    if(n<0) b[--p]='-';
    text(b+p);
}
static int ports_ready;
static __attribute__((noreturn)) void finish(int pass)
{
    if(ports_ready)
        __asm__ volatile("outl %%eax,%%dx" : : "a"(pass?0x10:0x11),"d"((unsigned short)0xf4));
    for(;;) call(34,0,0,0,0,0,0);
}
static __attribute__((noreturn)) void fatal(const char *stage,long result)
{
    text("HEPTAKERNEL_OPEN_ORDER {\"status\":\"FAIL\",\"stage\":\"");
    text(stage); text("\",\"result\":"); number(result); text("}\n");
    finish(0);
}
static char uts[390], long_path[4097], captured[16];
static const char payload[]="HIA-open-canary!";
static u64 limit[2]={72,72};
struct probe {const char *name,*path; long flags,expected;};
static const struct probe full[]={
    {"existing","/alpha",514,-24},
    {"missing","/alphb",514,-24},
    {"access-mode-three","/alpha",515,-24},
    {"empty","",514,-24},
    {"null",(const char *)0,514,-24},
    {"minus-one",(const char *)-1L,514,-24},
    {"long",long_path,514,-24}
};
static const struct probe available[]={
    {"empty","",514,-2},
    {"null",(const char *)0,514,-14},
    {"minus-one",(const char *)-1L,514,-14},
    {"long",long_path,514,-36}
};
static int first=1;
static int observe(const char *phase,const struct probe *p)
{
    long result=call(257,-100,(long)p->path,p->flags,0,0,0);
    long cursor=call(8,3,0,1,0,0,0);
    long got=call(17,3,(long)captured,16,0,0,0);
    int same=got==16;
    for(int i=0;i<16;++i) if(captured[i]!=payload[i]) same=0;
    if(!first) text(",");
    first=0;
    text("{\"phase\":\""); text(phase); text("\",\"case\":\""); text(p->name);
    text("\",\"result\":"); number(result); text(",\"expected\":"); number(p->expected);
    text(",\"cursor\":"); number(cursor); text(",\"data_unchanged\":");
    text(same?"true":"false"); text("}");
    if(result>=0) call(3,result,0,0,0,0,0);
    return result==p->expected && cursor==2 && same;
}
__attribute__((noreturn)) void probe_main(void)
{
    /* Host execution exits before any filesystem change or privileged I/O. */
    if(call(39,0,0,0,0,0,0)!=1) {
        call(60,78,0,0,0,0,0);
        for(;;) {}
    }
    long console=call(257,-100,(long)"/dev/console",2,0,0,0);
    if(console<0) finish(0);
    for(int i=0;i<3;++i) if(call(33,console,i,0,0,0,0)!=i) fatal("dup-console",i);
    if(console>2) call(3,console,0,0,0,0,0);
    long r=call(173,0xf4,4,1,0,0,0);
    if(r) fatal("ioperm",r);
    ports_ready=1;
    r=call(63,(long)uts,0,0,0,0,0);
    if(r) fatal("uname",r);
    const char *release=uts+130, *expected="7.3.4";
    for(int i=0;i<5;++i) if(release[i]!=expected[i]) fatal("kernel-release",i);
    if(release[5] && release[5]!='+' && release[5]!='-') fatal("kernel-suffix",release[5]);
    long fd=call(257,-100,(long)"/alpha",578,0600,0,0);
    if(fd!=3) fatal("open-alpha",fd);
    r=call(1,fd,(long)payload,16,0,0,0); if(r!=16) fatal("write-alpha",r);
    r=call(8,fd,2,0,0,0,0); if(r!=2) fatal("seek-alpha",r);
    r=call(302,0,7,(long)limit,0,0,0); if(r) fatal("prlimit",r);
    for(int i=4;i<72;++i) {r=call(32,fd,0,0,0,0,0); if(r!=i) fatal("dup-fill",r);}
    for(int i=0;i<4096;++i) long_path[i]='x';
    text("HEPTAKERNEL_OPEN_ORDER {\"schema\":\"heptakernel.linux-open-order-init.v1\",\"kernel\":\"");
    text(release); text("\",\"pid\":1,\"limit\":72,\"records\":[");
    int pass=1;
    for(unsigned i=0;i<sizeof(full)/sizeof(full[0]);++i) pass &= observe("full",full+i);
    r=call(3,71,0,0,0,0,0); if(r) pass=0;
    for(unsigned i=0;i<sizeof(available)/sizeof(available[0]);++i) pass &= observe("free-slot",available+i);
    long newfd=call(257,-100,(long)"/alpha",514,0,0,0);
    long oldcur=call(8,3,0,1,0,0,0), newcur=call(8,newfd,0,1,0,0,0);
    long remaining=call(17,3,(long)captured,16,0,0,0);
    pass &= newfd==71 && oldcur==2 && newcur==0 && remaining==0;
    text("],\"truncation\":{\"fd\":"); number(newfd);
    text(",\"old_cursor\":"); number(oldcur); text(",\"new_cursor\":"); number(newcur);
    text(",\"read_bytes\":"); number(remaining);
    text("},\"status\":\""); text(pass?"PASS":"FAIL"); text("\"}\n");
    finish(pass);
}
__asm__(".global _start\n.type _start,@function\n_start:\n"
        "xor %rbp,%rbp\nand $-16,%rsp\ncall probe_main\nud2\n");
