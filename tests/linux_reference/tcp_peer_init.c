/* SPDX-License-Identifier: GPL-2.0-only */
/* Independent pinned Linux userspace. Never linked into the HIA subject. */
typedef unsigned long u64;
struct ifreq { char name[16]; unsigned char value[24]; };
struct in6_ifreq { unsigned char address[16]; unsigned int prefix; int index; };
struct sockaddr6 { unsigned short family, port; unsigned int flow; unsigned char address[16]; unsigned int scope; };
struct timeval { long seconds, micros; };
struct timespec { long seconds, nanos; };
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
    while(done<n) { long r=call(1,1,(long)(s+done),n-done,0,0,0); if(r<=0) break; done+=r; }
}
static void number(long n)
{
    char b[32]; unsigned int p=31; u64 v;
    b[p]=0; v=n<0 ? (u64)(-(n+1))+1 : (u64)n;
    do { b[--p]=(char)('0'+v%10); v/=10; } while(v);
    if(n<0) b[--p]='-';
    text(b+p);
}
static void observation(const char *name,long result,long requested,long round)
{
    text("HEPTAKERNEL_TCP_PEER {\"kind\":\"syscall\",\"name\":\"");text(name);
    text("\",\"result\":");number(result);text(",\"requested\":");number(requested);
    text(",\"round\":");number(round);text("}\n");
}
static int ports_ready;
static __attribute__((noreturn)) void finish(int pass)
{
    if(ports_ready) __asm__ volatile("outl %%eax,%%dx" : : "a"(pass?0x10:0x11),"d"((unsigned short)0xf4));
    for(;;) call(34,0,0,0,0,0,0);
}
static __attribute__((noreturn)) void fatal(const char *stage,long result)
{
    text("HEPTAKERNEL_TCP_PEER {\"kind\":\"summary\",\"status\":\"FAIL\",\"stage\":\"");
    text(stage);text("\",\"result\":");number(result);text("}\n");finish(0);
}
static void checked(const char *name,long r,long expected)
{ observation(name,r,expected,-1);if(r!=expected)fatal(name,r); }
static void sysctl(const char *path,const char *value)
{
    long fd=call(257,-100,(long)path,1,0,0,0);observation(path,fd,0,-1);
    if(fd<0)fatal(path,fd);
    checked("write-sysctl",call(1,fd,(long)value,2,0,0,0),2);
    checked("close-sysctl",call(3,fd,0,0,0,0,0),0);
}
static char uts[390];
static unsigned char sent[512],received[512];
static const unsigned int sizes[]={1,7,64,511,512};
static struct ifreq iface={"eth0",{0}};
static struct in6_ifreq own={{0xfd,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1},64,0};
static struct sockaddr6 peer={10,0x0700,0,{0xfd,0,0,0,0,0,0,0,0,0,0,0,0,0,0,2},0};
static struct timeval timeout={5,0};
static int one=1;
static void wait_link(long control)
{
    const struct timespec interval={0,100000000};
    unsigned int attempts=0;
    /* Carrier discovery precedes the application deadline.  Otherwise the
     * e1000 link-up delay can consume most of SO_SNDTIMEO before the first SYN
     * reaches the peer, leaving no time for the qualified one-second retry.
     * No active TCP stream exists during these readiness observations. */
    for(;attempts<100;++attempts) {
        long r=call(16,control,0x8913,(long)&iface,0,0,0);
        if(r)fatal("link-flags",r);
        unsigned int flags=*(unsigned short *)iface.value;
        if((flags&0x41)==0x41) {
            text("HEPTAKERNEL_TCP_PEER {\"kind\":\"link-ready\",\"name\":\"eth0\",\"flags\":");
            number(flags);text(",\"observations\":");number(attempts+1);
            text(",\"poll_nanoseconds\":100000000,\"maximum_observations\":100}\n");
            return;
        }
        r=call(35,(long)&interval,0,0,0,0,0);
        if(r)fatal("link-wait",r);
    }
    fatal("link-not-ready",attempts);
}
__attribute__((noreturn)) void probe_main(void)
{
    /* Ordinary-host guard precedes all filesystem/network/privileged operations. */
    if(call(39,0,0,0,0,0,0)!=1) {call(60,78,0,0,0,0,0);for(;;){}}
    long console=call(257,-100,(long)"/dev/console",2,0,0,0);
    if(console<0)finish(0);
    for(int i=0;i<3;++i)if(call(33,console,i,0,0,0,0)!=i)fatal("dup-console",i);
    if(console>2)call(3,console,0,0,0,0,0);
    long r=call(173,0xf4,4,1,0,0,0);if(r)fatal("ioperm",r);ports_ready=1;
    checked("uname",call(63,(long)uts,0,0,0,0,0),0);
    const char *release=uts+130,*expected="7.3.4";
    for(int i=0;i<5;++i)if(release[i]!=expected[i])fatal("kernel-release",i);
    if(release[5]&&release[5]!='+'&&release[5]!='-')fatal("kernel-suffix",release[5]);
    text("HEPTAKERNEL_TCP_PEER {\"kind\":\"identity\",\"schema\":\"heptakernel.linux-tcp-peer-init.v1\",\"kernel\":\"");
    text(release);text("\",\"machine\":\"");text(uts+260);text("\",\"pid\":1,\"local\":\"fd00::1\",\"peer\":\"fd00::2\",\"port\":7}\n");
    checked("mount-proc",call(165,(long)"proc",(long)"/proc",(long)"proc",0,0,0),0);
    /* Static isolated network: suppress autoconfiguration; do not pace TCP packets. */
    sysctl("/proc/sys/net/ipv6/conf/eth0/accept_dad","0\n");
    sysctl("/proc/sys/net/ipv6/conf/eth0/accept_ra","0\n");
    sysctl("/proc/sys/net/ipv6/conf/eth0/autoconf","0\n");
    sysctl("/proc/sys/net/ipv6/conf/eth0/router_solicitations","0\n");
    long control=call(41,10,2,0,0,0,0);observation("socket-control",control,10,-1);
    if(control<0)fatal("socket-control",control);
    checked("SIOCGIFINDEX",call(16,control,0x8933,(long)&iface,0,0,0),0);
    own.index=*(int *)iface.value;
    if(own.index<=0)fatal("interface-index",own.index);
    checked("SIOCGIFFLAGS",call(16,control,0x8913,(long)&iface,0,0,0),0);
    *(unsigned short *)iface.value |= 1;
    checked("SIOCSIFFLAGS",call(16,control,0x8914,(long)&iface,0,0,0),0);
    checked("SIOCSIFADDR",call(16,control,0x8916,(long)&own,0,0,0),0);
    wait_link(control);
    checked("close-control",call(3,control,0,0,0,0,0),0);
    long fd=call(41,10,1,0,0,0,0);observation("socket-tcp6",fd,10,-1);
    if(fd<0)fatal("socket-tcp6",fd);
    checked("SO_RCVTIMEO",call(54,fd,1,20,(long)&timeout,sizeof(timeout),0),0);
    checked("SO_SNDTIMEO",call(54,fd,1,21,(long)&timeout,sizeof(timeout),0),0);
    checked("TCP_NODELAY",call(54,fd,6,1,(long)&one,sizeof(one),0),0);
    checked("connect",call(42,fd,(long)&peer,sizeof(peer),0,0,0),0);
    unsigned long total=0;
    for(unsigned int round=0;round<sizeof(sizes)/sizeof(sizes[0]);++round) {
        unsigned int n=sizes[round],done=0;
        for(unsigned int i=0;i<n;++i)sent[i]=(unsigned char)(i*73+round*29+0x5a);
        while(done<n) {
            r=call(44,fd,(long)(sent+done),n-done,0x4000,0,0);
            observation("sendto",r,n-done,round);
            if(r<=0||r>n-done)fatal("sendto",r);done+=(unsigned int)r;
        }
        done=0;
        while(done<n) {
            r=call(45,fd,(long)(received+done),n-done,0,0,0);
            observation("recvfrom",r,n-done,round);
            if(r<=0||r>n-done)fatal("recvfrom",r);done+=(unsigned int)r;
        }
        for(unsigned int i=0;i<n;++i)if(received[i]!=sent[i])fatal("echo-byte",round*512+i);
        total+=n;
        text("HEPTAKERNEL_TCP_PEER {\"kind\":\"echo\",\"round\":");number(round);
        text(",\"bytes\":");number(n);text(",\"all_bytes_match\":true}\n");
    }
    checked("shutdown-write",call(48,fd,1,0,0,0,0),0);
    r=call(45,fd,(long)received,sizeof(received),0,0,0);
    observation("recvfrom-eof",r,sizeof(received),-1);
    if(r!=0)fatal("recvfrom-eof",r);
    checked("close-tcp6",call(3,fd,0,0,0,0,0),0);
    text("HEPTAKERNEL_TCP_PEER {\"kind\":\"summary\",\"status\":\"PASS\",\"rounds\":5,\"echoed_bytes\":");
    number(total);text(",\"eof\":true,\"close\":0,\"socket_implementation\":\"upstream-linux\"}\n");
    finish(1);
}
__asm__(".global _start\n.type _start,@function\n_start:\n"
        "xor %rbp,%rbp\nand $-16,%rsp\ncall probe_main\nud2\n");
