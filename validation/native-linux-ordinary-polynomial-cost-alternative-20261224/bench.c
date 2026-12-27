/* Ordinary numerical consumer benchmark; only immutable copied values. */
#define _GNU_SOURCE
#include <stdint.h>
#include <stddef.h>
#include <inttypes.h>
#include <stdio.h>
#include <assert.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>
#include <dlfcn.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
typedef uint64_t (*numeric)(const void*,size_t,void*,size_t);
typedef long (*reference)(const void*,long);
struct arm {const char *name;numeric f;reference c;};
static _Alignas(16) uint8_t in[2200],copy[2200],out[64],expected[64];
static const uint8_t *raw;
static size_t len;
static uint64_t word(const uint8_t*p){uint64_t b;memcpy(&b,p,8);return b;}
static uint64_t timestamp(void){struct timespec t;assert(!clock_gettime(CLOCK_MONOTONIC_RAW,&t));return (uint64_t)t.tv_sec*UINT64_C(1000000000)+(uint64_t)t.tv_nsec;}
static uint64_t exercise(struct arm a,int defined,int round,int pos) {
    uint64_t calls=0,mismatch=0,refused=0,checksum=0;
    uint64_t start=timestamp();
    for(size_t n=0;n<len;){
        assert(n+40<=len);
        size_t pl=word(raw+n),il=word(raw+n+8),ol=word(raw+n+16);
        uint64_t want=word(raw+n+24),v=word(raw+n+32);
        assert(pl<=2096&&il<=pl+64&&ol<=16&&n+40+pl<=len);
        if(defined&&want){n+=40+pl;continue;}
        size_t off=8+calls%8;
        memset(in,0x6a,sizeof(in));memset(in,0x5d,16);memcpy(in+16,raw+n+40,pl);memcpy(copy,in,sizeof(in));
        memset(out,0x7b,sizeof(out));memcpy(expected,out,sizeof(out));
        if(!want)memcpy(expected+off,&v,8);else refused++;
        uint64_t got;
        if(a.c){assert(!want&&il==pl&&ol==8);long data;memcpy(&data,in+16,8);long cv=a.c(in+24,data);got=0;memcpy(out+off,&cv,8);}
        else got=a.f(in+16,il,out+off,ol);
        mismatch+=(got!=want||memcmp(in,copy,sizeof(in))||memcmp(out,expected,sizeof(out)));
        checksum=checksum*UINT64_C(1315423911)+got+word(out+off);
        calls++;n+=40+pl;
    }
    uint64_t elapsed=timestamp()-start;
    printf("{\"arm\":\"%s\",\"defined_only\":%d,\"round\":%d,\"position\":%d,\"calls\":%" PRIu64 ",\"refused\":%" PRIu64 ",\"mismatches\":%" PRIu64 ",\"checksum\":%" PRIu64 ",\"elapsed_ns\":%" PRIu64 "}\n",a.name,defined,round,pos,calls,refused,mismatch,checksum,elapsed);
    fflush(stdout);
    return mismatch;
}
int main(int argc,char**argv){
    assert(argc==6&&sizeof(long)==8);int fd=open(argv[1],O_RDONLY);assert(fd>=0);
    struct stat st;assert(!fstat(fd,&st)&&st.st_size>0);len=(size_t)st.st_size;raw=mmap(NULL,len,PROT_READ,MAP_PRIVATE,fd,0);assert(raw!=MAP_FAILED&&!close(fd));
    void *old=dlopen(argv[2],RTLD_NOW|RTLD_LOCAL),*alt=dlopen(argv[3],RTLD_NOW|RTLD_LOCAL),*c=dlopen(argv[4],RTLD_NOW|RTLD_LOCAL);assert(old&&alt&&c);
    struct arm a[5]={{"old_standalone",(numeric)dlsym(old,"native_linux_polynomial_calc_v1"),NULL},{"new_standalone",(numeric)dlsym(alt,"native_linux_polynomial_calc_v1"),NULL},{"old_linked",(numeric)dlsym(old,"native_linux_polynomial_calc_linked_v1"),NULL},{"new_linked",(numeric)dlsym(alt,"native_linux_polynomial_calc_linked_v1"),NULL},{"original_C_O2",NULL,(reference)dlsym(c,"polynomial_calc")}};
    for(int i=0;i<4;i++){assert(a[i].f);}
    assert(a[4].c);
    int rounds=atoi(argv[5]);assert(rounds>=0&&rounds<=20);
    /* Fixed symmetry: each arm appears in each position in both directions.
       Warmup retained as round -1, not used in medians. */
    for(int defined=0;defined<=1;defined++){
        int count=defined?5:4;
        for(int i=0;i<count;i++)if(exercise(a[i],defined,-1,i))return 1;
        for(int r=0;r<rounds;r++)for(int i=0;i<count;i++){
            int k=(r/count)%2?(r+i*count-i)%count:(r+i)%count;
            if(exercise(a[k],defined,r,i))return 1;
        }
    }
    assert(!dlclose(c)&&!dlclose(alt)&&!dlclose(old)&&!munmap((void*)raw,len));
    return 0;
}
