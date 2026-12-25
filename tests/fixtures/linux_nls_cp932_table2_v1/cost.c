/* Fixed anonymous CP932 table2 caller cost observation only. No filesystem/NLS registration. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/mman.h>
#define B 262144u
#define N 65536u
#define REPEATS 4u
#define BLOCKS 4u
typedef int (*ce_t)(uint16_t,unsigned char*,int);
typedef int (*cd_t)(const unsigned char*,int,uint16_t*);
typedef uint64_t (*he_t)(void*,uint64_t,const void*,uint64_t,uint64_t);
typedef uint64_t (*hd_t)(const void*,uint64_t,void*,uint64_t,const void*,uint64_t);
struct funcs{ce_t ce;cd_t cd;he_t he;hd_t hd;};
typedef uint64_t (*adapt_t)(const struct funcs*,unsigned, const unsigned char*,unsigned char*,const unsigned char*);
static uint64_t enc_c(const struct funcs*f,unsigned v,const unsigned char*in,unsigned char*out,const unsigned char*t){(void)in;(void)t;return (uint64_t)(int64_t)f->ce((uint16_t)v,out,2);}
static uint64_t dec_c(const struct funcs*f,unsigned v,const unsigned char*in,unsigned char*out,const unsigned char*t){(void)v;(void)t;return (uint64_t)(int64_t)f->cd(in,2,(uint16_t*)out);}
static uint64_t enc_h(const struct funcs*f,unsigned v,const unsigned char*in,unsigned char*out,const unsigned char*t){(void)in;return f->he(out,2,t,B,v);}
static uint64_t dec_h(const struct funcs*f,unsigned v,const unsigned char*in,unsigned char*out,const unsigned char*t){(void)v;return f->hd(in,2,out,2,t,B);}
static void *sym(void*h,const char*n){void*p=dlsym(h,n);if(!p){fprintf(stderr,"missing %s\n",n);exit(2);}return p;}
static unsigned char *table(const char*name){
 // Read only the frozen anonymous fixture bytes into isolated read-only caller RAM.
 unsigned char*p=mmap(NULL,B,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);if(p==MAP_FAILED)exit(3);
 FILE*f=fopen(name,"rb");if(!f||fread(p,1,B,f)!=B||fgetc(f)!=EOF||fclose(f)||mprotect(p,B,PROT_READ))exit(4);return p;
}
static uint64_t ns(void){struct timespec t;if(clock_gettime(CLOCK_MONOTONIC_RAW,&t))exit(5);return (uint64_t)t.tv_sec*1000000000u+t.tv_nsec;}
static uint64_t image_checksum(const unsigned char*p){uint64_t x=UINT64_C(1469598103934665603);for(unsigned i=0;i<B;i++)x=(x^p[i])*UINT64_C(1099511628211);return x;}
/* All timed calls keep both poison alternatives, verify full output/return and
 * both input/output canaries using the same caller. Equal caller work is part
 * of observed cost, not an isolated per-instruction benchmark. */
__attribute__((noinline)) static uint64_t execute(adapt_t f,const struct funcs*fun,const unsigned char*t,unsigned repeats,unsigned seed){
 uint64_t sum=UINT64_C(0x9e3779b97f4a7c15);
 for(unsigned iter=0;iter<repeats;iter++){
  for(unsigned i=0;i<N;i++){
   unsigned v=(i*40503u+seed+iter*8191u)&65535u;const unsigned char*r=t+4*v;uint64_t want=(uint64_t)(int64_t)(int8_t)r[0];
   for(unsigned j=0;j<2;j++){
    _Alignas(8) unsigned char a[10]={'X','X','X','X',0,0,'Y','Y','Y','Y'};
    unsigned char in[6]={0x71,0x71,(unsigned char)(v>>8),(unsigned char)v,0x79,0x79};
    const unsigned char poison0=j?0x5a:0xa5,poison1=j?0xa5:0x5a;
    a[4]=poison0;a[5]=poison1;
    const unsigned char e0=(r[1]&1)?r[2]:poison0,e1=(r[1]&2)?r[3]:poison1;
    uint64_t rc=f(fun,v,in+2,a+4,t);
    if(rc!=want||a[4]!=e0||a[5]!=e1||memcmp(a,"XXXX",4)||memcmp(a+6,"YYYY",4)||in[0]!=0x71||in[1]!=0x71||in[2]!=(unsigned char)(v>>8)||in[3]!=(unsigned char)v||in[4]!=0x79||in[5]!=0x79){fprintf(stderr,"result mismatch key=%u poison=%u\n",v,j);exit(6);}
    sum=(sum^(rc+((uint64_t)a[4]<<16)+((uint64_t)a[5]<<24)+v+j))*UINT64_C(1099511628211);
   }
  }
 }
 return sum;
}
int main(int argc,char**argv){
 if(argc!=8)return 1;unsigned pid=(unsigned)atoi(argv[1]);if(pid>1)return 1;
 struct funcs f[4]={0};void*h[4];for(unsigned i=0;i<4;i++){h[i]=dlopen(argv[2+i],RTLD_NOW|RTLD_LOCAL);if(!h[i])return 2;}
 for(unsigned i=0;i<3;i++){f[i].ce=(ce_t)sym(h[i],"wrapped_uni2char");f[i].cd=(cd_t)sym(h[i],"wrapped_char2uni");}
 f[3].he=(he_t)sym(h[3],"native_linux_nls_cp932_table2_encode_v1");f[3].hd=(hd_t)sym(h[3],"native_linux_nls_cp932_table2_decode_v1");
 unsigned char*t[2]={table(argv[6]),table(argv[7])};uint64_t raw[2]={image_checksum(t[0]),image_checksum(t[1])};
 adapt_t fa[2]={enc_c,dec_c},fb[2]={enc_h,dec_h};
 uint64_t checked[2];unsigned verify_calls=0,timed_calls=0;
 for(unsigned phase=0;phase<2;phase++){
  // Before and after timings, all three locked C profiles and HIA observe
  // each complete key and each poison, with canaries and explicit return.
  for(unsigned k=0;k<2;k++){
   unsigned order=k^pid;
   uint64_t common=0;
   for(unsigned j=0;j<4;j++){
    uint64_t x=execute(j<3?fa[order]:fb[order],&f[j],t[order],1,0);
    if(j==0)common=x;else if(common!=x)return 7;
    verify_calls+=2*N;
   }
   if(phase==0)checked[order]=common;else if(checked[order]!=common)return 8;
  }
  if(phase==1)break;
  for(unsigned k=0;k<2;k++){
   unsigned op=k^pid; // alternate operation order across fresh processes
   for(unsigned block=0;block<BLOCKS;block++){
    unsigned swap=(block+pid)&1;uint64_t common=0;
    for(unsigned arm=0;arm<4;arm++){
     unsigned hia=(arm==1||arm==2)^swap;
     unsigned which=hia?3:1;
     uint64_t start=ns(),x=execute(hia?fb[op]:fa[op],&f[which],t[op],REPEATS,block*1237u),elapsed=ns()-start;
     if(arm==0)common=x;else if(common!=x)return 9;
     timed_calls+=2*N*REPEATS;
     printf("T %u %u %u %u %llu %llu\n",op,block,arm,hia,(unsigned long long)elapsed,(unsigned long long)x);
    }
   }
  }
 }
 if(raw[0]!=image_checksum(t[0])||raw[1]!=image_checksum(t[1]))return 10;
 printf("V %u %u %llu %llu %llu %llu\n",verify_calls,timed_calls,(unsigned long long)checked[0],(unsigned long long)checked[1],(unsigned long long)raw[0],(unsigned long long)raw[1]);
 return 0;
}
