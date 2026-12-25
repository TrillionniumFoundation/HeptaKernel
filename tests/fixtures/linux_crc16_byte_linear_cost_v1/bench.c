/* Anonymous scalar numerical costs: never real data or actual protocol. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <time.h>
typedef uint64_t(*fn)(uint64_t,uint64_t);
struct pair{fn f[2];};
struct corpus{const unsigned char*p;size_t bytes;};
static uint64_t load(const unsigned char*p){uint64_t v;memcpy(&v,p,8);return v;}
static uint64_t ns(void){struct timespec t;if(clock_gettime(CLOCK_MONOTONIC_RAW,&t))exit(2);return(uint64_t)t.tv_sec*1000000000u+t.tv_nsec;}
static struct corpus table(const char*n){
 int fd=open(n,O_RDONLY);struct stat st;if(fd<0||fstat(fd,&st)||st.st_size<=0||st.st_size%32)exit(3);
 const unsigned char *p=mmap(NULL,st.st_size,PROT_READ,MAP_PRIVATE,fd,0);if(p==MAP_FAILED||close(fd))exit(4);return(struct corpus){p,(size_t)st.st_size};
}
static void* sym(void*h,const char*n){void*p=dlsym(h,n);if(!p)exit(5);return p;}
static uint64_t image(const struct corpus*c){uint64_t x=UINT64_C(1469598103934665603);for(size_t i=0;i<c->bytes;i++)x=(x^c->p[i])*UINT64_C(1099511628211);return x;}
__attribute__((noinline)) static uint64_t execute(fn f,const struct corpus*c,unsigned mode,unsigned repeats){
 uint64_t x=UINT64_C(0x9e3779b97f4a7c15);
 for(unsigned z=0;z<repeats;z++)for(size_t i=0;i<c->bytes;i+=32){
  const unsigned char*p=c->p+i;uint64_t m=load(p),s=load(p+8),b=load(p+16),w=load(p+24);
  if(m!=mode)exit(6);
  uint64_t r=f(s,b);if(r!=w)exit(7);
  x=(x^(r+s+b+m))*UINT64_C(1099511628211);
 }return x;
}
int main(int argc,char **argv){
 if(argc!=9)return 1;unsigned proc=(unsigned)atoi(argv[1]);if(proc>1)return 1;
 struct pair fs[5];void*h[5];for(unsigned i=0;i<5;i++){h[i]=dlopen(argv[i+2],RTLD_NOW|RTLD_LOCAL);if(!h[i])return 2;
 fs[i].f[0]=(fn)sym(h[i],i<3?"original_ccitt":"native_linux_crc_ccitt_byte_value_v1");fs[i].f[1]=(fn)sym(h[i],i<3?"original_itu":"native_linux_crc_itu_t_byte_value_v1");}
 struct corpus c[2]={table(argv[7]),table(argv[8])};uint64_t before[2]={image(&c[0]),image(&c[1])},verify[2]={0};uint64_t tc=0,vc=0;
 const unsigned perm[6][3]={{0,1,2},{0,2,1},{1,0,2},{1,2,0},{2,0,1},{2,1,0}};
 const unsigned arm[3]={1,3,4}; // C O2, old HIA, new HIA; exact original ABI.
 for(unsigned phase=0;phase<2;phase++){
  for(unsigned k=0;k<2;k++){unsigned mode=k^proc;uint64_t want=0;
   for(unsigned a=0;a<5;a++){uint64_t x=execute(fs[a].f[mode],&c[mode],mode,1);if(a==0)want=x;else if(x!=want)return 8;vc+=c[mode].bytes/32;}
   if(phase==0)verify[mode]=want;else if(verify[mode]!=want)return 9;
  }
  if(phase)break;
  for(unsigned k=0;k<2;k++){
   unsigned mode=k^proc;
   for(unsigned block=0;block<6;block++){
    unsigned order=(block+proc*3)%6;uint64_t want=0;
    for(unsigned j=0;j<6;j++){
     unsigned a=perm[order][j<3?j:5-j];
     uint64_t start=ns(),x=execute(fs[arm[a]].f[mode],&c[mode],mode,2),elapsed=ns()-start;
     if(j==0)want=x;else if(want!=x)return 10;
     tc+=2*(c[mode].bytes/32);
     printf("T %u %u %u %u %llu %llu\n",mode,block,j,a,(unsigned long long)elapsed,(unsigned long long)x);
    }
   }
  }
 }
 if(before[0]!=image(&c[0])||before[1]!=image(&c[1]))return 11;
 printf("V %llu %llu %llu %llu %llu %llu\n",(unsigned long long)vc,(unsigned long long)tc,(unsigned long long)verify[0],(unsigned long long)verify[1],(unsigned long long)before[0],(unsigned long long)before[1]);return 0;
}
