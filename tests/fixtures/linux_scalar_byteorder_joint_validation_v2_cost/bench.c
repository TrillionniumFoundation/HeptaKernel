#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <dlfcn.h>
typedef uint64_t(*hia_t)(uint64_t,uint64_t,uint64_t,uint64_t);
typedef uint64_t(*orig_t)(unsigned,unsigned,unsigned,uint64_t);
typedef struct {uint64_t width,value,profile,target,valid,want;} original_t;
typedef struct {uint64_t value,profile,target,mode,want;} row_t;
static uint64_t now(void){struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t))exit(9);return (uint64_t)t.tv_sec*1000000000+t.tv_nsec;}
static uint64_t measure(row_t *r,size_t n,unsigned rep,hia_t f,orig_t *c,unsigned k,unsigned width){
 uint64_t ans=0;if(k<4){for(unsigned j=0;j<rep;j++)for(size_t i=0;i<n;i++)ans+=f(r[i].value,r[i].profile,r[i].target,r[i].mode);}
 else for(unsigned j=0;j<rep;j++)for(size_t i=0;i<n;i++)ans+=c[r[i].profile](16u<<width,r[i].target,j&3,r[i].value);
 return ans;
}
int main(int argc,char **argv){
 if(argc!=11)return 1;
 unsigned width=(unsigned)atoi(argv[8]),phase=(unsigned)atoi(argv[9]),flip=(unsigned)atoi(argv[10]);if(width>2||phase>4||flip>1)return 2;
 unsigned arms=phase<2?5:4;hia_t f[4];orig_t c[2];void *lib[6];const char *names[]={"native_linux_copied_byteorder16_value_v1","native_linux_copied_byteorder32_value_v1","native_linux_copied_byteorder64_value_v1"};
 for(unsigned i=0;i<6;i++){lib[i]=dlopen(argv[1+i],RTLD_NOW|RTLD_LOCAL);if(!lib[i])return 3;if(i<4){*(void **)(&f[i])=dlsym(lib[i],names[width]);if(!f[i])return 4;}else{*(void **)(&c[i-4])=dlsym(lib[i],"original_value");if(!c[i-4])return 4;}}
 FILE *fp=fopen(argv[7],"rb");if(!fp)return 5;row_t *v=calloc(170000,sizeof(*v));if(!v)return 5;size_t n=0;uint64_t total=0;original_t q;
 while(fread(&q,sizeof(q),1,fp)==1){
  if(q.width!=width)continue;
  for(unsigned k=0;k<4;k++)if(f[k](q.value,q.profile,q.target,0)!=q.valid||f[k](q.value,q.profile,q.target,1)!=q.want)return 6;
  if(q.valid){for(unsigned k=0;k<4;k++)if(c[q.profile](16u<<width,q.target,k,q.value)!=q.want)return 7;}
  if(n>=169998)return 8;
  if(phase<2&&q.valid&&((q.profile!=q.target)==phase)){v[n++]=(row_t){q.value,q.profile,q.target,1,q.want};}
  if(phase==2&&q.valid)v[n++]=(row_t){q.value,q.profile,q.target,0,1};
  if(phase==3&&!q.valid){v[n++]=(row_t){q.value,q.profile,q.target,0,0};v[n++]=(row_t){q.value,q.profile,q.target,1,0};}
 }
 if(ferror(fp)||!feof(fp))return 9;
 fclose(fp);
 if(phase==4){v[n++]=(row_t){0,0,0,2,0};v[n++]=(row_t){0,0,0,UINT64_MAX,0};for(unsigned k=0;k<4;k++)for(size_t i=0;i<n;i++)if(f[k](v[i].value,v[i].profile,v[i].target,v[i].mode)!=0)return 10;}
 if(!n)return 11;
 for(size_t i=0;i<n;i++)total+=v[i].want;
 unsigned rep=(unsigned)((65536+n-1)/n);rep=(rep+3)&~3u;total*=rep;
 for(unsigned k=0;k<arms;k++)if(measure(v,n,rep,k<4?f[k]:NULL,c,k,width)!=total)return 12;
 const unsigned order4[4][4]={{0,1,3,2},{1,2,0,3},{2,3,1,0},{3,0,2,1}},order5[5]={0,1,4,2,3};
 for(unsigned rr=0;rr<arms;rr++)for(unsigned sl=0;sl<arms;sl++){
  unsigned a=flip?arms-1-rr:rr,b=flip?arms-1-sl:sl,k=arms==4?order4[a][b]:(a+order5[b])%5;uint64_t begin=now(),got=measure(v,n,rep,k<4?f[k]:NULL,c,k,width),elapsed=now()-begin;
  if(got!=total||!elapsed)return 13;
  printf("%u %u %u %zu %u %llu %llu\n",rr,sl,k,n,rep,(unsigned long long)elapsed,(unsigned long long)got);
 }
 free(v);return 0;
}
