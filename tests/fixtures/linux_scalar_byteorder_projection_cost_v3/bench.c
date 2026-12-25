#define _POSIX_C_SOURCE 200809L
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
typedef uint64_t(*hia_t)(uint64_t,uint64_t,uint64_t,uint64_t);
typedef uint64_t(*orig_t)(unsigned,unsigned,unsigned,uint64_t);
typedef struct {uint64_t mode,value,profile,target,valid,want;} row_t;
static uint64_t now(void){struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t))exit(9);return (uint64_t)t.tv_sec*1000000000+t.tv_nsec;}
static uint64_t measure(const row_t *r,size_t n,unsigned rep,hia_t h,orig_t *c,unsigned k){
 uint64_t ans=0;
 if(k<3)for(unsigned j=0;j<rep;j++)for(size_t i=0;i<n;i++)ans+=h(r[i].value,r[i].profile,r[i].target,1);
 else for(unsigned j=0;j<rep;j++)for(size_t i=0;i<n;i++)ans+=c[r[i].profile](16u<<r[i].mode,r[i].target,j&3,r[i].value);
 return ans;
}
int main(int argc,char **argv){
 if(argc!=10)return 1;
 unsigned mode=(unsigned)atoi(argv[7]),same=(unsigned)atoi(argv[8]),flip=(unsigned)atoi(argv[9]);
 if(mode>2||same>1||flip>1)return 2;
 const char *names[]={"native_linux_copied_byteorder16_value_v1","native_linux_copied_byteorder32_value_v1","native_linux_copied_byteorder64_value_v1"};
 hia_t h[3];orig_t c[2];void *lib[5];
 for(unsigned i=0;i<5;i++){lib[i]=dlopen(argv[1+i],RTLD_NOW|RTLD_LOCAL);if(!lib[i])return 3;if(i<3){*(void **)(&h[i])=dlsym(lib[i],names[mode]);if(!h[i])return 4;}else{*(void **)(&c[i-3])=dlsym(lib[i],"original_value");if(!c[i-3])return 4;}}
 FILE *fp=fopen(argv[6],"rb");if(!fp)return 5;
 row_t *rows=calloc(85000,sizeof(*rows)),q;size_t n=0;uint64_t total=0; if(!rows)return 5;
 while(fread(&q,sizeof(q),1,fp)==1){
  if(!q.valid||q.mode!=mode||(q.profile==q.target)!=same)continue;
  if(n>=85000||q.profile>1||q.target>1)return 6;
  for(unsigned k=0;k<3;k++)if(h[k](q.value,q.profile,q.target,0)!=1||h[k](q.value,q.profile,q.target,1)!=q.want)return 7;
  for(unsigned k=0;k<4;k++)if(c[q.profile](16u<<mode,q.target,k,q.value)!=q.want)return 8;
  rows[n++]=q;total+=q.want;
 }
 if(ferror(fp)||!feof(fp)||!n)return 9;
 fclose(fp);unsigned rep=(unsigned)((65536+n-1)/n);rep=(rep+3)&~3u;total*=rep;
 for(unsigned k=0;k<4;k++)if(measure(rows,n,rep,k<3?h[k]:NULL,c,k)!=total)return 10;
 const unsigned orders[4][4]={{0,1,3,2},{1,2,0,3},{2,3,1,0},{3,0,2,1}};
 for(unsigned round=0;round<4;round++)for(unsigned slot=0;slot<4;slot++){
  unsigned k=orders[flip?3-round:round][flip?3-slot:slot];uint64_t a=now(),got=measure(rows,n,rep,k<3?h[k]:NULL,c,k),ns=now()-a;
  if(got!=total||!ns)return 11;
  printf("%u %u %u %zu %u %llu %llu\n",round,slot,k,n,rep,(unsigned long long)ns,(unsigned long long)got);
 }
 free(rows);return 0;
}
