#define _POSIX_C_SOURCE 200809L
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
typedef uint64_t(*fun)(uint64_t);
typedef struct {uint64_t mode,v,want;} row;
static uint64_t ns(void){struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t))exit(9);return (uint64_t)t.tv_sec*1000000000+t.tv_nsec;}
static uint64_t measure(fun f,row *r,size_t n,unsigned reps){uint64_t sum=0;for(unsigned j=0;j<reps;j++)for(size_t i=0;i<n;i++)sum+=f(r[i].v);return sum;}
int main(int ac,char**av){
 if(ac!=8)return 1;
 unsigned m=(unsigned)atoi(av[6]),rev=(unsigned)atoi(av[7]);if(m>=5||rev>1)return 2;
 const char *sym[]={"native_linux_fls32_v1","native_linux_fls64_v1","native_linux_ffs32_v1","native_linux_fls64_nonzero_v1","native_linux_ffs64_nonzero_v1"};
 fun f[4];for(unsigned k=0;k<4;k++){void *h=dlopen(av[k+1],RTLD_NOW|RTLD_LOCAL);if(!h)return 3;*(void **)(&f[k])=dlsym(h,sym[m]);if(!f[k])return 4;}
 FILE *fp=fopen(av[5],"rb");if(!fp)return 5;
 row *r=calloc(11000,sizeof(*r)),x;size_t n=0;uint64_t expected=0;if(!r)return 6;
 while(fread(&x,sizeof(x),1,fp)==1){if(x.mode!=m)continue;if(n>=11000)return 7;for(unsigned k=0;k<4;k++)if(f[k](x.v)!=x.want)return 8;r[n++]=x;expected+=x.want;}
 if(!n||ferror(fp)||!feof(fp)){return 9;}fclose(fp);
 unsigned reps=(unsigned)((65536+n-1)/n);expected*=reps;
 for(unsigned k=0;k<4;k++)if(measure(f[k],r,n,reps)!=expected)return 10;
 const unsigned order[4][4]={{0,1,3,2},{1,2,0,3},{2,3,1,0},{3,0,2,1}};
 for(unsigned a=0;a<4;a++)for(unsigned b=0;b<4;b++){unsigned k=order[rev?3-a:a][rev?3-b:b];uint64_t t=ns(),got=measure(f[k],r,n,reps),elapsed=ns()-t;if(got!=expected||!elapsed)return 11;printf("%u %u %u %zu %u %llu %llu\n",a,b,k,n,reps,(unsigned long long)elapsed,(unsigned long long)got);}
 free(r);return 0;
}
