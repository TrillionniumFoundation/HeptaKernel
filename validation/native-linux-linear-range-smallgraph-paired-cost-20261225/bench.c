#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <dlfcn.h>
#include <time.h>
typedef uint64_t (*f3)(uint32_t,uint32_t,uint64_t);
typedef uint64_t (*f4)(uint32_t,uint32_t,uint32_t,uint32_t);
typedef uint64_t (*f5)(uint32_t,uint32_t,uint32_t,uint32_t,uint32_t);
typedef uint64_t (*f5a)(uint32_t,uint32_t,uint32_t,uint32_t,uint64_t);
static uint64_t rows[25000][6];static int op;
int main(int argc,char**argv){
 assert(argc==4);void*h=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);assert(h);void*f=dlsym(h,argv[2]);assert(f);op=atoi(argv[3]);
 size_t n=fread(rows,sizeof(rows[0]),25000,stdin);assert(n&&n<25000&&feof(stdin));
 uint64_t sum=0;struct timespec a,b;
 #define CALL(p) (op==0?((f3)f)(p[1],p[2],p[4]):op==1?((f4)f)(p[0],p[1],p[2],p[3]):op==6?((f5a)f)(p[0],p[1],p[2],p[3],p[4]):((f5)f)(p[0],p[1],p[2],p[3],p[4]))
 for(size_t i=0;i<n;i++){uint64_t *p=rows[i];assert(CALL(p)==p[5]);}
 clock_gettime(CLOCK_MONOTONIC,&a);
 for(int rep=0;rep<128;rep++)for(size_t i=0;i<n;i++){uint64_t*p=rows[i];sum+=CALL(p);}
 clock_gettime(CLOCK_MONOTONIC,&b);
 printf("%llu %llu\n",(unsigned long long)sum,(unsigned long long)((b.tv_sec-a.tv_sec)*1000000000LL+b.tv_nsec-a.tv_nsec));return 0;
}
