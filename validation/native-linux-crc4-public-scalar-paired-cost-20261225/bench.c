#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <dlfcn.h>
#include <time.h>
#include <sched.h>
#include <assert.h>
#include <inttypes.h>
struct row {uint64_t c,x,b,w;};
typedef uint64_t (*fn)(uint64_t,uint64_t,uint64_t);
static fn bind(void *h,const char*n){void *v=dlsym(h,n);assert(v);return(fn)v;}
static uint64_t now_ns(void){struct timespec t;assert(clock_gettime(CLOCK_MONOTONIC_RAW,&t)==0);return (uint64_t)t.tv_sec*1000000000ULL+t.tv_nsec;}
struct timing{uint64_t ns,sum;int c0,c1;};
__attribute__((noinline)) static struct timing timed(fn f,const struct row*r,size_t n,unsigned reps){
 uint64_t sum=0;int a=sched_getcpu();uint64_t t=now_ns();
 for(unsigned j=0;j<reps;j++)for(size_t i=0;i<n;i++)sum+=f(r[i].c,r[i].x,r[i].b);
 uint64_t e=now_ns();int b=sched_getcpu();return(struct timing){e-t,sum,a,b};
}
int main(int argc,char**argv){
 assert(argc==6);int reps=atoi(argv[4]),order=atoi(argv[5]);assert(reps>0&&(order==0||order==1));
 void*a=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL),*b=dlopen(argv[2],RTLD_NOW|RTLD_LOCAL);assert(a&&b);
 fn c=bind(a,"bench_crc4"),h=bind(b,"native_linux_crc4_supplied_values_v1"),id=bind(a,"bench_id");
 const size_t n=5120;struct row*r=malloc(n*sizeof*r);FILE*fp=fopen(argv[3],"rb");assert(fp&&r&&fread(r,sizeof*r,n,fp)==n&&fgetc(fp)==EOF);fclose(fp);
 uint64_t expected=0,identity=0;
 for(size_t i=0;i<n;i++){assert(r[i].c<=15&&r[i].b<=63);if(c(r[i].c,r[i].x,r[i].b)!=r[i].w||h(r[i].c,r[i].x,r[i].b)!=r[i].w){fprintf(stderr,"mismatch %zu\n",i);return 1;}expected+=r[i].w;identity+=r[i].c;}
 printf("CHECK %zu %"PRIu64"\n",n,expected);assert(timed(c,r,n,1).sum==expected&&timed(h,r,n,1).sum==expected);
 struct timing floor=timed(id,r,n,reps);assert(floor.sum==identity*(uint64_t)reps);printf("BASE %"PRIu64" %"PRIu64" %d %d\n",floor.ns,floor.sum,floor.c0,floor.c1);
 for(int block=0;block<2;block++){char first=(order^block)?'H':'C',second=first=='C'?'H':'C';char labels[]={first,second,second,first};
  for(int j=0;j<4;j++){struct timing z=timed(labels[j]=='C'?c:h,r,n,reps);assert(z.sum==expected*(uint64_t)reps&&z.ns>0);
   printf("ARM %d %d %c %"PRIu64" %"PRIu64" %d %d\n",block,j,labels[j],z.ns,z.sum,z.c0,z.c1);}}
 free(r);dlclose(b);dlclose(a);return 0;
}
