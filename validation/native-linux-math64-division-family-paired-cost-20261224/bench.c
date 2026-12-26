#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <dlfcn.h>
#include <time.h>
#include <sched.h>
#include <assert.h>
#include <inttypes.h>
#include <string.h>
struct row {uint64_t n,d,w;};
typedef uint64_t (*uu)(uint64_t,uint64_t);
typedef int64_t (*si)(int64_t,int32_t);
typedef int32_t (*ri)(int64_t,int32_t);
typedef int64_t (*ss)(int64_t,int64_t);
union fn { uu a;si b;ri c;ss d; };
static const char *native_names[]={"native_linux_div64_u64_scalar_v1","native_linux_div64_u64_remainder_scalar_v1","native_linux_div_s64_scalar_v1","native_linux_div_s64_remainder_scalar_v1","native_linux_div64_s64_scalar_v1","native_linux_div64_s64_remainder_scalar_v1"};
static const char *c_names[]={"bench_q0","bench_r0","bench_q1","bench_r1","bench_q2","bench_r2"};
static const char *id_names[]={"bench_id0","bench_id0","bench_id1","bench_idr1","bench_id2","bench_id2"};
static void *must(void *h,const char *n){void *p=dlsym(h,n);assert(p);return p;}
static union fn bind(void *h,int kind,int native,int baseline){
 void *p=must(h,baseline?id_names[kind]:native?native_names[kind]:c_names[kind]);union fn f;
 if(kind<=1)f.a=(uu)p;else if(kind==2)f.b=(si)p;else if(kind==3)f.c=(ri)p;else f.d=(ss)p;return f;
}
static inline int64_t signed64(uint64_t x){int64_t a;memcpy(&a,&x,8);return a;}
static uint64_t value(union fn f,int kind,struct row r){
 if(kind<=1)return f.a(r.n,r.d);
 int64_t n=signed64(r.n),d=signed64(r.d);
 if(kind==2)return (uint64_t)f.b(n,(int32_t)d);
 if(kind==3)return (uint64_t)(int64_t)f.c(n,(int32_t)d);
 return (uint64_t)f.d(n,d);
}
static uint64_t now_ns(void){struct timespec t;assert(clock_gettime(CLOCK_MONOTONIC_RAW,&t)==0);return (uint64_t)t.tv_sec*1000000000ULL+t.tv_nsec;}
struct timing{uint64_t ns,sum;int c0,c1;};
__attribute__((noinline)) static struct timing timed(union fn f,int kind,const struct row *r,size_t n,unsigned reps){
 uint64_t sum=0;int a=sched_getcpu();uint64_t t=now_ns();
 if(kind<=1)for(unsigned j=0;j<reps;j++)for(size_t i=0;i<n;i++)sum+=f.a(r[i].n,r[i].d);
 else if(kind==2)for(unsigned j=0;j<reps;j++)for(size_t i=0;i<n;i++)sum+=(uint64_t)f.b(signed64(r[i].n),(int32_t)signed64(r[i].d));
 else if(kind==3)for(unsigned j=0;j<reps;j++)for(size_t i=0;i<n;i++)sum+=(uint64_t)(int64_t)f.c(signed64(r[i].n),(int32_t)signed64(r[i].d));
 else for(unsigned j=0;j<reps;j++)for(size_t i=0;i<n;i++)sum+=(uint64_t)f.d(signed64(r[i].n),signed64(r[i].d));
 uint64_t e=now_ns();int b=sched_getcpu();return(struct timing){e-t,sum,a,b};
}
int main(int argc,char **argv){
 assert(argc==7);int kind=atoi(argv[4]),reps=atoi(argv[5]),order=atoi(argv[6]);assert(kind>=0&&kind<6&&reps>0&&(order==0||order==1));
 void *a=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL),*b=dlopen(argv[2],RTLD_NOW|RTLD_LOCAL);assert(a&&b);
 union fn c=bind(a,kind,0,0),h=bind(b,kind,1,0),id=bind(a,kind,0,1);
 const size_t n=16384;struct row *r=malloc(n*sizeof *r);FILE *fp=fopen(argv[3],"rb");assert(fp&&r&&fread(r,sizeof *r,n,fp)==n&&fgetc(fp)==EOF);fclose(fp);
 uint64_t expected=0,identity=0;
 for(size_t i=0;i<n;i++){
  if(kind<=1)assert(r[i].d);else{int64_t x=signed64(r[i].n),d=signed64(r[i].d);assert(d&&!(x==INT64_MIN&&d==-1));if(kind==2||kind==3)assert(d>=INT32_MIN&&d<=INT32_MAX);}
  if(value(c,kind,r[i])!=r[i].w||value(h,kind,r[i])!=r[i].w){fprintf(stderr,"mismatch %zu\n",i);return 1;}
  expected+=r[i].w;
  if(kind==3){int32_t x;uint32_t low=(uint32_t)r[i].n;memcpy(&x,&low,4);identity+=(uint64_t)(int64_t)x;}else identity+=r[i].n;
 }
 printf("CHECK %zu %"PRIu64"\n",n,expected);assert(timed(c,kind,r,n,1).sum==expected&&timed(h,kind,r,n,1).sum==expected);
 struct timing floor=timed(id,kind,r,n,reps);assert(floor.sum==identity*(uint64_t)reps);printf("BASE %"PRIu64" %"PRIu64" %d %d\n",floor.ns,floor.sum,floor.c0,floor.c1);
 for(int block=0;block<2;block++){char first=(order^block)?'H':'C',second=first=='C'?'H':'C';char labels[]={first,second,second,first};
  for(int k=0;k<4;k++){struct timing z=timed(labels[k]=='C'?c:h,kind,r,n,reps);assert(z.sum==expected*(uint64_t)reps&&z.ns>0);
   printf("ARM %d %d %c %"PRIu64" %"PRIu64" %d %d\n",block,k,labels[k],z.ns,z.sum,z.c0,z.c1);}}
 free(r);dlclose(b);dlclose(a);return 0;
}
