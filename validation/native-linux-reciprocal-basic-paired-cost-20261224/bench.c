#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <dlfcn.h>
#include <time.h>
#include <sched.h>
#include <assert.h>
#include <inttypes.h>
struct row {uint64_t a,m,s1,s2,w;};
typedef uint64_t (*gen)(uint32_t);
typedef uint32_t (*quo)(uint32_t,uint32_t,uint8_t,uint8_t);
union fn {gen g;quo q;};
static union fn bind(void *h,int k,int native,int baseline){
 const char *n=k==0?(baseline?"bench_id_gen":native?"native_linux_reciprocal_value_packed_v1":"generated"):(baseline?"bench_id_div":native?"native_linux_reciprocal_divide_scalar_v1":"quotient");
 void *v=dlsym(h,n);assert(v);union fn f;if(k==0)f.g=(gen)v;else f.q=(quo)v;return f;
}
static uint64_t val(union fn f,int k,struct row r){return k?f.q((uint32_t)r.a,(uint32_t)r.m,(uint8_t)r.s1,(uint8_t)r.s2):f.g((uint32_t)r.a);}
static uint64_t now_ns(void){struct timespec t;assert(clock_gettime(CLOCK_MONOTONIC_RAW,&t)==0);return (uint64_t)t.tv_sec*1000000000ULL+t.tv_nsec;}
struct timing{uint64_t ns,sum;int c0,c1;};
__attribute__((noinline)) static struct timing timed(union fn f,int k,const struct row *r,size_t n,unsigned reps){
 uint64_t sum=0;int a=sched_getcpu();uint64_t t=now_ns();
 if(k==0)for(unsigned j=0;j<reps;j++)for(size_t i=0;i<n;i++)sum+=f.g((uint32_t)r[i].a);
 else for(unsigned j=0;j<reps;j++)for(size_t i=0;i<n;i++)sum+=f.q((uint32_t)r[i].a,(uint32_t)r[i].m,(uint8_t)r[i].s1,(uint8_t)r[i].s2);
 uint64_t e=now_ns();int b=sched_getcpu();return(struct timing){e-t,sum,a,b};
}
int main(int argc,char **argv){
 assert(argc==7);int k=atoi(argv[4]),reps=atoi(argv[5]),order=atoi(argv[6]);assert((k==0||k==1)&&reps>0&&(order==0||order==1));
 void *a=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL),*b=dlopen(argv[2],RTLD_NOW|RTLD_LOCAL);assert(a&&b);
 union fn c=bind(a,k,0,0),h=bind(b,k,1,0),id=bind(a,k,0,1);
 const size_t n=16384;struct row *r=malloc(n*sizeof *r);FILE *fp=fopen(argv[3],"rb");assert(fp&&r&&fread(r,sizeof *r,n,fp)==n&&fgetc(fp)==EOF);fclose(fp);
 uint64_t expected=0,identity=0;
 for(size_t i=0;i<n;i++){
  assert(r[i].a<=UINT32_MAX&&r[i].m<=UINT32_MAX&&r[i].s1<32&&r[i].s2<32&&(k||r[i].a));
  if(val(c,k,r[i])!=r[i].w||val(h,k,r[i])!=r[i].w){fprintf(stderr,"mismatch %zu\n",i);return 1;}expected+=r[i].w;identity+=(uint32_t)r[i].a;
 }
 printf("CHECK %zu %"PRIu64"\n",n,expected);assert(timed(c,k,r,n,1).sum==expected&&timed(h,k,r,n,1).sum==expected);
 struct timing floor=timed(id,k,r,n,reps);assert(floor.sum==identity*(uint64_t)reps);printf("BASE %"PRIu64" %"PRIu64" %d %d\n",floor.ns,floor.sum,floor.c0,floor.c1);
 for(int block=0;block<2;block++){char first=(order^block)?'H':'C',second=first=='C'?'H':'C';char labels[]={first,second,second,first};
  for(int j=0;j<4;j++){struct timing z=timed(labels[j]=='C'?c:h,k,r,n,reps);assert(z.sum==expected*(uint64_t)reps&&z.ns>0);
   printf("ARM %d %d %c %"PRIu64" %"PRIu64" %d %d\n",block,j,labels[j],z.ns,z.sum,z.c0,z.c1);}}
 free(r);dlclose(b);dlclose(a);return 0;
}
