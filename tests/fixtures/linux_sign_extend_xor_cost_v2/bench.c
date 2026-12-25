// SPDX-License-Identifier: GPL-2.0-only
#include <dlfcn.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
typedef uint64_t (*native_fn)(uint64_t,uint64_t,uint64_t);
typedef uint64_t (*original_fn)(uint64_t,int);
struct row{uint64_t value,index,expected;};
static uint64_t ns(void){struct timespec t;if(clock_gettime(CLOCK_MONOTONIC_RAW,&t))exit(7);return (uint64_t)t.tv_sec*1000000000+(uint64_t)t.tv_nsec;}
int main(int argc,char **argv){
    if(argc!=6)return 2;
    size_t n=(size_t)strtoull(argv[2],0,10),reps=(size_t)strtoull(argv[3],0,10);int bits=atoi(argv[4]),native=atoi(argv[5]);
    if(!n||!reps||(bits!=32&&bits!=64)||(native!=0&&native!=1))return 2;
    struct row *r=malloc(n*sizeof(*r));if(!r||fread(r,sizeof(*r),n,stdin)!=n||fgetc(stdin)!=EOF)return 3;
    void *lib=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);if(!lib)return 4;
    const char *sym=native?(bits==32?"native_linux_sign_extend32_value_v1":"native_linux_sign_extend64_value_v1"):(bits==32?"original32":"original64");
    void *p=dlsym(lib,sym);if(!p)return 5;native_fn nf;original_fn cf;memcpy(&nf,&p,sizeof(nf));memcpy(&cf,&p,sizeof(cf));
    uint64_t sum=0,start,duration=0,first=0;
    for(size_t rep=0;rep<=reps;rep++){
        start=ns();
        if(native){for(size_t j=0;j<n;j++){uint64_t v=nf(r[j].value,r[j].index,1);if(v!=r[j].expected)return 6;sum+=v;}}
        else{for(size_t j=0;j<n;j++){uint64_t v=cf(r[j].value,(int)r[j].index);if(v!=r[j].expected)return 6;sum+=v;}}
        uint64_t took=ns()-start;if(rep==0)first=took;else duration+=took;
    }
    printf("{\"rows\":%zu,\"repetitions\":%zu,\"checked_calls\":%zu,\"first_ns\":%" PRIu64 ",\"hot_ns\":%" PRIu64 ",\"checksum\":%" PRIu64 "}\n",n,reps,n*(reps+1),first,duration,sum);
    free(r);dlclose(lib);return 0;
}
