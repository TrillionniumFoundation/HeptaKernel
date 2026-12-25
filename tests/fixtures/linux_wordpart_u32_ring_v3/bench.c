/* SPDX-License-Identifier: GPL-2.0-only */
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <dlfcn.h>
typedef uint64_t(*unary)(uint64_t);
typedef uint64_t(*binary)(uint64_t,uint64_t);
typedef struct{uint64_t mode,v,want;} row;
typedef struct{uint64_t mode,profile,v,want;} irow;
static uint64_t ns(void){struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t))abort();return (uint64_t)t.tv_sec*1000000000+t.tv_nsec;}
static uint64_t mu(unary f,row *v,size_t n,unsigned rep){uint64_t s=0;for(unsigned j=0;j<rep;j++)for(size_t i=0;i<n;i++)s+=f(v[i].v);return s;}
static uint64_t mb(binary f,irow *v,size_t n,unsigned rep){uint64_t s=0;for(unsigned j=0;j<rep;j++)for(size_t i=0;i<n;i++)s+=f(v[i].profile,v[i].v);return s;}
int main(int ac,char**av){
 if(ac!=9)return 2;
 unsigned linked=(unsigned)atoi(av[6]),mode=(unsigned)atoi(av[7]),flip=(unsigned)atoi(av[8]);if(linked>1||flip>1||mode>=(linked?3:6))return 3;
 const char *names[]={"native_linux_upper32_value_v1","native_linux_lower32_value_v1","native_linux_upper16_value_v1","native_linux_lower16_value_v1","native_linux_repeat_byte_value_v1","native_linux_repeat_byte_u32_value_v1"};
 unsigned narm=linked?3:4;unary f[4];binary b[3];void *h[4];for(unsigned k=0;k<narm;k++){h[k]=dlopen(av[k+1],RTLD_NOW|RTLD_LOCAL);if(!h[k])return 4;
  if(linked){*(void **)(&b[k])=dlsym(h[k],"native_linux_repeat_byte_ilp32_value_v1");if(!b[k])return 5;}else{char cs[16];snprintf(cs,sizeof(cs),"wide_%u",mode);*(void **)(&f[k])=dlsym(h[k],k==3?cs:names[mode]);if(!f[k])return 6;}}
 FILE *fp=fopen(av[5],"rb");if(!fp)return 7;row *v=NULL; irow *iv=NULL;size_t n=0;uint64_t want=0;
 if(!linked){row x;v=calloc(171788,sizeof(*v));if(!v)return 8;while(fread(&x,sizeof(x),1,fp)==1){if(x.mode!=mode)continue;if(n>=171788)return 9;for(unsigned k=0;k<narm;k++)if(f[k](x.v)!=x.want)return 10;v[n++]=x;want+=x.want;}}
 else{irow x;iv=calloc(8316,sizeof(*iv));if(!iv)return 8;while(fread(&x,sizeof(x),1,fp)==1){if(x.mode!=4||(x.profile>1?2:x.profile)!=mode)continue;if(n>=8316)return 9;for(unsigned k=0;k<narm;k++)if(b[k](x.profile,x.v)!=x.want)return 10;iv[n++]=x;want+=x.want;}}
 if(!n||ferror(fp)||!feof(fp))return 11;
 fclose(fp);unsigned rep=(unsigned)((65536+n-1)/n);want*=rep;
 for(unsigned k=0;k<narm;k++)if((linked?mb(b[k],iv,n,rep):mu(f[k],v,n,rep))!=want)return 12;
 const unsigned ord4[4][4]={{0,1,3,2},{1,2,0,3},{2,3,1,0},{3,0,2,1}};
 for(unsigned rr=0;rr<narm;rr++)for(unsigned sl=0;sl<narm;sl++){unsigned a=flip?narm-1-rr:rr,z=flip?narm-1-sl:sl,k=linked?(a+z)%3:ord4[a][z];uint64_t start=ns(),got=linked?mb(b[k],iv,n,rep):mu(f[k],v,n,rep),elapsed=ns()-start;if(got!=want||!elapsed)return 13;printf("%u %u %u %zu %u %llu %llu\n",rr,sl,k,n,rep,(unsigned long long)elapsed,(unsigned long long)got);}
 free(v);free(iv);return 0;
}
