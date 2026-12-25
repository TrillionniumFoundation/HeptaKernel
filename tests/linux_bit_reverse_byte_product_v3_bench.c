/* SPDX-License-Identifier: GPL-2.0-only */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <dlfcn.h>
#include <inttypes.h>
typedef uint64_t (*fn)(uint64_t);
struct row {uint64_t mode,x,want;};
static uint64_t ns(void){struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t))abort();return (uint64_t)t.tv_sec*1000000000+t.tv_nsec;}
int main(int argc,char **argv){
 if(argc!=7)return 2;
 static const char *names[]={"native_linux_bitrev8_value_v1","native_linux_bitrev16_value_v1","native_linux_bitrev32_value_v1","native_linux_bitrev8x4_value_v1"};
 static const char *cn[]={"const_0","const_1","const_2","const_3"};
 static const char *tags[]={"old","v2","v3","original_C_const"};
 fn f[4][4];void *h[4];for(int a=0;a<4;a++){h[a]=dlopen(argv[a+1],RTLD_NOW|RTLD_LOCAL);if(!h[a])abort();for(int m=0;m<4;m++){f[a][m]=(fn)dlsym(h[a],a==3?cn[m]:names[m]);if(!f[a][m])abort();}}
 FILE *in=fopen(argv[5],"rb");if(!in)abort();struct row *r=malloc(104340*sizeof(*r));if(!r||fread(r,sizeof(*r),104340,in)!=104340||fgetc(in)!=EOF)abort();fclose(in);
 size_t size[4]={0}; for(size_t i=0;i<104340;i++){if(r[i].mode>3)abort();size[r[i].mode]++;for(int a=0;a<4;a++)if(f[a][r[i].mode](r[i].x)!=r[i].want)abort();}
 unsigned flip=(unsigned)strtoul(argv[6],0,10);if(flip>1)abort();
 for(unsigned m=0;m<4;m++){struct row *v=malloc(size[m]*sizeof(*v));if(!v)abort();size_t p=0;for(size_t i=0;i<104340;i++)if(r[i].mode==m)v[p++]=r[i];if(p!=size[m])abort();
 unsigned repeat=m==0?512:32;uint64_t checks[4]={0};for(unsigned slot=0;slot<4;slot++){unsigned a=(slot+m+flip*2)%4;fn g=f[a][m];uint64_t acc=0;uint64_t start=ns();for(unsigned k=0;k<repeat;k++)for(size_t j=0;j<p;j++)acc+=g(v[j].x);uint64_t dur=ns()-start;checks[a]=acc;printf("%u %s %zu %"PRIu64" %"PRIu64"\n",m,tags[a],p*repeat,dur,acc);}for(int a=1;a<4;a++)if(checks[a]!=checks[0])abort();free(v);}
 free(r);for(int a=0;a<4;a++)dlclose(h[a]);return 0;
}
