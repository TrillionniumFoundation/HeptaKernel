/* SPDX-License-Identifier: GPL-2.0-only */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <dlfcn.h>
#include <inttypes.h>
typedef uint64_t(*nfn)(uint64_t,uint64_t,uint64_t);
typedef uint64_t(*cfn)(uint64_t,int);
struct row{uint64_t mode,x,index,valid,want;};
static uint64_t ns(void){struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t))abort();return(uint64_t)t.tv_sec*1000000000+t.tv_nsec;}
int main(int argc,char**argv){
 if(argc!=7)return 2;
 static const char *names[]={"native_linux_sign_extend32_value_v1","native_linux_sign_extend64_value_v1"};
 static const char *cn[]={"original32","original64"};
 static const char *tags[]={"old","v2","v3","original_C"};
 nfn n[3][2];cfn c[2];void *h[4];
 for(int k=0;k<4;k++){h[k]=dlopen(argv[k+1],RTLD_NOW|RTLD_LOCAL);if(!h[k])abort();for(int m=0;m<2;m++){if(k==3){c[m]=(cfn)dlsym(h[k],cn[m]);if(!c[m])abort();}else{n[k][m]=(nfn)dlsym(h[k],names[m]);if(!n[k][m])abort();}}}
 FILE *in=fopen(argv[5],"rb");if(!in)abort();struct row *r=malloc(50000*sizeof(*r));if(!r)abort();size_t total=fread(r,sizeof(*r),50000,in);if(fgetc(in)!=EOF)abort();fclose(in);size_t sizes[2]={0};
 for(size_t i=0;i<total;i++){struct row v=r[i];if(v.mode>1||v.valid>1)abort();for(int k=0;k<3;k++){if(n[k][v.mode](v.x,v.index,0)!=v.valid||n[k][v.mode](v.x,v.index,1)!=v.want)abort();}if(v.valid){if(c[v.mode](v.x,v.index)!=v.want)abort();sizes[v.mode]++;}}
 if(sizes[0]!=13113||sizes[1]!=26229)abort();
 unsigned flip=(unsigned)strtoul(argv[6],0,10);if(flip>3)abort();
 for(unsigned m=0;m<2;m++){struct row *v=malloc(sizes[m]*sizeof(*v));if(!v)abort();size_t p=0;for(size_t i=0;i<total;i++)if(r[i].mode==m&&r[i].valid)v[p++]=r[i];if(p!=sizes[m])abort();uint64_t sums[4]={0};unsigned rep=128;
 for(unsigned slot=0;slot<4;slot++){unsigned k=(slot+m+flip)%4;uint64_t sum=0,start=ns();if(k==3){cfn f=c[m];for(unsigned u=0;u<rep;u++)for(size_t j=0;j<p;j++)sum+=f(v[j].x,v[j].index);}else{nfn f=n[k][m];for(unsigned u=0;u<rep;u++)for(size_t j=0;j<p;j++)sum+=f(v[j].x,v[j].index,1);}uint64_t end=ns();sums[k]=sum;printf("%u %s %zu %"PRIu64" %"PRIu64"\n",m,tags[k],p*rep,end-start,sum);}
 for(unsigned k=1;k<4;k++)if(sums[k]!=sums[0])abort();
 free(v);}
 free(r);for(unsigned k=0;k<4;k++)dlclose(h[k]);return 0;
}
