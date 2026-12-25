// SPDX-License-Identifier: GPL-2.0-only
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>
#include <time.h>
#include <dlfcn.h>
#include <unistd.h>
typedef uint64_t (*rotate)(const void*,uint64_t,void*,uint64_t,uint64_t);
#define ROWS 2979
#define SIZE 1028
static unsigned char rows[ROWS][SIZE];
static uint32_t l32(const unsigned char*p){return p[0]|(uint32_t)p[1]<<8|(uint32_t)p[2]<<16|(uint32_t)p[3]<<24;}
static uint64_t ns(void){struct timespec t;if(clock_gettime(CLOCK_MONOTONIC_RAW,&t))exit(8);return 1000000000ull*t.tv_sec+t.tv_nsec;}
static uint64_t sweep(rotate f,unsigned mode,unsigned reps,uint64_t *calls){
 uint64_t check=0;unsigned char output[544];
 for(unsigned rep=0;rep<reps;rep++)for(unsigned i=0;i<ROWS;i++){
  uint32_t meta=l32(rows[i]);unsigned w=meta&255,h=(meta>>8)&255,m=(meta>>16)&255;
  if(m!=mode)continue;
  unsigned il=((w+7)/8)*h,ow=m==1?w:h,oh=m==1?h:w,ol=((ow+7)/8)*oh;
  memset(output,0xa5,sizeof output);memset(output,0x73,16);memset(output+528,0x8c,16);
  if(f(rows[i]+4,il,output+16,ol,meta)!=ol||memcmp(output+16,rows[i]+516,512))exit(3);
  for(unsigned j=0;j<16;j++)if(output[j]!=0x73||output[528+j]!=0x8c)exit(4);
  check+=output[16];(*calls)++;
 }
 return check;
}
static rotate openfn(const char*p,const char*n){
 void *h=dlopen(p,RTLD_NOW|RTLD_LOCAL);if(!h){fprintf(stderr,"%s\n",dlerror());exit(5);}
 rotate f=(rotate)dlsym(h,n);if(!f)exit(6);return f;
}
int main(int argc,char **argv){
 if(argc!=6&&argc!=8)return 2;FILE*f=fopen(argv[1],"rb");if(!f||fread(rows,SIZE,ROWS,f)!=ROWS||fgetc(f)!=EOF)return 2;fclose(f);
 rotate a=openfn(argv[2],argc==8?argv[6]:"original_rotate"),b=openfn(argv[3],argc==8?argv[7]:"native_linux_font_glyph_rotate_supplied_v1");unsigned reps=atoi(argv[5]);if(!reps)return 2;
 const char *order=argv[4];if(strcmp(order,"ABBA")&&strcmp(order,"BAAB")&&strcmp(order,"AB"))return 2;
 unsigned invalid=0;const uint64_t wrong[8][3]={{0,0,65},{0,0,65<<8},{0,0,3<<16},{0,0,1<<24},{1,0,257},{0,1,257},{2,1,257},{1,2,257}};
 unsigned char in[512]={0},out[512];
 for(unsigned i=0;i<8;i++)for(unsigned j=0;j<2;j++){rotate g=j?b:a;memset(out,0xa5,512);if(g(in,wrong[i][0],out,wrong[i][1],wrong[i][2])!=(UINT64_C(1)<<63))return 9;for(unsigned k=0;k<512;k++)if(out[k]!=0xa5)return 9;invalid++;}
 printf("{\"invalid_refusals\":%u,\"blocks\":[",invalid);unsigned first=1;
 for(unsigned idx=0;idx<strlen(order);idx++)for(unsigned mode=0;mode<3;mode+=2){
  rotate g=order[idx]=='A'?a:b;uint64_t calls=0,t0=ns(),check=sweep(g,mode,reps,&calls),elapsed=ns()-t0;
  printf("%s{\"arm\":\"%c\",\"block\":%u,\"mode\":%u,\"calls\":%llu,\"ns\":%llu,\"checksum\":%llu}",first?"":",",order[idx],idx,mode,(unsigned long long)calls,(unsigned long long)elapsed,(unsigned long long)check);first=0;
 }
 puts("]}");return 0;
}
