// SPDX-License-Identifier: GPL-2.0-only
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <dlfcn.h>
typedef uint64_t (*checksum)(const void*,uint64_t,uint64_t);
typedef uint64_t (*populate)(void*,uint64_t,uint64_t);
typedef uint64_t (*checksum8)(const void*,uint64_t,const void*,uint64_t,uint64_t);
typedef uint64_t (*checksum4)(uint64_t,uint64_t,uint64_t);
struct funcs{populate tab[2];checksum8 c8;checksum f[8];checksum4 c4;};
static unsigned char *rows,*shadow;static size_t sz;
static uint32_t le32(const unsigned char*p){return p[0]|(uint32_t)p[1]<<8|(uint32_t)p[2]<<16|(uint32_t)p[3]<<24;}
static uint64_t le64(const unsigned char*p){return le32(p)|(uint64_t)le32(p+4)<<32;}
static uint64_t ns(void){struct timespec t;if(clock_gettime(CLOCK_MONOTONIC_RAW,&t))exit(8);return 1000000000ull*t.tv_sec+t.tv_nsec;}
static void *symbol(void*h,const char*n){void*p=dlsym(h,n);if(!p)exit(6);return p;}
static struct funcs openall(const char*p){
 void*h=dlopen(p,RTLD_NOW|RTLD_LOCAL);if(!h){fprintf(stderr,"%s\n",dlerror());exit(5);}
 struct funcs f;
 f.tab[0]=(populate)symbol(h,"native_linux_crc8_populate_msb_supplied_v1");f.tab[1]=(populate)symbol(h,"native_linux_crc8_populate_lsb_supplied_v1");f.c8=(checksum8)symbol(h,"native_linux_crc8_supplied_values_v1");
 const char*names[]={"native_linux_crc7_be_supplied_values_v1","native_linux_crc16_supplied_values_v1","native_linux_crc_ccitt_supplied_values_v1","native_linux_crc_itu_t_supplied_values_v1","native_linux_crc32_le_supplied_values_v1","native_linux_crc32_be_supplied_values_v1","native_linux_crc32c_supplied_values_v1","native_linux_crc_t10dif_supplied_values_v1"};
 for(unsigned i=0;i<8;i++)f.f[i]=(checksum)symbol(h,names[i]);f.c4=(checksum4)symbol(h,"native_linux_crc4_supplied_values_v1");return f;
}
static uint64_t sweep(struct funcs *f,uint64_t*calls,uint64_t*bytes){
 size_t pos=0;uint64_t check=0;
 while(pos<sz){
  if(sz-pos<704)exit(9);const unsigned char*r=rows+pos;uint32_t n=le32(r),cut=le32(r+4),poly=le32(r+8),q=le32(r+12);if(cut>n||q>1||n>sz-pos-704)exit(9);
  const unsigned char*d=r+704;unsigned char tabs[2][288];
  for(unsigned i=0;i<2;i++){memset(tabs[i],0xa5,288);memset(tabs[i]+16,0,256);if(f->tab[i](tabs[i]+16,256,poly)!=0||memcmp(tabs[i]+16,r+192+i*256,256))exit(10);for(unsigned j=0;j<16;j++)if(tabs[i][j]!=0xa5||tabs[i][272+j]!=0xa5)exit(10);(*calls)++;}
  uint64_t seed=le64(r+16),want=le64(r+24),whole=f->c8(tabs[q]+16,256,d,n,seed),mid=f->c8(tabs[q]+16,256,d,cut,seed),last=f->c8(tabs[q]+16,256,d+cut,n-cut,mid);
  if(whole!=want||last!=want)exit(11);check+=whole;(*calls)+=3;
  for(unsigned i=0;i<8;i++){
   seed=le64(r+32+16*i);want=le64(r+40+16*i);whole=f->f[i](d,n,seed);mid=f->f[i](d,cut,seed);last=f->f[i](d+cut,n-cut,mid);
   if(whole!=want||last!=want)exit(12);check+=whole;(*calls)+=3;
  }
  uint64_t v=f->c4(le64(r+160),le64(r+176),le64(r+168));if(v!=le64(r+184))exit(13);check+=v;(*calls)++;
  if(memcmp(d,shadow+pos+704,n))exit(14);(*bytes)+=(uint64_t)18*n;pos+=704+n;
 }
 return check;
}
int main(int argc,char**argv){
 if(argc!=5)return 2;
 FILE*f=fopen(argv[1],"rb");if(!f||fseek(f,0,SEEK_END))return 2;long n=ftell(f);if(n<0||fseek(f,0,SEEK_SET))return 2;sz=n;
 rows=malloc(sz);shadow=malloc(sz);if(!rows||!shadow||fread(rows,1,sz,f)!=sz)return 2;fclose(f);memcpy(shadow,rows,sz);struct funcs a=openall(argv[2]),b=openall(argv[3]);const char*order=argv[4];if(strcmp(order,"ABBA")&&strcmp(order,"BAAB"))return 2;
 printf("{\"blocks\":[");
 for(unsigned j=0;j<strlen(order);j++){
  uint64_t calls=0,bytes=0,t0=ns(),c=sweep(order[j]=='A'?&a:&b,&calls,&bytes),elapsed=ns()-t0;
  printf("%s{\"arm\":\"%c\",\"calls\":%llu,\"bytes\":%llu,\"ns\":%llu,\"checksum\":%llu}",j?",":"",order[j],(unsigned long long)calls,(unsigned long long)bytes,(unsigned long long)elapsed,(unsigned long long)c);
 }
 puts("]}");free(rows);free(shadow);return 0;
}
