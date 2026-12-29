// SPDX-License-Identifier: GPL-2.0-only
#include <stdint.h>
#include <stddef.h>
#define BAD (UINT64_C(1)<<63)
static uint32_t w(const unsigned char *p){return (uint32_t)p[0]|(uint32_t)p[1]<<8|(uint32_t)p[2]<<16|(uint32_t)p[3]<<24;}
uint64_t neutral_symrel(const unsigned char *p,uint64_t len){
 if(len<16||len>2048)return BAD;
 uint64_t n=w(p),s=w(p+4),r=w(p+8),extent=w(p+12);
 if(n<2||n>16||s<2||s>512||r>16||extent<1||extent>512||16+16*n+s+8*r!=len)return BAD;
 const unsigned char *table=p+16,*names=table+16*n,*rels=names+s;
 for(size_t j=0;j<16;j++)if(table[j])return BAD;
 if(names[0]||names[s-1])return BAD;
 for(size_t i=1;i<n;i++){
  const unsigned char *sym=table+16*i;
  uint64_t j=w(sym),v=w(sym+4),sz=w(sym+8);
  if(j<1||j>=s||!names[j])return BAD;
  while(j<s&&names[j]){if(names[j]<33||names[j]>126)return BAD;j++;}
  if(j==s)return BAD;
  unsigned info=sym[12],other=sym[13],section=sym[14]+256u*sym[15];
  if(other)return BAD;
  if(section==0){if(info!=16||v||sz)return BAD;}
  else if(section!=1||(info!=17&&info!=18)||!sz||v+sz>extent)return BAD;
 }
 uint64_t prev=0;
 for(size_t i=0;i<r;i++){
  uint64_t at=w(rels+8*i),info=w(rels+8*i+4),target=info>>8,kind=info&255;
  if(at<prev||at+4>extent||(kind!=1&&kind!=2)||!target||target>=n||w(table+16*target+12)!=16)return BAD;
  prev=at+4;
 }
 return n|(r<<8);
}
