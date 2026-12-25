#include <stdint.h>
#include <stddef.h>
#include <string.h>
/* Independently computed phase masks over one bounded supplied byte view.
 * A phase result is not trusted by any other phase, and is never an object-admission decision. */
struct rec{uint32_t name,type,flags,addr,off,size,link,info,align,ent;};
static uint32_t u32(const uint8_t *p){return (uint32_t)p[0]|(uint32_t)p[1]<<8|(uint32_t)p[2]<<16|(uint32_t)p[3]<<24;}
static int read_header(const uint8_t *b,size_t len,struct rec *r,uint32_t*n,uint32_t*s,uint64_t*t){
 static const uint8_t ident[16]={127,69,76,70,1,1,1};
 if(len<52||len>2048||memcmp(ident,b,16)||u32(b+16)!=0x30001||u32(b+20)!=1||u32(b+24)||u32(b+28)||u32(b+36)||u32(b+40)!=52||u32(b+44)!=(40u<<16))return 0;
 *t=u32(b+32);*n=u32(b+48)&65535;*s=u32(b+48)>>16;
 if(*t<52||*t%4||*n<2||*n>16||*s==0||*s>=*n||*t+40ull*(*n)>len)return 0;
 for(unsigned j=0;j<40;j++)if(b[*t+j])return 0;
 for(unsigned i=1;i<*n;i++){const uint8_t*p=b+*t+40*i;r[i]=(struct rec){u32(p),u32(p+4),u32(p+8),u32(p+12),u32(p+16),u32(p+20),u32(p+24),u32(p+28),u32(p+32),u32(p+36)};}
 return 1;
}
uint64_t phase_geometry(const uint8_t*b,size_t len){
 struct rec r[16];uint32_t n,s;uint64_t t;if(!read_header(b,len,r,&n,&s,&t))return 0;
 for(unsigned i=1;i<n;i++){struct rec q=r[i];uint64_t end=(uint64_t)q.off+q.size;
  if(q.addr||q.off<52||end>len||(q.align&&(q.align>64||(q.align&(q.align-1))||q.off%q.align)))return 0;
  if(q.size&&end>t&&q.off<t+40ull*n)return 0;
  if(q.type==2){if(!q.link||q.link>=n||r[q.link].type!=3||q.ent!=16||q.size%16||q.info>q.size/16)return 0;}
  for(unsigned j=1;j<i;j++){struct rec x=r[j];if(q.size&&x.size&&end>x.off&&(uint64_t)x.off+x.size>q.off)return 0;}
 }return 1;
}
uint64_t phase_names(const uint8_t*b,size_t len){
 struct rec r[16];uint32_t n,s;uint64_t t;if(!read_header(b,len,r,&n,&s,&t))return 0;
 if(r[s].type!=3||r[s].size<2)return 0;
 for(unsigned i=1;i<n;i++){
  struct rec q=r[i];if(!q.name||q.name>=r[s].size)return 0;
  switch(q.type){
   case 1:if(q.flags>7||(q.flags&5)==5||q.link||q.info||q.ent)return 0;break;
   case 3:{
    uint64_t end=(uint64_t)q.off+q.size;
    if(q.flags||q.link||q.info||q.ent||!q.size||q.off<52||end>len||b[q.off]||b[end-1])return 0;
    break;
   }
   case 2:if(q.flags)return 0;break;
   case 9:if(q.flags!=0&&q.flags!=64)return 0;break;
   default:return 0;
  }
 }return 1;
}
uint64_t phase_relations(const uint8_t*b,size_t len){
 struct rec r[16];uint32_t n,s;uint64_t t;if(!read_header(b,len,r,&n,&s,&t))return 0;
 for(unsigned i=1;i<n;i++){struct rec q=r[i];
  if(q.type==9){if(!q.link||q.link>=n||r[q.link].type!=2||!q.info||q.info>=n||r[q.info].type!=1||q.ent!=8||q.size%8)return 0;}
 }return 1;
}
