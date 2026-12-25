#include <stdint.h>
#include <stddef.h>
#include <string.h>
/* Independent bounded metadata shape, never casts supplied bytes to a native ELF object. */
struct view {uint32_t name,kind,flags,addr,off,size,link,info,align,entsize;};
static uint32_t read32(const uint8_t *p){return (uint32_t)p[0]|(uint32_t)p[1]<<8|(uint32_t)p[2]<<16|(uint32_t)p[3]<<24;}
uint64_t shape_c(const uint8_t *p,size_t len){
 static const uint8_t ident[16]={0x7f,69,76,70,1,1,1};
 if(len<52||len>2048||memcmp(p,ident,16)||read32(p+16)!=0x30001||read32(p+20)!=1||read32(p+24)||read32(p+28)||read32(p+36)||read32(p+40)!=52||read32(p+44)!=(40u<<16))return 0;
 uint64_t table=read32(p+32);uint32_t packed=read32(p+48),n=packed&65535,s=packed>>16;
 if(table<52||table%4||n<2||n>16||s==0||s>=n||table+40*n>len)return 0;
 struct view a[16];
 for(uint32_t i=0;i<n;i++){const uint8_t *q=p+table+40*i;a[i]=(struct view){read32(q),read32(q+4),read32(q+8),read32(q+12),read32(q+16),read32(q+20),read32(q+24),read32(q+28),read32(q+32),read32(q+36)};}
 for(unsigned j=0;j<40;j++)if(p[table+j])return 0;
 for(uint32_t i=1;i<n;i++){
   struct view v=a[i];uint64_t end=(uint64_t)v.off+v.size;
   if(v.addr||v.off<52||end>len||(v.align&&(v.align>64||(v.align&(v.align-1))||v.off%v.align)))return 0;
   if(v.size&&end>table&&v.off<table+40*n)return 0;
   for(uint32_t j=1;j<i;j++){struct view t=a[j];if(v.size&&t.size&&end>t.off&&(uint64_t)t.off+t.size>v.off)return 0;}
   switch(v.kind){
    case 1: if(v.flags>7||(v.flags&5)==5||v.link||v.info||v.entsize)return 0;break;
    case 3: if(v.flags||!v.size||v.link||v.info||v.entsize||p[v.off]||p[end-1])return 0;break;
    case 2: if(v.flags||v.link<1||v.link>=n||a[v.link].kind!=3||v.entsize!=16||v.size%16||v.info>v.size/16)return 0;break;
    case 9: if(v.flags||v.link<1||v.link>=n||a[v.link].kind!=2||v.info<1||v.info>=n||a[v.info].kind!=1||v.entsize!=8||v.size%8)return 0;break;
    default:return 0;
   }
 }
 if(a[s].kind!=3||a[s].size<2)return 0;
 for(uint32_t i=1;i<n;i++)if(a[i].name<1||a[i].name>=a[s].size)return 0;
 return 1;
}
