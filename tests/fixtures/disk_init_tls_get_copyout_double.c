/* SPDX-License-Identifier: GPL-2.0-only */
/* Explicit HOST-ONLY copy terminal double. No actual CR3 or user pointer is read. */
#include <stdint.h>
#include <stddef.h>
typedef uint64_t U;
static U mode, result, calls, bad, count, owners_pointer, owners_length;
static U pages[72], targets[72], npage;
static unsigned char plan_seen[192],stage_seen[4096];
static U rd(const unsigned char *p){U x=0;for(U i=0;i<8;i++)x|=(U)p[i]<<(8*i);return x;}
void tls_get_double_reset(U override,U returned){mode=override;result=returned;calls=bad=count=owners_pointer=owners_length=npage=0;
 for(U i=0;i<192;i++)plan_seen[i]=0;for(U i=0;i<4096;i++)stage_seen[i]=0;}
void tls_get_double_page(U page,void *target){if(npage>=72){bad=1;return;}pages[npage]=page;targets[npage++]=(U)target;}
U tls_get_double_stat(U key){return key==0?calls:key==1?bad:key==2?count:key==3?owners_pointer:owners_length;}
const unsigned char *tls_get_double_plan(void){return plan_seen;}
const unsigned char *tls_get_double_stage(void){return stage_seen;}
U native_disk_init_usercopy(const unsigned char *p,U pn,const unsigned char *o,U on,unsigned char *s,U sn){
 calls++;owners_pointer=(U)o;owners_length=on;
 if(pn!=192||on!=65600||sn!=4096){bad=2;return (U)-5;}
 for(U i=0;i<192;i++)plan_seen[i]=p[i];for(U i=0;i<4096;i++)stage_seen[i]=s[i];
 if(rd(p)!=0x3130305043554b48UL||rd(p+8)!=1||rd(p+16)!=1||rd(p+32)!=8||rd(p+40)!=8||rd(p+48)==0||rd(p+48)>2){
  bad=3;return (U)-5;}
 if(mode)return result;
 U dest[8],source[8];U used=0;
 for(U seg=0;seg<rd(p+48);seg++){
  const unsigned char *q=p+64+64*seg;
  U page=rd(q),off=rd(q+16),amount=rd(q+24),at=rd(q+32),target=0;
  for(U j=0;j<npage;j++)if(pages[j]==page){if(target){bad=4;return(U)-5;}target=targets[j];}
  if(!target||off>=4096||amount>4096-off||at!=used||amount>8-used){bad=5;return(U)-5;}
  for(U j=0;j<amount;j++){dest[used]=target+off+j;source[used]=at+j;used++;}
 }
 if(used!=8){bad=6;return(U)-5;}
 /* Validate both complete segments before publishing even in this host double. */
 for(U i=0;i<8;i++)*(unsigned char*)dest[i]=s[source[i]];
 count=8;return 8;
}
