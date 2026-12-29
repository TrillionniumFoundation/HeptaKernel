// SPDX-License-Identifier: GPL-2.0-only
#include <stdint.h>
typedef struct {uint64_t sum,status;} pair;
extern pair native_hia_neutral_sysv_variadic_v1(uint64_t,...);
static pair call_valid(unsigned n,const uint64_t *v) {
 switch(n){
  case 0:return native_hia_neutral_sysv_variadic_v1(0ULL);
  case 1:return native_hia_neutral_sysv_variadic_v1(1ULL,v[0]);
  case 2:return native_hia_neutral_sysv_variadic_v1(2ULL,v[0],v[1]);
  case 3:return native_hia_neutral_sysv_variadic_v1(3ULL,v[0],v[1],v[2]);
  case 4:return native_hia_neutral_sysv_variadic_v1(4ULL,v[0],v[1],v[2],v[3]);
  case 5:return native_hia_neutral_sysv_variadic_v1(5ULL,v[0],v[1],v[2],v[3],v[4]);
  case 6:return native_hia_neutral_sysv_variadic_v1(6ULL,v[0],v[1],v[2],v[3],v[4],v[5]);
  case 7:return native_hia_neutral_sysv_variadic_v1(7ULL,v[0],v[1],v[2],v[3],v[4],v[5],v[6]);
  default:return native_hia_neutral_sysv_variadic_v1(8ULL,v[0],v[1],v[2],v[3],v[4],v[5],v[6],v[7]);
 }
}
static pair model(unsigned n,const uint64_t *v){
 pair r={0,0};if(n>8){r.status=1;return r;}for(unsigned i=0;i<n;i++)r.sum+=v[i];
#ifdef WRONG
 r.sum^=1;
#endif
 return r;
}
