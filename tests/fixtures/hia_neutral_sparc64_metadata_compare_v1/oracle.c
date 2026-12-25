#include <stdint.h>
#include <string.h>
#include "shape_bytes.h"
/* Exact two named metadata ranges only; intentionally not ELF validation. */
uint64_t ordinary_shape_oracle(uint64_t mode,const unsigned char *p,uint64_t n){
 if(mode==0 && n==632)return memcmp(p,header0,64)||memcmp(p+248,table0,384)?1:0;
 if(mode==1 && n==752)return memcmp(p,header1,64)||memcmp(p+304,table1,448)?1:0;
 return 2;
}
