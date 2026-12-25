/* Same caller-facing mathematical domain, no invalid call into original C. */
#include <stdint.h>
uint64_t checked_original_value(uint64_t a,uint64_t b,uint64_t c,uint64_t d,uint64_t n){
 if(n>256)return UINT64_MAX;
 return original_value(a,b,c,d,(unsigned int)n);
}
