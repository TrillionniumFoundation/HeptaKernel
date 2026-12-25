/* Original C defined domain only; wrapper retains rejected inputs. */
#include <stdint.h>
uint64_t checked_and_value(uint64_t a,uint64_t b,uint64_t c,uint64_t d,uint64_t n){if(n>128)return UINT64_MAX;return and_value(a,b,c,d,(unsigned)n);}
uint64_t checked_andnot_value(uint64_t a,uint64_t b,uint64_t c,uint64_t d,uint64_t n){if(n>128)return UINT64_MAX;return andnot_value(a,b,c,d,(unsigned)n);}
