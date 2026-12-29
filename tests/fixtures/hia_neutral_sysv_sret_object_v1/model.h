// SPDX-License-Identifier: GPL-2.0-only
#include <stdint.h>
typedef struct {uint64_t sum, xor_fold, or_fold;} triple;
static triple model(uint64_t a,uint64_t b,uint64_t c,uint64_t d,uint64_t e,uint64_t f,uint64_t g,uint64_t h) {
 triple result;
 result.sum=a+b+c+d+e+f+g+h;
 result.xor_fold=a^b^c^d^e^f^g^h;
 result.or_fold=a|b|c|d|e|f|g|h;
#ifdef WRONG
 uint64_t t=result.xor_fold;result.xor_fold=result.or_fold;result.or_fold=t;
#endif
 return result;
}
