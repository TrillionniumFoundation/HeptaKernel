// SPDX-License-Identifier: GPL-2.0-only
#include <stdint.h>
typedef struct {uint64_t sum, fold;} pair;
static pair model(uint64_t a,uint64_t b,uint64_t c,uint64_t d,uint64_t e,uint64_t f,uint64_t g,uint64_t h) {
 pair result;
 result.sum=a+b+c+d+e+f+g+h;
#if MODE==0
 result.fold=a^b^c^d^e^f^g^h;
#else
 result.fold=a|b|c|d|e|f|g|h;
#endif
 return result;
}
