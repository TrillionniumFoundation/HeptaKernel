// Original integer arithmetic only, never pointer hashing.
#include <stdint.h>
#include <stdlib.h>
typedef uint32_t u32;
typedef uint64_t u64;
#include "constants.inc"
#include "integer.inc"
uint64_t raw32(uint64_t v){return __hash_32_generic((u32)v);}
uint64_t original32(uint64_t v,unsigned bits){return hash_32((u32)v,bits);}
uint64_t original64(uint64_t v,unsigned bits){return hash_64_generic(v,bits);}
#ifdef UB_CONTROL
int main(int argc,char **argv){if(argc!=3)return 2;unsigned width=atoi(argv[1]),bits=atoi(argv[2]);volatile uint64_t v=width==32?original32(1,bits):original64(1,bits);return v?0:3;}
#endif
