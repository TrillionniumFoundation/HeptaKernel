#include <stdint.h>
#ifndef DELTA
#error Supply DELTA
#endif
#ifdef WEAK
__attribute__((weak))
#endif
uint64_t __ordinary_probe(uint64_t input)
{
    return input + (uint64_t)DELTA;
}
