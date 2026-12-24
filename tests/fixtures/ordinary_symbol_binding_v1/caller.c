#include <stdint.h>
#include <inttypes.h>
#include <stdio.h>
extern uint64_t __ordinary_probe(uint64_t);
int main(void)
{
    uint64_t x=UINT64_C(0x31a478beaf9d0371);
    const uint64_t boundary[]={0,1,11,22,33,44,UINT64_C(0x7fffffffffffffff),
    UINT64_C(0x8000000000000000),UINT64_MAX-44,UINT64_MAX-33,UINT64_MAX-22,
    UINT64_MAX-11,UINT64_MAX-1,UINT64_MAX};
    for(unsigned i=0;i<sizeof(boundary)/sizeof(boundary[0]);i++)
        printf("%016" PRIx64 " %016" PRIx64 "\n",boundary[i],__ordinary_probe(boundary[i]));
    for(unsigned i=0;i<1024;i++){
        x ^= x<<13; x ^= x>>7; x ^= x<<17;
        printf("%016" PRIx64 " %016" PRIx64 "\n",x,__ordinary_probe(x));
    }
    return 0;
}
