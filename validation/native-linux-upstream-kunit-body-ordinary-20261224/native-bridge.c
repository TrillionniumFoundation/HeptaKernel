/* Exact typed external numerical projections for the untouched KUnit bodies. */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <assert.h>
#include <linux/polynomial.h>
#include "ordinary_math_v15.h"
unsigned long gcd(unsigned long a,unsigned long b){
#ifdef PROFILE32
    assert(a<=UINT32_MAX&&b<=UINT32_MAX);return native_linux_gcd_u32_typed_v1((uint32_t)a,(uint32_t)b);
#else
    return native_linux_gcd64_v1(a,b);
#endif
}
unsigned long int_sqrt(unsigned long x){
#ifdef PROFILE32
    assert(x<=UINT32_MAX);return native_linux_int_sqrt_u32_typed_v1((uint32_t)x);
#else
    return native_linux_int_sqrt64_v1(x);
#endif
}
uint64_t int_pow(uint64_t a,unsigned int b){return native_linux_int_pow_scalar_v1(a,b);}
unsigned int intlog2(uint32_t x){return native_linux_intlog2_scalar_v1(x);}
unsigned int intlog10(uint32_t x){return native_linux_intlog10_scalar_v1(x);}
void rational_best_approximation(unsigned long a,unsigned long b,unsigned long c,unsigned long d,unsigned long*n,unsigned long*m){
#ifdef PROFILE32
    assert(a<=UINT32_MAX&&b<=UINT32_MAX&&c<=UINT32_MAX&&d<=UINT32_MAX);
    uint64_t pair=native_linux_rational_best_approximation32_packed_v1((uint32_t)a,(uint32_t)b,(uint32_t)c,(uint32_t)d);*n=(uint32_t)pair;*m=pair>>32;
#else
    uint64_t in[4]={a,b,c,d},copy[4];memcpy(copy,in,sizeof(in));
    uint64_t out[4]={UINT64_C(0xaaaaaaaaaaaaaaaa),0,0,UINT64_C(0xbbbbbbbbbbbbbbbb)};
    assert(!native_linux_rational_best_approximation_v1(in,sizeof(in),out+1,16));
    assert(!memcmp(in,copy,sizeof(in))&&out[0]==UINT64_C(0xaaaaaaaaaaaaaaaa)&&out[3]==UINT64_C(0xbbbbbbbbbbbbbbbb));
    *n=out[1];*m=out[2];
#endif
}
long polynomial_calc(const struct polynomial *p,long data){
    size_t count=0;
#ifdef PROFILE32
    uint32_t in[258]={0},copy[258]={0};assert((long)(int32_t)data==data&&(long)(int32_t)p->total_divider==p->total_divider);
    in[0]=(uint32_t)data;in[1]=(uint32_t)p->total_divider;
#else
    uint64_t in[258]={0},copy[258]={0};in[0]=(uint64_t)data;in[1]=(uint64_t)p->total_divider;
#endif
    for(;;){assert(count<64);const struct polynomial_term *q=&p->terms[count];size_t pos=2+4*count;
#ifdef PROFILE32
        assert((long)(int32_t)q->coef==q->coef&&(long)(int32_t)q->divider==q->divider&&(long)(int32_t)q->divider_leftover==q->divider_leftover);
        in[pos]=q->deg;in[pos+1]=(uint32_t)q->coef;in[pos+2]=(uint32_t)q->divider;in[pos+3]=(uint32_t)q->divider_leftover;
#else
        in[pos]=q->deg;in[pos+1]=(uint64_t)q->coef;in[pos+2]=(uint64_t)q->divider;in[pos+3]=(uint64_t)q->divider_leftover;
#endif
        count++;if(!q->deg)break;
    }
    memcpy(copy,in,sizeof(in));
#ifdef PROFILE32
    uint32_t out[3]={0xaaaaaaaa,0,0xbbbbbbbb};
    assert(!native_linux_polynomial_calc32_linked_v1(in,(2+4*count)*4,out+1,4));assert(!memcmp(in,copy,sizeof(in))&&out[0]==0xaaaaaaaa&&out[2]==0xbbbbbbbb);int32_t result;memcpy(&result,out+1,4);return result;
#else
    uint64_t out[3]={UINT64_C(0xaaaaaaaaaaaaaaaa),0,UINT64_C(0xbbbbbbbbbbbbbbbb)};
#ifdef POLY_LINKED
    assert(!native_linux_polynomial_calc_linked_v1(in,(2+4*count)*8,out+1,8));
#else
    assert(!native_linux_polynomial_calc_v1(in,(2+4*count)*8,out+1,8));
#endif
    assert(!memcmp(in,copy,sizeof(in))&&out[0]==UINT64_C(0xaaaaaaaaaaaaaaaa)&&out[2]==UINT64_C(0xbbbbbbbbbbbbbbbb));int64_t result;memcpy(&result,out+1,8);return result;
#endif
}
