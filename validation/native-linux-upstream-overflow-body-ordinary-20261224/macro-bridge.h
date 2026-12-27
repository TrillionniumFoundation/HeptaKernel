/* Host bridge evaluates C operands once and forwards copied integer values.
 * It does not claim a replacement of real kernel expression semantics. */
#ifdef NATIVE
#include "ordinary_math_v15.h"
static inline uint64_t fixture_native(unsigned op,unsigned ta,unsigned tb,unsigned td,uint64_t a,uint64_t b,bool *overflow){
    uint64_t input[6]={op,ta,tb,td,a,b},output[4]={UINT64_C(0xaabbccddeeff1122),0,0,UINT64_C(0x1122334455667788)};
    rec.native_calls++;
    uint64_t status=native_linux_mixed_integer_overflow_values_v1(input,sizeof(input),output+1,16);
    if(status||output[0]!=UINT64_C(0xaabbccddeeff1122)||output[3]!=UINT64_C(0x1122334455667788)||output[2]>1||input[0]!=op||input[1]!=ta||input[2]!=tb||input[3]!=td||input[4]!=a||input[5]!=b)rec.failures++;
    *overflow=(bool)output[2];return output[1];
}
#define FIX_CHECK_IMPL(op,stock,A,B,D,F) do{uint64_t _fixture_bits=fixture_native(op,TC(A),TC(B),TC(*D),(uint64_t)(A),(uint64_t)(B),&(F));*(D)=(typeof(*(D)))_fixture_bits;}while(0)
#define FIX_WRAP_IMPL(op,stock,T,A,B,R) do{bool _fixture_unused;uint64_t _fixture_bits=fixture_native(op,TC(A),TC(B),TC(R),(uint64_t)(A),(uint64_t)(B),&_fixture_unused);(R)=(T)_fixture_bits;}while(0)
#else
#define FIX_CHECK_IMPL(op,stock,A,B,D,F) do{(void)(op);(F)=stock(A,B,D);}while(0)
#define FIX_WRAP_IMPL(op,stock,T,A,B,R) do{(void)(op);(R)=stock(T,A,B);}while(0)
#endif
#define FIX_CHECK(op,stock,a,b,d) ({ \
    __auto_type _fixture_a=(a);__auto_type _fixture_b=(b);__auto_type _fixture_d=(d);bool _fixture_f; \
    FIX_CHECK_IMPL(op,stock,_fixture_a,_fixture_b,_fixture_d,_fixture_f); \
    fixture_trace(op,TC(_fixture_a),TC(_fixture_b),TC(*_fixture_d),(uint64_t)_fixture_a,(uint64_t)_fixture_b,(uint64_t)*_fixture_d,_fixture_f); \
    _fixture_f; })
#define FIX_WRAP(op,stock,T,a,b) ({ \
    __auto_type _fixture_a=(a);__auto_type _fixture_b=(b);T _fixture_r; \
    FIX_WRAP_IMPL(op,stock,T,_fixture_a,_fixture_b,_fixture_r); \
    fixture_trace((op)+4,TC(_fixture_a),TC(_fixture_b),TC(_fixture_r),(uint64_t)_fixture_a,(uint64_t)_fixture_b,(uint64_t)_fixture_r,false); \
    _fixture_r; })
#define check_add_overflow(a,b,d) FIX_CHECK(0,stock_check_add_overflow,a,b,d)
#define check_sub_overflow(a,b,d) FIX_CHECK(1,stock_check_sub_overflow,a,b,d)
#define check_mul_overflow(a,b,d) FIX_CHECK(2,stock_check_mul_overflow,a,b,d)
#define check_shl_overflow(a,b,d) FIX_CHECK(3,stock_check_shl_overflow,a,b,d)
#define wrapping_add(t,a,b) FIX_WRAP(0,stock_wrapping_add,t,a,b)
#define wrapping_sub(t,a,b) FIX_WRAP(1,stock_wrapping_sub,t,a,b)
#define wrapping_mul(t,a,b) FIX_WRAP(2,stock_wrapping_mul,t,a,b)
