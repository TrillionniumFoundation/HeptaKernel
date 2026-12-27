/* Fixed scalar integer type identity projection. Never evaluate operands. */
#ifdef NATIVE
#include "ordinary_math_v15.h"
static inline bool numeric_same_type(unsigned a,unsigned b){
    rec.native_calls++;
    uint64_t z=native_linux_castable_type_projection_v1(0,a,b,0);
    if(z>1)rec.failures++;
    return z==1;
}
#define FIX_SAME(a,b) numeric_same_type(TC((typeof(a))0),TC((typeof(b))0))
#else
#define FIX_SAME(a,b) stock___same_type(a,b)
#endif
#define __same_type(a,b) ({bool _tf_identity=FIX_SAME(a,b);fixture_trace(2,0,TC((typeof(a))0),TC((typeof(b))0),0,0,(uint64_t)_tf_identity,false);_tf_identity;})
