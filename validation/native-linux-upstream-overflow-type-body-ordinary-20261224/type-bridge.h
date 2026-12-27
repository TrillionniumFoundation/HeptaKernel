/* Pure numeric/compile-time-classification projections; no pointer values. */
#ifdef NATIVE
#include "ordinary_math_v15.h"
static inline bool type_over(unsigned mode,unsigned src,unsigned dst,uint64_t bits){
    rec.native_calls++;uint64_t z=native_linux_overflows_type_projection_v1(mode,src,dst,bits);
    if(z>1)rec.failures++;
    return z==1;
}
static inline bool type_cast(unsigned mode,unsigned src,unsigned dst,uint64_t bits){
    rec.native_calls++;uint64_t z=native_linux_castable_type_projection_v1(mode,src,dst,bits);
    if(z>1)rec.failures++;
    return z==1;
}
#define OF_IMPL(mode,a,T) type_over(mode,TC(a),TC((typeof(T))0),(uint64_t)(a))
#define CAST_LITERAL_IMPL(a,T) type_cast(1,TC(a),TC((typeof(T))0),(uint64_t)(a))
#define CAST_VAR_IMPL(n,T) type_cast(0,TC((typeof(n))0),TC((typeof(T))0),0)
#else
#define OF_IMPL(mode,a,T) ((mode)?stock___overflows_type_constexpr(a,T):stock___overflows_type(a,T))
#define CAST_LITERAL_IMPL(a,T) (!stock___overflows_type_constexpr(a,T))
#define CAST_VAR_IMPL(n,T) __same_type(n,T)
#endif
#define TRACE_OF(mode,n,T) ({__auto_type _tf_x=(n);bool _tf_ok=OF_IMPL(mode,_tf_x,T);fixture_trace(0,mode,TC(_tf_x),TC((typeof(T))0),(uint64_t)_tf_x,0,(uint64_t)_tf_ok,false);_tf_ok;})
#define __overflows_type(n,T) TRACE_OF(0,n,T)
#define __overflows_type_constexpr(n,T) TRACE_OF(1,n,T)
#define TRACE_CAST_LITERAL(n,T) ({__auto_type _tf_x=(n);bool _tf_pass=CAST_LITERAL_IMPL(_tf_x,T);fixture_trace(1,1,TC(_tf_x),TC((typeof(T))0),(uint64_t)_tf_x,0,(uint64_t)_tf_pass,false);_tf_pass;})
#define TRACE_CAST_VAR(n,T) ({bool _tf_pass=CAST_VAR_IMPL(n,T);fixture_trace(1,0,TC((typeof(n))0),TC((typeof(T))0),0,0,(uint64_t)_tf_pass,false);_tf_pass;})
#define castable_to_type(n,T) __builtin_choose_expr(__is_constexpr(n),TRACE_CAST_LITERAL(n,T),TRACE_CAST_VAR(n,T))
