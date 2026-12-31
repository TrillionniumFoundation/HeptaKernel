/* Explicit userspace compiler environment; no Linux body replacement. */
#ifndef HK_ATOMIC64_COMPILER_TRANSPORT
#define HK_ATOMIC64_COMPILER_TRANSPORT
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
#ifndef asm_inline
#define asm_inline asm __inline
#endif
#define __compiletime_error(msg) __attribute__((error(msg)))
#define likely(x) __builtin_expect(!!(x), 1)
#define unlikely(x) __builtin_expect(!!(x), 0)
#define __READ_ONCE(x) __atomic_load_n(&(x), __ATOMIC_RELAXED)
#define __WRITE_ONCE(x, value) __atomic_store_n(&(x), (value), __ATOMIC_RELAXED)
#define BUILD_BUG_ON(condition) _Static_assert(!(condition), "BUILD_BUG_ON")
#endif
