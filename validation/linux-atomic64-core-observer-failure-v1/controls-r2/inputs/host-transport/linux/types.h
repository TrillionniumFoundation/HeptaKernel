/* Exact host scalar/atomic64 layout transport for x86-64 LP64. */
#ifndef HK_ATOMIC64_TYPES_TRANSPORT
#define HK_ATOMIC64_TYPES_TRANSPORT
/* GNU pthread/sched headers require the host Linux UAPI __u and __s types. */
#include_next <linux/types.h>
#include <stdint.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int64_t s64;
typedef unsigned __int128 u128;
typedef struct { s64 counter; } atomic64_t;
#endif
