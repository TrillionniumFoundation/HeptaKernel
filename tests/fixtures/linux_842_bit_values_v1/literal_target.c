// SPDX-License-Identifier: GPL-2.0-only
/* Original isolated LZ4 numeric helpers on fixed supplied values, no compression state. */
typedef unsigned char U8;typedef unsigned int U32;typedef unsigned long long U64;typedef __SIZE_TYPE__ size_t;
#define FORCE_INLINE inline
#define BITS_PER_LONG (__SIZEOF_LONG__*8)
#define CONFIG_64BIT_USE (__SIZEOF_POINTER__==8)
#if __SIZEOF_POINTER__ == 8
#define CONFIG_64BIT
#endif
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define __LITTLE_ENDIAN
#endif
_Static_assert(sizeof(U32)==4&&sizeof(U64)==8&&sizeof(long)==TARGET_WIDTH/8,"ABI");
static size_t firstbit(size_t v){size_t n=0;while(!(v&1)){n++;v>>=1;}return n;}
static size_t lastbit(size_t v){size_t n=0;while(v>>1){n++;v>>=1;}return n;}
#define __ffs(v) firstbit(v)
#define __fls(v) lastbit(v)
#define get_unaligned(p) ({__typeof__(*(p)) x;U8 *__read_out842=(U8*)&x;const U8 *__read_in842=(const U8*)(p);for(unsigned i=0;i<sizeof(x);i++)__read_out842[i]=__read_in842[i];x;})
typedef U8 u8;typedef U32 u32;typedef U64 u64;typedef unsigned short u16;typedef u16 __be16;typedef u32 __be32;typedef u64 __be64;
struct sw842_param { u8 *in; u64 ilen; u8 bit; u8 *out; u64 olen; };
#define EINVAL 22
#define EOVERFLOW 75
#define ENOSPC 28
#define pr_debug(...) ((void)0)
#define GENMASK_INPUT_CHECK(h,l) 0
#define type_max(t) ((t)~(t)0)
#define BITS_PER_TYPE(t) (sizeof(t)*8)
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define cpu_to_be16(a) __builtin_bswap16(a)
#define cpu_to_be32(a) __builtin_bswap32(a)
#define cpu_to_be64(a) __builtin_bswap64(a)
#else
#define cpu_to_be16(a) (a)
#define cpu_to_be32(a) (a)
#define cpu_to_be64(a) (a)
#endif
#define put_unaligned(v,p) ({__typeof__(*(p)) x=(v); U8 *__local_out842=(U8*)(p); const U8 *__local_in842=(const U8*)&x; for(unsigned i=0;i<sizeof(x);i++)__local_out842[i]=__local_in842[i]; (void)0;})
#define be16_to_cpu(x) cpu_to_be16(x)
#define be32_to_cpu(x) cpu_to_be32(x)
#define be64_to_cpu(x) cpu_to_be64(x)
#include "parts.inc"
extern const U8 rows_begin[],rows_end[];
__asm__(".section .rodata\n.global rows_begin\n.global rows_end\nrows_begin:\n.incbin \"rows.bin\"\nrows_end:\n.previous\n");
static U32 le32(const U8*p){return (U32)p[0]|((U32)p[1]<<8)|((U32)p[2]<<16)|((U32)p[3]<<24);}
static U64 le64(const U8*p){return (U64)le32(p)|((U64)le32(p+4)<<32);}
static int evaluate(void){
 const U8*p=rows_begin;
 for(unsigned i=0;i<ROWS;i++){
  U8 local[16],output[8];for(unsigned j=0;j<16;j++)local[j]=p[4+j];
  for(unsigned j=0;j<8;j++)output[j]=p[20+j];
  U32 m=le32(p);struct sw842_param param={.in=local,.ilen=(m>>16)&255,.bit=(m>>8)&255,.out=output,.olen=(m>>24)&255};
  int status=do_data(&param,(U8)m);
  U64 result=(U8)status|((U64)(param.in-local)<<8)|((U64)param.bit<<16)|((U64)param.ilen<<24)|((U64)(param.out-output)<<32)|((U64)param.olen<<40);
  if(result!=le64(p+28))return 2;
  for(unsigned j=0;j<8;j++)if(output[j]!=p[36+j])return 2;
  for(unsigned j=0;j<16;j++)if(local[j]!=p[4+j])return 2;
  p+=44;
 }
 return p==rows_end?0:3;
}
#if defined(__x86_64__) || defined(__i386__)
__attribute__((force_align_arg_pointer))
#endif
void _start(void){
 int result=evaluate();
#if defined(__sparc__) && TARGET_WIDTH == 64
 register long g1 __asm__("g1")=1;register long o0 __asm__("o0")=result;__asm__ volatile("ta 0x6d"::"r"(g1),"r"(o0):"memory");
#elif defined(__sparc__)
 register int g1 __asm__("g1")=1;register int o0 __asm__("o0")=result;__asm__ volatile("ta 0x10"::"r"(g1),"r"(o0):"memory");
#elif defined(__i386__)
 __asm__ volatile("int $0x80"::"a"(1),"b"(result):"memory");
#elif defined(__x86_64__)
 __asm__ volatile("syscall"::"a"(60),"D"((long)result):"rcx","r11","memory");
#endif
 __builtin_unreachable();
}
