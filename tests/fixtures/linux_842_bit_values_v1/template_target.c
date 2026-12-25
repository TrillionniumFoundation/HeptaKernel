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
#define get_unaligned(p) ({__typeof__(*(p)) x;U8 *out=(U8*)&x;const U8 *in=(const U8*)(p);for(unsigned i=0;i<sizeof(x);i++)out[i]=in[i];x;})
typedef U8 u8;typedef U32 u32;typedef U64 u64;typedef unsigned short u16;typedef u16 __be16;typedef u32 __be32;typedef u64 __be64;
struct sw842_param { u8 *in,*out; u64 olen; u8 bit; };
static int sw842_template_counts=0; static int template_repeat_count,template_short_data_count,template_zeros_count,template_end_count;
#define atomic_inc(p) (++*(p))
#define EINVAL 22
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
#include "parts.inc"
extern const U8 rows_begin[],rows_end[];
__asm__(".section .rodata\n.global rows_begin\n.global rows_end\nrows_begin:\n.incbin \"rows.bin\"\nrows_end:\n.previous\n");
static U32 le32(const U8*p){return (U32)p[0]|((U32)p[1]<<8)|((U32)p[2]<<16)|((U32)p[3]<<24);}
static U64 le64(const U8*p){return (U64)le32(p)|((U64)le32(p+4)<<32);}
static int evaluate(void){
 const U8*p=rows_begin;
 for(unsigned i=0;i<ROWS;i++){
  U8 local[16],in[7];for(unsigned j=0;j<16;j++)local[j]=p[16+j];
  for(unsigned j=0;j<7;j++)in[j]=p[32+j];
  U32 m=le32(p);U64 value=le64(p+4);U32 mode=le32(p+12);
  U8 kind=(U8)m,arg=(U8)(m>>8),bit=(U8)(m>>16),olen=(U8)(m>>24);
  struct sw842_param param={.in=in,.out=local,.olen=olen,.bit=bit};
  int status;
  if(mode==0){
   if(kind==0)status=add_repeat_template(&param,arg);
   else if(kind==1)status=add_short_data_template(&param,arg);
   else if(kind==2)status=add_zeros_template(&param);
   else status=add_end_template(&param);
  }else{
   param.out+=kind;status=add_bits(&param,value,arg);
  }
  U64 result=(U8)status|((U64)(param.out-local)<<8)|((U64)param.bit<<16)|((U64)param.olen<<24);
  if(result!=le64(p+39))return 2;
  if(template_repeat_count||template_short_data_count||template_zeros_count||template_end_count)return 4;
  for(unsigned j=0;j<16;j++)if(local[j]!=p[47+j])return 2;
  p+=63;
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
