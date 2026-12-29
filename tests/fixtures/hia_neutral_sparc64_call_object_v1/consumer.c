typedef unsigned long u64;
extern u64 __ordinary_sparc_add(u64,u64);
__attribute__((noinline,noclone)) u64 __ordinary_sparc_call_add(u64 a,u64 b){return __ordinary_sparc_add(a,b)^90UL;}
