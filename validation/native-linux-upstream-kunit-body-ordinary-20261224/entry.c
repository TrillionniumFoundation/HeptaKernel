#include <kunit/test.h>
#ifndef FREESTANDING
#include <stdio.h>
#include <inttypes.h>
#endif
struct fixture_stats ordinary_stats={0,0,0,0,UINT64_C(14695981039346656037)};
void run_gcd(void);void run_int_log(void);void run_int_pow(void);
void run_int_sqrt(void);void run_polynomial(void);void run_rational(void);
static int ordinary_run(void){
    run_gcd();run_int_log();run_int_pow();run_int_sqrt();run_polynomial();run_rational();
    return ordinary_stats.cases!=82||ordinary_stats.assertions!=90||ordinary_stats.descriptions!=82||ordinary_stats.failures!=0;
}
#ifndef FREESTANDING
int main(void){int rc=ordinary_run();printf("{\"cases\":%u,\"assertions\":%u,\"descriptions\":%u,\"failures\":%u,\"digest\":%" PRIu64 "}\n",ordinary_stats.cases,ordinary_stats.assertions,ordinary_stats.descriptions,ordinary_stats.failures,ordinary_stats.digest);return rc;}
#else
/* Genuine i386 userspace ordinary fixture; exit only for test status. */
_Static_assert(sizeof(unsigned long)==4&&sizeof(void*)==4,"actual i386 widths");
__attribute__((noreturn)) void _start(void){int rc=ordinary_run();if(!rc&&ordinary_stats.digest!=EXPECTED_I386_DIGEST)rc=2;__asm__ volatile("int $0x80"::"a"(1),"b"(rc):"memory");__builtin_unreachable();}
#endif
