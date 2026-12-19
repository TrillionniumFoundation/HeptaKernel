// SPDX-License-Identifier: GPL-2.0-only
/*
 * Finite ordinary C11 unit for the PIT elapsed lower-bound arithmetic adapter.
 * Fixture stage is SOURCE ONLY: no compiler, target, provider or guest call.
 * Direct C prototype; no custom loader, gate, assembly or invalid pointer.
 * The 135-byte backing and length/skew matrix follow the existing ns-time unit.
 * This vector sequence and signed/unsigned128 rational oracle are new.
 * __int128 is an explicit GCC-compatible extension in C11 mode.
 */
#include <inttypes.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if !defined(__STDC_VERSION__) || __STDC_VERSION__ < 201112L
#error "C11 mode is required."
#endif
#if !defined(__linux__) || !defined(__x86_64__) || !defined(__LP64__)
#error "Linux x86-64 LP64 is required."
#endif
#if !defined(__SIZEOF_INT128__) || __SIZEOF_INT128__ != 16
#error "Signed and unsigned128 integer extensions are required."
#endif
#if !defined(__BYTE_ORDER__) || !defined(__ORDER_LITTLE_ENDIAN__)
#error "Compiler target byte order is required."
#elif __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "Little-endian target is required."
#endif
_Static_assert(CHAR_BIT==8,"Eight-bit bytes.");
_Static_assert(sizeof(void*)==8,"64-bit pointers.");
_Static_assert(sizeof(size_t)==8,"64-bit size_t.");
_Static_assert(sizeof(long)==8,"LP64 long.");
_Static_assert(sizeof(uint64_t)==8,"64-bit words.");
_Static_assert(sizeof(uint32_t)==4,"32-bit result.");
__extension__ typedef __int128 oracle_int;
__extension__ typedef unsigned __int128 oracle_uint;
extern uint32_t native_pit_epoch_elapsed_lower_timespec64(
    uint8_t *output,uint64_t output_len,
    uint64_t first,uint64_t last,uint64_t quota);
#define ARRAY_COUNT(a) (sizeof(a)/sizeof((a)[0]))
static const uint64_t lengths[]={0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,31,64};
static const size_t skews[]={0,1,7};
enum {
    PREFIX_BYTES=32,MAX_SKEW=7,CAPACITY_BYTES=64,SUFFIX_BYTES=32,
    STORAGE_BYTES=PREFIX_BYTES+MAX_SKEW+CAPACITY_BYTES+SUFFIX_BYTES,
    DELTA_VECTORS=2048,QUOTA_VECTORS=2048,BOUNDARY_VECTORS=50,RANDOM_VECTORS=256,
    EXPECTED_VECTORS=4402,EXPECTED_CALLS=264120,EXPECTED_SHORT_CALLS=211296,
    EXPECTED_SUCCESS_CALLS=37068,EXPECTED_INVALID_CALLS=15756,
    EXPECTED_COMPARED_BYTES=35656200,ORACLE_SANITY_CASES=16
};
enum group_id { GROUP_DELTAS,GROUP_QUOTAS,GROUP_BOUNDARIES,GROUP_RANDOM,GROUP_COUNT };
static const char *const group_names[GROUP_COUNT]={
    "all_delta_translations","all_quota_edges","boundary_and_sentinel","fixed_seed_full_width"
};
struct group_expected { uint64_t vectors,calls,short_calls,success_calls,invalid_calls; };
static const struct group_expected expected_groups[GROUP_COUNT]={
    {2048,122880,98304,24576,0},{2048,122880,98304,12288,12288},
    {50,3000,2400,204,396},{256,15360,12288,0,3072}
};
_Static_assert(STORAGE_BYTES==135,"Exactly135 backing bytes.");
_Static_assert(ARRAY_COUNT(lengths)==20&&ARRAY_COUNT(skews)==3,"Length/alignment inventory.");
_Static_assert(DELTA_VECTORS+QUOTA_VECTORS+BOUNDARY_VECTORS+RANDOM_VECTORS==EXPECTED_VECTORS,"Vectors.");
_Static_assert(EXPECTED_VECTORS*20*3==EXPECTED_CALLS,"Calls.");
_Static_assert(EXPECTED_VECTORS*16*3==EXPECTED_SHORT_CALLS,"Short calls.");
_Static_assert(EXPECTED_SHORT_CALLS+EXPECTED_SUCCESS_CALLS+EXPECTED_INVALID_CALLS==EXPECTED_CALLS,"Statuses.");
_Static_assert(EXPECTED_CALLS*STORAGE_BYTES==EXPECTED_COMPARED_BYTES,"Compared bytes.");
struct expectation { uint32_t status; uint64_t seconds_bits,nanoseconds; };
struct counts {
    uint64_t vectors,calls,short_calls,success_calls,invalid_calls,compared_bytes;
    struct group_expected groups[GROUP_COUNT];
};

/* All u64 values fit in signed128. Reject before subtraction; then decompose
 * positive cycles into whole seconds/remainder in unsigned128. This does not
 * reproduce the HIA total-nanoseconds multiplication/provider pipeline. */
static int expected_result(uint64_t first,uint64_t last,uint64_t quota,
                           uint64_t len,struct expectation *out)
{
    oracle_int a,b,q,delta,windows;
    oracle_uint cycles,seconds,remainder,nanoseconds;
    out->status=0;out->seconds_bits=0;out->nanoseconds=0;
    if(len<UINT64_C(16)){out->status=2;return 1;}
    a=(oracle_int)first;b=(oracle_int)last;q=(oracle_int)quota;
    if(q<1||q>512||a>b||b>=q){out->status=1;return 1;}
    delta=b-a;windows=delta<=1?0:delta-1;
    if(delta<0||delta>511||windows<0||windows>510)return 0;
    cycles=(oracle_uint)windows*(oracle_uint)58976;
    seconds=cycles/(oracle_uint)1193182;
    remainder=cycles%(oracle_uint)1193182;
    nanoseconds=(remainder*(oracle_uint)1000000000)/(oracle_uint)1193182;
    if(cycles>(oracle_uint)30077760||seconds>25||
       remainder>=(oracle_uint)1193182||nanoseconds>=(oracle_uint)1000000000||
       seconds*(oracle_uint)1193182+remainder!=cycles||
       seconds*(oracle_uint)1000000000+nanoseconds>(oracle_uint)UINT64_C(25208023587))
        return 0;
    out->seconds_bits=(uint64_t)seconds;out->nanoseconds=(uint64_t)nanoseconds;
    return 1;
}
static int oracle_sanity(void)
{
    static const struct {
        uint64_t first,last,quota,len;
        uint32_t status;
        uint64_t seconds,nanoseconds;
    } rows[]={
        {0,0,512,16,0,0,0},{0,1,512,16,0,0,0},
        {0,2,512,16,0,0,49427497},{0,21,512,16,0,0,988549944},
        {0,22,512,16,0,1,37977441},{0,41,512,16,0,1,977099889},
        {0,42,512,16,0,2,26527386},{0,511,512,16,0,25,208023587},
        {0,0,1,16,0,0,0},{0,512,512,16,1,0,0},{1,0,512,16,1,0,0},
        {0,0,0,16,1,0,0},{0,0,513,16,1,0,0},{0,0,UINT64_MAX,16,1,0,0},
        {UINT64_MAX,0,0,15,2,0,0},
        {UINT64_C(18446744073709551600),UINT64_MAX,UINT64_MAX,0,2,0,0}
    };
    _Static_assert(ARRAY_COUNT(rows)==ORACLE_SANITY_CASES,"Oracle sanity inventory.");
    size_t i;
    for(i=0;i<ARRAY_COUNT(rows);++i){
        struct expectation r;
        if(!expected_result(rows[i].first,rows[i].last,rows[i].quota,rows[i].len,&r)||
           r.status!=rows[i].status||r.seconds_bits!=rows[i].seconds||r.nanoseconds!=rows[i].nanoseconds){
            fprintf(stderr,"oracle sanity failure at row %zu\n",i);return 0;
        }
    }
    return 1;
}
static void put_u64_le(uint8_t *out,uint64_t value)
{
    size_t i;for(i=0;i<8;++i){out[i]=(uint8_t)(value&UINT64_C(255));value>>=8;}
}
static uint8_t initial_byte(uint64_t first,uint64_t last,uint64_t quota,
                            uint64_t vector,uint64_t len,size_t skew,size_t at)
{
    uint64_t mixed=first^(last>>((at%8)*8))^(quota<<((at%7)+1));
    mixed+=vector*UINT64_C(37)+len*UINT64_C(19)+(uint64_t)skew*UINT64_C(11);
    mixed+=(uint64_t)at*UINT64_C(73)+(uint64_t)(at^skew);
    return (uint8_t)(mixed&UINT64_C(255));
}
static void print_hex(const char *name,const uint8_t *data)
{
    size_t i;fprintf(stderr,"%s=",name);
    for(i=0;i<STORAGE_BYTES;++i)fprintf(stderr,"%02x",(unsigned)data[i]);
    fputc('\n',stderr);
}

static int test_one_call(enum group_id group,uint64_t first,uint64_t last,
                         uint64_t quota,uint64_t len,size_t skew,struct counts *c)
{
    _Alignas(16) uint8_t actual[STORAGE_BYTES];
    uint8_t expected[STORAGE_BYTES];
    struct expectation want;
    uint32_t got;
    size_t i,base=PREFIX_BYTES+skew,first_difference=STORAGE_BYTES;
    uint64_t ordinal=c->calls;
    if((unsigned)group>=GROUP_COUNT||len>CAPACITY_BYTES||skew>MAX_SKEW||
       base+CAPACITY_BYTES+SUFFIX_BYTES>STORAGE_BYTES||
       c->calls>=EXPECTED_CALLS||c->groups[group].calls>=expected_groups[group].calls){
        fputs("fixture geometry or call budget failure\n",stderr);return 0;
    }
    if(!expected_result(first,last,quota,len,&want)){
        fputs("oracle range invariant failure\n",stderr);return 0;
    }
    for(i=0;i<STORAGE_BYTES;++i)
        actual[i]=initial_byte(first,last,quota,c->vectors,len,skew,i);
    memcpy(expected,actual,sizeof expected);
    if(want.status==0){
        put_u64_le(expected+base,want.seconds_bits);
        put_u64_le(expected+base+8,want.nanoseconds);
    }
    /* Pointer is always inside this real 135-byte array, even for len0.
     * All lengths are <=64. At least32 bytes remain on each side.
     * This is the fixture's sole target call site. */
    ++c->calls;++c->groups[group].calls;
    got=native_pit_epoch_elapsed_lower_timespec64(actual+base,len,first,last,quota);
    /* Visit every backing byte even if the return or an early byte mismatches. */
    for(i=0;i<STORAGE_BYTES;++i)
        if(actual[i]!=expected[i]&&first_difference==STORAGE_BYTES)first_difference=i;
    c->compared_bytes+=STORAGE_BYTES;
    if(got!=want.status||first_difference!=STORAGE_BYTES){
        fprintf(stderr,
            "target mismatch group=%s vector=%" PRIu64 " call=%" PRIu64
            " first=%" PRIu64 " last=%" PRIu64 " quota=%" PRIu64
            " len=%" PRIu64 " skew=%zu status=%" PRIu32 "/%" PRIu32
            " first_difference=%zu\n",
            group_names[group],c->vectors,ordinal,first,last,quota,len,skew,
            got,want.status,first_difference);
        print_hex("actual135",actual);print_hex("expected135",expected);
        return 0;
    }
    if(want.status==2){++c->short_calls;++c->groups[group].short_calls;}
    else if(want.status==1){++c->invalid_calls;++c->groups[group].invalid_calls;}
    else {++c->success_calls;++c->groups[group].success_calls;}
    return 1;
}
static int test_vector(enum group_id group,uint64_t first,uint64_t last,
                       uint64_t quota,struct counts *c)
{
    size_t i,j;
    if((unsigned)group>=GROUP_COUNT||c->vectors>=EXPECTED_VECTORS||
       c->groups[group].vectors>=expected_groups[group].vectors){
        fputs("fixture vector budget failure\n",stderr);return 0;
    }
    for(i=0;i<ARRAY_COUNT(lengths);++i)
        for(j=0;j<ARRAY_COUNT(skews);++j)
            if(!test_one_call(group,first,last,quota,lengths[i],skews[j],c))return 0;
    ++c->vectors;++c->groups[group].vectors;
    return 1;
}
static uint64_t splitmix64_next(uint64_t *state)
{
    uint64_t z;
    *state+=UINT64_C(0x9e3779b97f4a7c15);
    z=*state;
    z=(z^(z>>30))*UINT64_C(0xbf58476d1ce4e5b9);
    z=(z^(z>>27))*UINT64_C(0x94d049bb133111eb);
    return z^(z>>31);
}
static int run_vectors(struct counts *c)
{
    uint64_t d,q,middle,random_state=UINT64_C(0x17ab6e923cc84f51);
    size_t i;
    static const uint64_t boundary[]={
        0,1,2,510,511,512,513,UINT64_C(0x8000000000000000),
        UINT64_C(18446744073709551600),UINT64_MAX
    };
    _Static_assert(ARRAY_COUNT(boundary)*5==BOUNDARY_VECTORS,"Boundary vectors.");
    for(d=0;d<=511;++d){
        middle=(UINT64_C(511)-d)/2;
        if(!test_vector(GROUP_DELTAS,0,d,512,c)||
           !test_vector(GROUP_DELTAS,UINT64_C(511)-d,511,512,c)||
           !test_vector(GROUP_DELTAS,middle,middle+d,512,c)||
           !test_vector(GROUP_DELTAS,0,d,d+1,c))return 0;
    }
    for(q=1;q<=512;++q){
        if(!test_vector(GROUP_QUOTAS,0,0,q,c)||
           !test_vector(GROUP_QUOTAS,q-1,q-1,q,c)||
           !test_vector(GROUP_QUOTAS,0,q,q,c)||
           !test_vector(GROUP_QUOTAS,q,q-1,q,c))return 0;
    }
    for(i=0;i<ARRAY_COUNT(boundary);++i){
        uint64_t x=boundary[i];
        if(!test_vector(GROUP_BOUNDARIES,x,x,512,c)||
           !test_vector(GROUP_BOUNDARIES,0,x,512,c)||
           !test_vector(GROUP_BOUNDARIES,x,0,512,c)||
           !test_vector(GROUP_BOUNDARIES,0,0,x,c)||
           !test_vector(GROUP_BOUNDARIES,0,511,x,c))return 0;
    }
    for(i=0;i<RANDOM_VECTORS;++i){
        /* Explicit sequence; no unspecified C argument-evaluation ordering. */
        uint64_t first=splitmix64_next(&random_state);
        uint64_t last=splitmix64_next(&random_state);
        uint64_t quota=splitmix64_next(&random_state);
        if(!test_vector(GROUP_RANDOM,first,last,quota,c))return 0;
    }
    return 1;
}

static int complete_counts(const struct counts *c)
{
    size_t i;
    if(c->vectors!=EXPECTED_VECTORS||c->calls!=EXPECTED_CALLS||
       c->short_calls!=EXPECTED_SHORT_CALLS||c->success_calls!=EXPECTED_SUCCESS_CALLS||
       c->invalid_calls!=EXPECTED_INVALID_CALLS||c->compared_bytes!=EXPECTED_COMPARED_BYTES){
        fputs("final total inventory mismatch\n",stderr);return 0;
    }
    for(i=0;i<GROUP_COUNT;++i){
        const struct group_expected *got=&c->groups[i],*want=&expected_groups[i];
        if(got->vectors!=want->vectors||got->calls!=want->calls||
           got->short_calls!=want->short_calls||got->success_calls!=want->success_calls||
           got->invalid_calls!=want->invalid_calls){
            fprintf(stderr,"final group inventory mismatch: %s\n",group_names[i]);return 0;
        }
    }
    return 1;
}
int main(void)
{
    struct counts c={0};
    size_t i;
    if(!oracle_sanity()||!run_vectors(&c)||!complete_counts(&c))return EXIT_FAILURE;
    if(printf("{\"status\":\"PASS_FINITE_PIT_ELAPSED_LOWER_TIMESPEC64\","
              "\"vectors\":%" PRIu64 ",\"calls\":%" PRIu64
              ",\"short_calls\":%" PRIu64 ",\"success_calls\":%" PRIu64
              ",\"invalid_calls\":%" PRIu64 ",\"whole_backing_bytes_compared\":%" PRIu64
              ",\"backing_bytes\":135,\"lengths\":20,\"alignments\":3,"
              "\"oracle_sanity_cases\":16,\"oracle\":\"signed_unsigned_i128_rational_decomposition\","
              "\"typed_u32_result_checked\":true,\"whole_backing_array_checked\":true,"
              "\"provider_call_count_observed\":false,\"full_u64_tuple_exhaustive\":false,"
              "\"real_clock_exercised\":false,\"actual_kernel_caller_adoption\":false,"
              "\"groups\":[",
              c.vectors,c.calls,c.short_calls,c.success_calls,c.invalid_calls,c.compared_bytes)<0)
        return EXIT_FAILURE;
    for(i=0;i<GROUP_COUNT;++i){
        const struct group_expected *g=&c.groups[i];
        if(printf("%s{\"name\":\"%s\",\"vectors\":%" PRIu64
                  ",\"calls\":%" PRIu64 ",\"short_calls\":%" PRIu64
                  ",\"success_calls\":%" PRIu64 ",\"invalid_calls\":%" PRIu64 "}",
                  i?",":"",group_names[i],g->vectors,g->calls,g->short_calls,
                  g->success_calls,g->invalid_calls)<0)return EXIT_FAILURE;
    }
    if(fputs("]}\n",stdout)==EOF||fflush(stdout)==EOF)return EXIT_FAILURE;
    return EXIT_SUCCESS;
}
