/* SPDX-License-Identifier: GPL-2.0-only */
#define _GNU_SOURCE
#include <inttypes.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include "linux_bitmap_and_reference.h"
_Static_assert(sizeof(unsigned long)==8 && sizeof(unsigned int)==4 && sizeof(size_t)==8 && CHAR_BIT==8,"x86-64 LP64 reference");
extern uint32_t native_linux_bitmap_and_inplace_words(unsigned char *,uint64_t,const unsigned char *,uint64_t,uint32_t);
extern uint32_t native_linux_bitmap_andnot_inplace_words(unsigned char *,uint64_t,const unsigned char *,uint64_t,uint32_t);
typedef uint32_t (*logic_fn)(unsigned char *,uint64_t,const unsigned char *,uint64_t,uint32_t);
static logic_fn functions[2]={native_linux_bitmap_and_inplace_words,native_linux_bitmap_andnot_inplace_words};
static uint64_t attempts,successes,short_views,compared,linux_checks,oracle_bits,empty_results,nonempty_results;
static uint64_t no_access_probes,probe_short,probe_zero;
static size_t page_size;
static void require(int ok,const char *message){if(!ok){fprintf(stderr,"%s\n",message);exit(1);}}
static void result(uint32_t got,uint32_t want,int probe){
    require(want<=2 && got==want,"unexpected HIA result");attempts++;
    if(probe){no_access_probes++;if(want==2)probe_short++;else{require(want==0,"probe result");probe_zero++;}}
    else if(want==2)short_views++;
    else{successes++;if(want==1)nonempty_results++;else empty_results++;}
}
static void same(const unsigned char *got,const unsigned char *want,size_t bytes){
    require(memcmp(got,want,bytes)==0,"whole-buffer mismatch");compared+=bytes;
}
struct area{unsigned char *mapping,*body,*view;size_t capacity,mapping_bytes;};
static struct area area_new(size_t required,size_t length,unsigned placement,unsigned pattern,unsigned salt){
    struct area a;
    a.capacity=((required+32+page_size-1)/page_size)*page_size;
    a.mapping_bytes=a.capacity+2*page_size;
    a.mapping=mmap(NULL,a.mapping_bytes,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    require(a.mapping!=MAP_FAILED,"mmap");a.body=a.mapping+page_size;
    require(mprotect(a.body,a.capacity,PROT_READ|PROT_WRITE)==0,"mprotect");
    require(length+1<=a.capacity,"placement capacity");
    a.view=placement==0?a.body:placement==1?a.body+a.capacity-length:a.body+1;
    for(size_t i=0;i<a.capacity;i++)a.body[i]=pattern==0?0:pattern==1?255:(unsigned char)((i*73u+salt*41u+(i>>3))^(i>>7));
    return a;
}
static void area_free(struct area a){require(munmap(a.mapping,a.mapping_bytes)==0,"munmap");}
static unsigned char *snapshot(struct area a){
    unsigned char *b=malloc(a.capacity);require(b!=NULL,"snapshot allocation");memcpy(b,a.body,a.capacity);return b;
}
static uint32_t expected_bits(unsigned char *dst,const unsigned char *src,size_t bytes,uint32_t nbits,unsigned operation){
    unsigned any=0;
    for(size_t bit=0;bit<bytes*8;bit++){
        unsigned a=(dst[bit/8]>>(bit%8))&1u,b=(src[bit/8]>>(bit%8))&1u;
        unsigned value=bit<(uint64_t)nbits && (operation?(a && !b):(a && b));
        unsigned char mask=(unsigned char)(1u<<(bit%8));
        if(value)dst[bit/8]|=mask;else dst[bit/8]&=(unsigned char)~mask;
        any|=value;oracle_bits++;
    }
    return any?1u:0u;
}
static void linux_reference(const unsigned char *expected,const unsigned char *original,const unsigned char *source,uint32_t bits,unsigned operation,uint32_t want){
    size_t bytes=8*(((uint64_t)bits+63)/64);
    require(bytes!=0 && want<=1,"nonempty reference domain");
    unsigned long *dst=malloc(bytes),*src=malloc(bytes),*pub=malloc(bytes);
    require(dst!=NULL&&src!=NULL&&pub!=NULL,"reference allocation");
    for(size_t word=0;word<bytes/sizeof(unsigned long);word++){
        unsigned long d,s;
        memcpy(&d,original+word*sizeof d,sizeof d);memcpy(&s,source+word*sizeof s,sizeof s);
        dst[word]=d;pub[word]=d;src[word]=s;
    }
    bool generic=operation?reference_bitmap_andnot_generic(dst,dst,src,bits):reference_bitmap_and_generic(dst,dst,src,bits);
    bool public_result=operation?reference_bitmap_andnot_public(pub,pub,src,bits):reference_bitmap_and_public(pub,pub,src,bits);
    require((uint32_t)generic==want && (uint32_t)public_result==want,"Linux and independent boolean oracle disagree");
    require(memcmp(dst,expected,bytes)==0 && memcmp(pub,expected,bytes)==0,"Linux and independent byte oracle disagree");
    linux_checks+=2;free(pub);free(src);free(dst);
}
static void ordinary_case(uint32_t bits,unsigned operation,unsigned sp,unsigned dp,unsigned shape,unsigned pattern){
    size_t required=8*(((uint64_t)bits+63)/64),source_len=required,destination_len=required;
    if(shape==1){source_len+=13;destination_len+=13;}
    if(shape==2&&required)destination_len--;
    if(shape==3&&required)source_len--;
    struct area src=area_new(required,source_len,sp,pattern,3);
    struct area dst=area_new(required,destination_len,dp,2,19);
    unsigned char *before=snapshot(src),*expected=snapshot(dst);
    uint32_t want=bits&&(source_len<required||destination_len<required)?2:0;
    if(want!=2&&bits){
        want=expected_bits(expected+(dst.view-dst.body),before+(src.view-src.body),required,bits,operation);
        linux_reference(expected+(dst.view-dst.body),dst.view,src.view,bits,operation,want);
    }
    require(mprotect(src.body,src.capacity,PROT_READ)==0,"source read-only protection");
    result(functions[operation](dst.view,destination_len,src.view,source_len,bits),want,0);
    same(dst.body,expected,dst.capacity);same(src.body,before,src.capacity);
    free(expected);free(before);area_free(dst);area_free(src);
}
static void exhaustive_byte_pairs(void){
    for(unsigned a=0;a<256;a++)for(unsigned b=0;b<256;b++)for(unsigned operation=0;operation<2;operation++){
        unsigned char src[64],dst[64],expected[64],before[64];
        memset(src,0xa5,sizeof src);memset(dst,0x5a,sizeof dst);
        for(unsigned j=0;j<8;j++){src[1+j]=(unsigned char)(a^(j*29u));dst[3+j]=(unsigned char)(b^(j*37u));}
        memcpy(before,src,sizeof src);memcpy(expected,dst,sizeof dst);
        uint32_t want=expected_bits(expected+3,src+1,8,8,operation);
        linux_reference(expected+3,dst+3,src+1,8,operation,want);
        result(functions[operation](dst+3,8,src+1,8,8),want,0);
        same(dst,expected,sizeof dst);same(src,before,sizeof src);
    }
}
static void padding_only_cases(void){
    for(uint32_t bits=1;bits<=129;bits++)if(bits%64)for(unsigned operation=0;operation<2;operation++){
        size_t required=8*(((uint64_t)bits+63)/64);
        unsigned char src[64],dst[64],expected[64],before[64];
        memset(src,operation?0:255,sizeof src);memset(dst,0x5a,sizeof dst);
        memset(dst+3,255,required);
        for(uint32_t bit=0;bit<bits;bit++)dst[3+bit/8]&=(unsigned char)~(1u<<(bit%8));
        memcpy(before,src,sizeof src);memcpy(expected,dst,sizeof dst);
        uint32_t want=expected_bits(expected+3,src+1,required,bits,operation);
        require(want==0,"dirty padding must not count as nonempty");
        linux_reference(expected+3,dst+3,src+1,bits,operation,want);
        result(functions[operation](dst+3,required,src+1,required,bits),want,0);
        for(size_t bit=bits;bit<required*8;bit++)
            require(((dst[3+bit/8]>>(bit%8))&1u)==0,"rounded tail padding was not cleared");
        same(dst,expected,sizeof dst);same(src,before,sizeof src);
    }
}
/* Deliberately unbacked FFI descriptors: controls only, not legal successful views. */
static void inaccessible_boundaries(void){
    unsigned char *bad_dst=mmap(NULL,page_size,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    unsigned char *bad_src=mmap(NULL,page_size,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    require(bad_dst!=MAP_FAILED&&bad_src!=MAP_FAILED&&bad_dst!=bad_src,"inaccessible mappings");
    const uint32_t values[]={UINT32_MAX,UINT32_MAX-1u,UINT32_MAX-63u,UINT32_C(0x80000000),65537u};
    for(unsigned operation=0;operation<2;operation++){
        for(size_t i=0;i<sizeof(values)/sizeof(values[0]);i++){
            uint32_t bits=values[i];uint64_t required=8*(((uint64_t)bits+63)/64);
            result(functions[operation](bad_dst,0,bad_src,0,bits),2,1);
            result(functions[operation](bad_dst,required,bad_src,required-1,bits),2,1);
            result(functions[operation](bad_dst,required-1,bad_src,required,bits),2,1);
        }
        result(functions[operation](bad_dst,0,bad_src,0,0),0,1);
        result(functions[operation](bad_dst,UINT64_MAX,bad_src,UINT64_MAX,0),0,1);
        result(functions[operation](NULL,0,NULL,0,0),0,1);
    }
    require(munmap(bad_dst,page_size)==0&&munmap(bad_src,page_size)==0,"boundary unmap");
}
int main(void){
    const uint16_t endian=1;
    require(*(const unsigned char *)&endian==1,"little-endian target");
    long page=sysconf(_SC_PAGESIZE);require(page>0&&page<=1048576,"page size");page_size=(size_t)page;
    require(!reference_bitmap_and_generic(NULL,NULL,NULL,0)&&!reference_bitmap_andnot_generic(NULL,NULL,NULL,0)&&
            !reference_bitmap_and_public(NULL,NULL,NULL,0)&&!reference_bitmap_andnot_public(NULL,NULL,NULL,0),"Linux zero no-access");
    const uint32_t values[]={0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47,48,49,50,51,52,53,54,55,56,57,58,59,60,61,62,63,64,65,66,67,68,69,70,71,72,73,74,75,76,77,78,79,80,81,82,83,84,85,86,87,88,89,90,91,92,93,94,95,96,97,98,99,100,101,102,103,104,105,106,107,108,109,110,111,112,113,114,115,116,117,118,119,120,121,122,123,124,125,126,127,128,129,191,192,193,255,256,257,4095,4096,4097,65535,65536,65537};
    for(size_t i=0;i<sizeof(values)/sizeof(values[0]);i++)
        for(unsigned operation=0;operation<2;operation++)for(unsigned sp=0;sp<3;sp++)for(unsigned dp=0;dp<3;dp++)
            for(unsigned shape=0;shape<4;shape++)for(unsigned pattern=0;pattern<3;pattern++)
                ordinary_case(values[i],operation,sp,dp,shape,pattern);
    exhaustive_byte_pairs();padding_only_cases();inaccessible_boundaries();
    require(empty_results>0&&nonempty_results>0,"both legal boolean results covered");
    printf("{\"status\":\"PASS\",\"operations\":2,\"ordinary_bit_counts\":142,\"patterns\":3,\"placements\":3,"
           "\"exhaustive_byte_pairs\":65536,\"padding_only_calls\":254,\"attempts\":%" PRIu64 ",\"valid_successes\":%" PRIu64
           ",\"valid_short_view_no_write\":%" PRIu64 ",\"empty_results\":%" PRIu64 ",\"nonempty_results\":%" PRIu64
           ",\"no_access_ffi_probes\":%" PRIu64 ",\"probe_short\":%" PRIu64 ",\"probe_zero\":%" PRIu64
           ",\"linux_reference_checks\":%" PRIu64 ",\"linux_constant_zero_checks\":4,\"oracle_bits\":%" PRIu64
           ",\"whole_buffer_bytes_compared\":%" PRIu64 ",\"page_size\":%zu,\"guest_entries\":0}\n",
           attempts,successes,short_views,empty_results,nonempty_results,no_access_probes,probe_short,probe_zero,
           linux_checks,oracle_bits,compared,page_size);
    return 0;
}
