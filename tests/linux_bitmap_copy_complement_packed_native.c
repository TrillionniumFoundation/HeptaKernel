#define _GNU_SOURCE
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
extern uint32_t native_linux_bitmap_copy_clear_tail_packed(unsigned char *,uint64_t,const unsigned char *,uint64_t,uint32_t);
extern uint32_t native_linux_bitmap_complement_copy_packed(unsigned char *,uint64_t,const unsigned char *,uint64_t,uint32_t);
extern uint32_t native_linux_bitmap_complement_inplace_packed(unsigned char *,uint64_t,uint32_t);
typedef uint32_t (*copy_fn)(unsigned char *,uint64_t,const unsigned char *,uint64_t,uint32_t);
static copy_fn copies[2]={native_linux_bitmap_copy_clear_tail_packed,native_linux_bitmap_complement_copy_packed};
static uint64_t attempts,successes,short_views,compared;
static size_t page_size;
static void require(int ok,const char *message){if(!ok){fprintf(stderr,"%s\n",message);exit(1);}}
static void result(uint32_t got,uint32_t want){
    require(got==want,"unexpected HIA status");attempts++;
    if(want==0)successes++;else if(want==2)short_views++;else require(0,"bad oracle status");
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
static void expected_bits(unsigned char *dst,const unsigned char *src,uint32_t nbits,unsigned invert){
    uint64_t rounded=((uint64_t)nbits+7)/8*8;
    for(uint64_t bit=0;bit<nbits;bit++){
        unsigned value=((src[bit/8]>>(bit%8))&1u)^invert;
        unsigned char mask=(unsigned char)(1u<<(bit%8));
        if(value)dst[bit/8]|=mask;else dst[bit/8]&=(unsigned char)~mask;
    }
    for(uint64_t bit=nbits;bit<rounded;bit++)dst[bit/8]&=(unsigned char)~(1u<<(bit%8));
}
static void copy_case(uint32_t nbits,unsigned operation,unsigned sp,unsigned dp,unsigned shape,unsigned pattern){
    size_t required=((uint64_t)nbits+7)/8,source_len=required,destination_len=required;
    if(shape==1){source_len+=13;destination_len+=13;}
    if(shape==2&&required)destination_len--;
    if(shape==3&&required)source_len--;
    struct area src=area_new(required,source_len,sp,pattern,3);
    struct area dst=area_new(required,destination_len,dp,2,19);
    unsigned char *before=snapshot(src),*expected=snapshot(dst);
    uint32_t want=nbits&&(source_len<required||destination_len<required)?2:0;
    if(want==0&&nbits)expected_bits(expected+(dst.view-dst.body),before+(src.view-src.body),nbits,operation);
    result(copies[operation](dst.view,destination_len,src.view,source_len,nbits),want);
    same(dst.body,expected,dst.capacity);same(src.body,before,src.capacity);
    free(expected);free(before);area_free(dst);area_free(src);
}
static void inplace_case(uint32_t nbits,unsigned place,unsigned shape,unsigned pattern){
    size_t required=((uint64_t)nbits+7)/8,length=required;
    if(shape==1)length+=13;
    if(shape==2&&required)length--;
    struct area a=area_new(required,length,place,pattern,7);
    unsigned char *before=snapshot(a),*expected=snapshot(a);
    uint32_t want=nbits&&length<required?2:0;
    if(want==0&&nbits)expected_bits(expected+(a.view-a.body),before+(a.view-a.body),nbits,1);
    result(native_linux_bitmap_complement_inplace_packed(a.view,length,nbits),want);
    same(a.body,expected,a.capacity);free(expected);free(before);area_free(a);
}
static void exhaustive_byte_cases(void){
    for(uint32_t bits=1;bits<=8;bits++)for(unsigned value=0;value<256;value++){
        unsigned char src[64],dst[64],expected[64],before[64];
        memset(src,0xa5,sizeof src);src[1]=(unsigned char)value;memcpy(before,src,sizeof src);
        for(unsigned op=0;op<2;op++){
            memset(dst,0x5a,sizeof dst);memcpy(expected,dst,sizeof dst);
            expected_bits(expected+3,src+1,bits,op);
            result(copies[op](dst+3,1,src+1,1,bits),0);
            same(dst,expected,sizeof dst);same(src,before,sizeof src);
        }
        memcpy(dst,src,sizeof src);memcpy(expected,src,sizeof src);
        expected_bits(expected+1,before+1,bits,1);
        result(native_linux_bitmap_complement_inplace_packed(dst+1,1,bits),0);same(dst,expected,sizeof dst);
    }
}
static void upper_domain_short_cases(void){
    const uint32_t bits[]={UINT32_C(4294967040),UINT32_C(4294967288),UINT32_MAX};
    for(size_t i=0;i<sizeof bits/sizeof bits[0];i++){
        unsigned char src[64],dst[64],expected[64],before[64];
        memset(src,0xa5,sizeof src);memset(dst,0x5a,sizeof dst);
        memcpy(before,src,sizeof src);memcpy(expected,dst,sizeof dst);
        for(unsigned op=0;op<2;op++){
            result(copies[op](dst,sizeof dst,src,sizeof src,bits[i]),2);
            same(dst,expected,sizeof dst);same(src,before,sizeof src);
        }
        result(native_linux_bitmap_complement_inplace_packed(dst,sizeof dst,bits[i]),2);same(dst,expected,sizeof dst);
    }
}
static void inaccessible_cases(void){
    unsigned char *guard=mmap(NULL,page_size,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    require(guard!=MAP_FAILED,"inaccessible mmap");
    unsigned char *pointers[3]={NULL,guard,guard};const uint64_t lengths[3]={0,0,UINT64_MAX};
    for(unsigned k=0;k<3;k++){
        for(unsigned op=0;op<2;op++)result(copies[op](pointers[k],lengths[k],pointers[k],lengths[k],0),0);
        result(native_linux_bitmap_complement_inplace_packed(pointers[k],lengths[k],0),0);
    }
    const uint32_t bits[]={1,7,8,9,63,64,65};
    for(size_t i=0;i<sizeof bits/sizeof bits[0];i++){
        unsigned char dst[64],expected[64];memset(dst,0x5a,sizeof dst);memcpy(expected,dst,sizeof dst);
        for(unsigned op=0;op<2;op++){
            result(copies[op](guard,0,guard,UINT64_MAX,bits[i]),2);
            result(copies[op](dst,sizeof dst,guard,0,bits[i]),2);same(dst,expected,sizeof dst);
        }
        result(native_linux_bitmap_complement_inplace_packed(guard,0,bits[i]),2);
    }
    require(munmap(guard,page_size)==0,"inaccessible munmap");
}
int main(void){
    long p=sysconf(_SC_PAGESIZE);require(p>0&&p<=1048576,"page size");page_size=(size_t)p;
    uint32_t values[142];for(uint32_t i=0;i<130;i++)values[i]=i;
    const uint32_t extras[]={191,192,193,255,256,257,4095,4096,4097,65535,65536,65537};
    memcpy(values+130,extras,sizeof extras);
    for(size_t i=0;i<sizeof values/sizeof values[0];i++)for(unsigned pattern=0;pattern<3;pattern++){
        for(unsigned op=0;op<2;op++)for(unsigned sp=0;sp<3;sp++)for(unsigned dp=0;dp<3;dp++)for(unsigned shape=0;shape<4;shape++)copy_case(values[i],op,sp,dp,shape,pattern);
        for(unsigned place=0;place<3;place++)for(unsigned shape=0;shape<3;shape++)inplace_case(values[i],place,shape,pattern);
    }
    exhaustive_byte_cases();upper_domain_short_cases();inaccessible_cases();
    printf("{\"status\":\"PASS\",\"ordinary_bit_counts\":142,\"patterns\":3,\"placements\":3,\"exhaustive_byte_values\":256,\"exhaustive_tail_widths\":8,\"attempts\":%" PRIu64 ",\"successes\":%" PRIu64 ",\"short_view_no_write\":%" PRIu64 ",\"whole_buffer_bytes_compared\":%" PRIu64 ",\"page_size\":%zu,\"guest_entries\":0}\n",attempts,successes,short_views,compared,page_size);
    return 0;
}
