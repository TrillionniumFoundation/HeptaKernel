/* SPDX-License-Identifier: GPL-2.0-only */
#include <stdint.h>
#include <stddef.h>
#include <string.h>

static const unsigned char *expected_disk;
static unsigned char *expected_runtime, *expected_late;
static uint32_t fetch_status, fetch_calls, prepare_calls, bad;
static uint64_t fetch_diagnostic, declared_size, prepare_status;
static uint64_t old_failure, old_fetch_count, old_load_count;
static uint64_t boundary[16];
static uint64_t word(const unsigned char *p) { uint64_t v; memcpy(&v,p,8); return v; }
static void put(unsigned char *p,uint64_t v) { memcpy(p,&v,8); }

void configure(const unsigned char *disk,unsigned char *runtime,unsigned char *late,
               uint32_t fetch_code,uint64_t diagnostic,uint64_t size,uint64_t prepare_code) {
    expected_disk=disk;expected_runtime=runtime;expected_late=late;
    fetch_status=fetch_code;fetch_diagnostic=diagnostic;declared_size=size;prepare_status=prepare_code;
    old_failure=word(runtime+24);old_fetch_count=word(runtime+64);old_load_count=word(runtime+72);
    fetch_calls=prepare_calls=bad=0;memset(boundary,0,sizeof(boundary));
}
uint64_t observations(void) { return fetch_calls|((uint64_t)prepare_calls<<16)|((uint64_t)bad<<32); }
const void *observed_boundaries(void) { return boundary; }

uint32_t native_disk_init_exec_fetch(const unsigned char *disk,size_t disk_bytes,
        unsigned char *runtime,size_t runtime_bytes,unsigned char *image,size_t image_bytes) {
    int bound=disk==expected_disk && disk_bytes==4194304 && runtime==expected_runtime &&
        runtime_bytes==512 && image==expected_late+1256 && image_bytes==65536 &&
        !fetch_calls && !prepare_calls && word(runtime+24)==old_failure;
    boundary[0]=disk_bytes;boundary[1]=runtime_bytes;boundary[2]=image_bytes;
    boundary[3]=word(runtime+16);boundary[4]=word(runtime+64);boundary[5]=word(runtime+72);
    boundary[6]=word(runtime+24);boundary[7]=(uint64_t)bound;
    fetch_calls++;if(!bound)bad++;
    put(runtime+16,6);put(runtime+64,old_fetch_count+2);put(runtime+160,declared_size);
    put(runtime+256,0xd15c);put(runtime+304,fetch_diagnostic);
    image[0]=0xa1;image[1]=0xb2;image[65534]=0xc3;image[65535]=0xd4;
    return fetch_status;
}

uint64_t native_disk_init_exec_prepare(const unsigned char *image,size_t image_bytes,
        unsigned char *runtime,size_t runtime_bytes,unsigned char *startup,size_t startup_bytes) {
    int bound=image==expected_late+1256 && image_bytes==declared_size && image_bytes<=65536 &&
        runtime==expected_runtime && runtime_bytes==512 && startup==expected_late && startup_bytes==152 &&
        fetch_calls==1 && !prepare_calls && !fetch_status && word(runtime+16)==6 &&
        word(runtime+64)==old_fetch_count+2 && word(runtime+72)==old_load_count && word(runtime+24)==old_failure;
    boundary[8]=image_bytes;boundary[9]=runtime_bytes;boundary[10]=startup_bytes;
    boundary[11]=word(runtime+16);boundary[12]=word(runtime+64);boundary[13]=word(runtime+72);
    boundary[14]=word(runtime+24);boundary[15]=(uint64_t)bound;
    prepare_calls++;if(!bound)bad++;
    put(runtime+16,7);put(runtime+72,old_load_count+1);
    put(startup,0x400000af);put(startup+8,64);put(startup+16,56);put(startup+24,2);
    if(!prepare_status) {
        put(startup+32,0x40002000);put(startup+40,0x400000af);put(startup+48,0x40000040);
        put(startup+56,56);put(startup+64,2);put(runtime+168,0x400000af);
    }
    return prepare_status;
}
