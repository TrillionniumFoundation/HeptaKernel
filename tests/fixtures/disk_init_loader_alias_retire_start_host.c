#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

struct region { uintptr_t address; size_t bytes; };
static const struct region regions[] = {
    {0x100000,4096}, {0x10f000,12288}, {0x1ff000,32768},
    {0x20f000,12288}, {0x300000,4096}, {0x5de000,4096}
};
static void fail(const char *what) {
    fprintf(stderr, "%s: %s\n", what, strerror(errno));
    exit(2);
}
static void read_exact(void *p, size_t n) {
    if (fread(p, 1, n, stdin) != n) fail("short input");
}
static void write_exact(const void *p, size_t n) {
    if (fwrite(p, 1, n, stdout) != n) fail("short output");
}
static void emit_allocations(void) {
    for (size_t i=0; i<sizeof(regions)/sizeof(regions[0]); ++i)
        write_exact((void *)regions[i].address, regions[i].bytes);
}
int main(int argc, char **argv) {
    if (argc != 5) { fprintf(stderr,"need library, export, text, export offset\n"); return 2; }
    FILE *text_file=fopen(argv[3],"rb");
    if (!text_file || fseek(text_file,0,SEEK_END)) fail("open text");
    long length=ftell(text_file);
    if (length<=0 || length>1048576 || fseek(text_file,0,SEEK_SET)) fail("text length");
    unsigned char *expected=malloc((size_t)length);
    if (!expected || fread(expected,1,(size_t)length,text_file)!=(size_t)length) fail("read text");
    if (fclose(text_file)) fail("close text");
    errno=0;
    char *end=NULL;
    uint64_t entry_offset=strtoull(argv[4],&end,10);
    if (errno || !end || *end || entry_offset>=(uint64_t)length) fail("export offset");
    void *library=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);
    if (!library) { fprintf(stderr,"dlopen: %s\n",dlerror()); return 2; }
    void *symbol=dlsym(library,argv[2]);
    if (!symbol) { fprintf(stderr,"dlsym failed\n"); return 2; }
    uint64_t (*subject)(uint64_t,uint64_t,uint64_t,uint64_t);
    memcpy(&subject,&symbol,sizeof(subject));
    const unsigned char *loaded=(const unsigned char *)symbol-entry_offset;
    if (memcmp(loaded,expected,(size_t)length)) { fprintf(stderr,"loaded text differs\n"); return 2; }
    for (size_t i=0;i<sizeof(regions)/sizeof(regions[0]);++i) {
        void *p=mmap((void *)regions[i].address,regions[i].bytes,PROT_READ|PROT_WRITE,
                    MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE,-1,0);
        if (p!=(void *)regions[i].address) fail("MAP_FIXED_NOREPLACE");
    }
    uint64_t header[2];
    read_exact(header,sizeof(header));
    if (header[0]!=UINT64_C(0x4c41534f42533100) || header[1]>10000) {
        fprintf(stderr,"bad protocol header\n"); return 2;
    }
    write_exact(header,sizeof(header));
    for (uint64_t index=0;index<header[1];++index) {
        uint64_t args[4];
        read_exact(args,sizeof(args));
        for (size_t i=0;i<sizeof(regions)/sizeof(regions[0]);++i)
            read_exact((void *)regions[i].address,regions[i].bytes);
        if (memcmp(loaded,expected,(size_t)length)) {
            fprintf(stderr,"text changed before entry\n"); return 2;
        }
        emit_allocations();
        if (fflush(stdout)) fail("flush pre-entry");
        uint64_t result=subject(args[0],args[1],args[2],args[3]);
        if (memcmp(loaded,expected,(size_t)length)) {
            fprintf(stderr,"text changed after entry\n"); return 2;
        }
        write_exact(&result,sizeof(result));
        emit_allocations();
    }
    if (fgetc(stdin)!=EOF) { fprintf(stderr,"unexpected trailing input\n"); return 2; }
    if (fflush(stdout)) fail("flush final output");
    for (size_t i=0;i<sizeof(regions)/sizeof(regions[0]);++i)
        if (munmap((void *)regions[i].address,regions[i].bytes)) fail("munmap");
    free(expected);
    if (dlclose(library)) { fprintf(stderr,"dlclose failed\n"); return 2; }
    return 0;
}
