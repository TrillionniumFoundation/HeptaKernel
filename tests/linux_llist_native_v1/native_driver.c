/* SPDX-License-Identifier: GPL-2.0-only */
/* Frozen host transport: original-C comparison and owned-lifetime pthread tests. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#if !defined(__x86_64__)
#error "The admitted subject is x86-64 only"
#endif
_Static_assert(sizeof(void *)==8 && sizeof(uint64_t)==8,"64-bit ABI");
#define NODE_STRIDE 128U
#define HEAD_COUNT 2U
#define SEQ_NODES 24U
#define CONCURRENT_NODES 4096U
#define PRODUCERS 4U
#define MAX_THREADS 8U
#define MAX_EVENTS 65536U
#define ARG_HEAD0 UINT64_MAX
#define ARG_HEAD1 (UINT64_MAX-1)
#define ARG_NULL (UINT64_MAX-2)
#define ARG_LAST (UINT64_MAX-3)
static char output_root[PATH_MAX];
static FILE *journal;
static uint64_t seq_returned[2][8];
static uint64_t threaded_returned[2][8];
static unsigned seq_steps, data_controls, completed_concurrency_phases;
static const char *failure_kind, *failure_detail;
static int failure_operation=-1;
static unsigned failure_step;
static void die(const char *message) {
    fprintf(stderr,"transport failure: %s (errno=%d)\n",message,errno);
    exit(2);
}
static void need(bool value,const char *message) { if(!value)die(message); }
static uint64_t tick(void) {
    struct timespec t;need(clock_gettime(CLOCK_MONOTONIC,&t)==0,"clock");
    return (uint64_t)t.tv_sec*1000000000ULL+(uint64_t)t.tv_nsec;
}
static int create_file(const char *name) {
    char path[PATH_MAX];
    int n=snprintf(path,sizeof(path),"%s/%s",output_root,name);
    need(n>0&&(size_t)n<sizeof(path),"output path");
    int fd=open(path,O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0600);
    need(fd>=0,"fresh evidence file");
    return fd;
}
static void write_all(int fd,const void *buffer,size_t bytes) {
    const unsigned char *p=buffer;
    while(bytes) {
        ssize_t n=write(fd,p,bytes);
        if(n<0&&errno==EINTR)continue;
        need(n>0,"evidence write");
        p+=(size_t)n;bytes-=(size_t)n;
    }
}
static void event(const char *stage,unsigned step,unsigned op,uint64_t a,uint64_t b,
                  uint64_t c,uint64_t result) {
    need(fprintf(journal,"{\"stage\":\"%s\",\"step\":%u,\"operation\":\"f%u\","
        "\"arguments\":[%" PRIu64 ",%" PRIu64 ",%" PRIu64 "],"
        "\"result\":%" PRIu64 "}\n",stage,step,op,a,b,c,result)>0,"journal write");
    need(fflush(journal)==0,"journal flush");
}
struct image {
    void *handle;
    uint64_t (*f0)(uint64_t,uint64_t,uint64_t);
    uint64_t (*f1)(uint64_t,uint64_t);
    uint64_t (*f2)(uint64_t);
    uint64_t (*f3)(uint64_t);
    uint64_t (*f4)(uint64_t,uint64_t);
    uint64_t (*f5)(uint64_t);
    uint64_t (*f6)(uint64_t);
    uint64_t (*f7)(uint64_t);
    unsigned char *file;
    size_t bytes,text_bytes,text_offset;
    const unsigned char *loaded_text;
    uintptr_t addresses[8];
    int sealed_fd;
};
static void load_image(struct image *o,const char *path,bool reference) {
    memset(o,0,sizeof(*o));
    const char *prefix="/proc/self/fd/";
    need(strncmp(path,prefix,strlen(prefix))==0,"sealed descriptor path required");
    char *end=NULL;long fd=strtol(path+strlen(prefix),&end,10);
    need(end&&!*end&&fd>=0&&fd<=INT_MAX,"descriptor syntax");
    o->sealed_fd=(int)fd;
    need(fcntl(o->sealed_fd,F_GET_SEALS)==15,"all four memfd seals required");
    struct stat st;need(fstat(o->sealed_fd,&st)==0&&S_ISREG(st.st_mode)&&
        st.st_size>0&&st.st_size<16*1024*1024,"image extent");
    o->bytes=(size_t)st.st_size;o->file=malloc(o->bytes);need(o->file!=NULL,"image buffer");
    size_t pos=0;
    while(pos<o->bytes) {
        ssize_t n=pread(o->sealed_fd,o->file+pos,o->bytes-pos,(off_t)pos);
        if(n<0&&errno==EINTR)continue;
        need(n>0,"complete image read");pos+=(size_t)n;
    }
    need(o->bytes>=sizeof(Elf64_Ehdr),"ELF header extent");
    Elf64_Ehdr eh;memcpy(&eh,o->file,sizeof(eh));
    need(memcmp(eh.e_ident,ELFMAG,SELFMAG)==0&&eh.e_ident[EI_CLASS]==ELFCLASS64&&
        eh.e_ident[EI_DATA]==ELFDATA2LSB&&eh.e_type==ET_DYN&&eh.e_machine==EM_X86_64,
        "x86-64 little-endian shared image required");
    need(eh.e_shentsize==sizeof(Elf64_Shdr)&&eh.e_shoff%_Alignof(Elf64_Shdr)==0&&eh.e_shnum>0&&eh.e_shstrndx<eh.e_shnum&&
        eh.e_shoff<=o->bytes&&(size_t)eh.e_shnum*sizeof(Elf64_Shdr)<=o->bytes-eh.e_shoff,
        "section table extent");
    const Elf64_Shdr *sections=(const Elf64_Shdr *)(o->file+eh.e_shoff);
    Elf64_Shdr strings=sections[eh.e_shstrndx];
    need(strings.sh_offset<=o->bytes&&strings.sh_size<=o->bytes-strings.sh_offset,"section strings");
    const char *names=(const char *)o->file+strings.sh_offset;
    Elf64_Shdr text_section={0};unsigned text_count=0;
    for(unsigned i=0;i<eh.e_shnum;i++) {
        const Elf64_Shdr *s=&sections[i];
        need(s->sh_name<strings.sh_size&&memchr(names+s->sh_name,0,strings.sh_size-s->sh_name),
            "section name bounds");
        const char *name=names+s->sh_name;
        if(!strcmp(name,".text")){text_section=*s;text_count++;}
        need(!s->sh_size||(strcmp(name,".init")&&strcmp(name,".fini")&&
            strcmp(name,".init_array")&&strcmp(name,".fini_array")&&strcmp(name,".preinit_array")),
            "initializer/finalizer section refused");
    }
    need(text_count==1&&text_section.sh_size>0&&text_section.sh_offset<=o->bytes&&
        text_section.sh_size<=o->bytes-text_section.sh_offset,"complete text extent");
    dlerror();o->handle=dlopen(path,RTLD_NOW|RTLD_LOCAL);need(o->handle!=NULL,"dlopen");
    for(unsigned i=0;i<8;i++) {
        char name[32];snprintf(name,sizeof(name),reference?"ref_f%u":"f%u",i);
        dlerror();void *symbol=dlsym(o->handle,name);
        need(symbol!=NULL&&dlerror()==NULL,"required function export");
        o->addresses[i]=(uintptr_t)symbol;
        switch(i) {
        case 0:memcpy(&o->f0,&symbol,sizeof(symbol));break;
        case 1:memcpy(&o->f1,&symbol,sizeof(symbol));break;
        case 2:memcpy(&o->f2,&symbol,sizeof(symbol));break;
        case 3:memcpy(&o->f3,&symbol,sizeof(symbol));break;
        case 4:memcpy(&o->f4,&symbol,sizeof(symbol));break;
        case 5:memcpy(&o->f5,&symbol,sizeof(symbol));break;
        case 6:memcpy(&o->f6,&symbol,sizeof(symbol));break;
        case 7:memcpy(&o->f7,&symbol,sizeof(symbol));break;
        }
    }
    Dl_info info;need(dladdr((void *)o->addresses[0],&info)!=0&&info.dli_fbase!=NULL,"load bias");
    o->text_offset=(size_t)text_section.sh_offset;o->text_bytes=(size_t)text_section.sh_size;
    o->loaded_text=(const unsigned char *)info.dli_fbase+text_section.sh_addr;
    need(memcmp(o->loaded_text,o->file+o->text_offset,o->text_bytes)==0,"loaded complete text");
    for(unsigned i=0;i<8;i++) {
        Dl_info entry;need(dladdr((void *)o->addresses[i],&entry)!=0&&entry.dli_fbase==info.dli_fbase&&
            o->addresses[i]>=(uintptr_t)o->loaded_text&&
            o->addresses[i]-(uintptr_t)o->loaded_text<o->text_bytes,"export belongs to complete loaded text");
    }
}
static bool image_unchanged(const struct image *o) {
    return fcntl(o->sealed_fd,F_GET_SEALS)==15&&
        memcmp(o->loaded_text,o->file+o->text_offset,o->text_bytes)==0;
}
static uint64_t call(const struct image *o,unsigned op,uint64_t a,uint64_t b,uint64_t c) {
    switch(op) {
    case 0:return o->f0(a,b,c);case 1:return o->f1(a,b);case 2:return o->f2(a);
    case 3:return o->f3(a);case 4:return o->f4(a,b);case 5:return o->f5(a);
    case 6:return o->f6(a);case 7:return o->f7(a);
    default:die("unadmitted operation");return 0;
    }
}
struct mapping {
    unsigned char *base,*accessible,*logical;
    size_t mapping_bytes,accessible_bytes,logical_bytes,prefix_bytes;
    unsigned char salt;
};
static void mapping_init(struct mapping *m,size_t bytes,unsigned char salt) {
    size_t page=(size_t)sysconf(_SC_PAGESIZE);
    need(page>=4096&&(page&(page-1))==0&&bytes%8==0,"page/word geometry");
    size_t accessible=((bytes+64+page-1)/page)*page;
    size_t total=accessible+2*page;
    unsigned char *base=mmap(NULL,total,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    need(base!=MAP_FAILED,"owned anonymous map");memset(base,salt,total);
    m->base=base;m->accessible=base+page;m->accessible_bytes=accessible;
    m->logical_bytes=bytes;m->prefix_bytes=accessible-bytes;
    m->logical=m->accessible+m->prefix_bytes;m->mapping_bytes=total;m->salt=salt;
    need(((uintptr_t)m->logical&7)==0,"word alignment");
    need(mprotect(base,page,PROT_NONE)==0&&mprotect(m->accessible+accessible,page,PROT_NONE)==0,"guard pages");
}
static bool canaries(const struct mapping *m) {
    for(size_t i=0;i<m->prefix_bytes;i++)if(m->accessible[i]!=m->salt)return false;
    return true;
}
static void mapping_close(struct mapping *m) { need(munmap(m->base,m->mapping_bytes)==0,"owned map release"); }
struct memory {
    struct mapping heads,nodes;
    size_t count;
    unsigned char *initial_nodes;
    uint64_t last;
};
static unsigned char payload_byte(size_t node,size_t byte,unsigned seed) {
    uint64_t x=(uint64_t)(node+1)*0x9e3779b97f4a7c15ULL;
    x^=(uint64_t)(byte+17)*0xd1b54a32d192ed03ULL;
    x^=(uint64_t)seed*0x94d049bb133111ebULL;
    x^=x>>27;x*=0x3c79ac492ba7b653ULL;x^=x>>33;
    return (unsigned char)x;
}
static uint64_t node_address(const struct memory *m,size_t i) {
    need(i<m->count,"owned node index");return (uint64_t)(uintptr_t)(m->nodes.logical+i*NODE_STRIDE);
}
static uint64_t head_address(const struct memory *m,unsigned i) {
    need(i<HEAD_COUNT,"owned head index");return (uint64_t)(uintptr_t)(m->heads.logical+8*i);
}
static uint64_t read_word(uint64_t address) { uint64_t v;memcpy(&v,(const void *)(uintptr_t)address,8);return v; }
static void write_word(uint64_t address,uint64_t value) { memcpy((void *)(uintptr_t)address,&value,8); }
static bool node_index(const struct memory *m,uint64_t pointer,size_t *index) {
    uintptr_t start=(uintptr_t)m->nodes.logical;
    if(pointer<start||pointer-start>=m->nodes.logical_bytes||(pointer-start)%NODE_STRIDE)return false;
    *index=(size_t)((pointer-start)/NODE_STRIDE);return true;
}
static bool normalized_pointer(const struct memory *m,uint64_t pointer,uint64_t *normalized) {
    size_t i;if(pointer==0){*normalized=0;return true;}
    if(!node_index(m,pointer,&i))return false;
    *normalized=i+1;return true;
}
static void memory_init(struct memory *m,size_t count,unsigned seed) {
    memset(m,0,sizeof(*m));m->count=count;
    mapping_init(&m->heads,8*HEAD_COUNT,0xa5);
    mapping_init(&m->nodes,count*NODE_STRIDE,0xb0);
    need((uintptr_t)m->heads.base+m->heads.mapping_bytes<=(uintptr_t)m->nodes.base||
        (uintptr_t)m->nodes.base+m->nodes.mapping_bytes<=(uintptr_t)m->heads.base,"disjoint owned maps");
    memset(m->heads.logical,0,m->heads.logical_bytes);
    for(size_t i=0;i<count;i++) {
        write_word(node_address(m,i),0);
        for(size_t j=8;j<NODE_STRIDE;j++)m->nodes.logical[i*NODE_STRIDE+j]=payload_byte(i,j,seed);
    }
    m->initial_nodes=malloc(m->nodes.logical_bytes);need(m->initial_nodes!=NULL,"payload baseline");
    memcpy(m->initial_nodes,m->nodes.logical,m->nodes.logical_bytes);
}
static bool complete_payloads(const struct memory *m) {
    if(!canaries(&m->heads)||!canaries(&m->nodes))return false;
    for(size_t i=0;i<m->count;i++)if(memcmp(m->nodes.logical+i*NODE_STRIDE+8,
        m->initial_nodes+i*NODE_STRIDE+8,NODE_STRIDE-8))return false;
    return true;
}
static void memory_close(struct memory *m) {
    free(m->initial_nodes);mapping_close(&m->heads);mapping_close(&m->nodes);
}
static void save_maps(int fd,const struct memory *m) {
    write_all(fd,m->heads.accessible,m->heads.accessible_bytes);
    write_all(fd,m->nodes.accessible,m->nodes.accessible_bytes);
}
static void describe_memory(FILE *f,const struct memory *m) {
    fprintf(f,"{\"head_address\":%" PRIu64 ",\"node_address\":%" PRIu64
        ",\"head_mapping_bytes\":%zu,\"node_mapping_bytes\":%zu,"
        "\"head_prefix_bytes\":%zu,\"node_prefix_bytes\":%zu,\"nodes\":%zu,"
        "\"node_stride\":%u,\"payload_bytes_per_node\":%u}",
        head_address(m,0),node_address(m,0),m->heads.accessible_bytes,m->nodes.accessible_bytes,
        m->heads.prefix_bytes,m->nodes.prefix_bytes,m->count,NODE_STRIDE,NODE_STRIDE-8);
}

static bool normalized_maps(const struct memory *m,unsigned char **output,size_t *bytes) {
    *bytes=m->heads.accessible_bytes+m->nodes.accessible_bytes;
    unsigned char *copy=malloc(*bytes);need(copy!=NULL,"normalized observation");
    memcpy(copy,m->heads.accessible,m->heads.accessible_bytes);
    memcpy(copy+m->heads.accessible_bytes,m->nodes.accessible,m->nodes.accessible_bytes);
    for(unsigned i=0;i<HEAD_COUNT;i++) {
        uint64_t value,normalized;memcpy(&value,m->heads.logical+8*i,8);
        if(!normalized_pointer(m,value,&normalized)){free(copy);return false;}
        memcpy(copy+m->heads.prefix_bytes+8*i,&normalized,8);
    }
    for(size_t i=0;i<m->count;i++) {
        uint64_t value=read_word(node_address(m,i)),normalized;
        if(!normalized_pointer(m,value,&normalized)){free(copy);return false;}
        memcpy(copy+m->heads.accessible_bytes+m->nodes.prefix_bytes+i*NODE_STRIDE,&normalized,8);
    }
    *output=copy;return true;
}
static bool same_complete_memory(const struct memory *reference,const struct memory *candidate) {
    unsigned char *a=NULL,*b=NULL;size_t na=0,nb=0;
    need(normalized_maps(reference,&a,&na),"original C produced an unowned link");
    bool valid=normalized_maps(candidate,&b,&nb);
    bool equal=valid&&na==nb&&!memcmp(a,b,na);
    free(a);free(b);return equal;
}
static void active_nodes(const struct memory *m,bool *active) {
    memset(active,0,m->count*sizeof(*active));
    for(unsigned h=0;h<HEAD_COUNT;h++) {
        uint64_t p=read_word(head_address(m,h));size_t traversed=0;
        while(p) {
            size_t i;need(node_index(m,p,&i),"original C active pointer outside owned nodes");
            need(!active[i]&&++traversed<=m->count,"original C active cycle/duplicate ownership");
            active[i]=true;p=read_word(p);
        }
    }
}
static uint64_t resolve(const struct memory *m,uint64_t value) {
    if(value==ARG_HEAD0)return head_address(m,0);
    if(value==ARG_HEAD1)return head_address(m,1);
    if(value==ARG_NULL)return 0;
    if(value==ARG_LAST)return m->last;
    return node_address(m,(size_t)value);
}
static bool is_head(const struct memory *m,uint64_t value) {
    return value==head_address(m,0)||value==head_address(m,1);
}
static void detached_chain(const struct memory *m,uint64_t first,uint64_t last,
                           bool exact_tail,bool *active) {
    bool *seen=calloc(m->count,sizeof(*seen));need(seen!=NULL,"chain ownership set");
    uint64_t p=first;size_t length=0;bool found=false;
    while(p) {
        size_t i;need(node_index(m,p,&i),"detached pointer outside owned nodes");
        need(!seen[i]&&!active[i]&&++length<=m->count,"detached chain ownership/cycle");
        seen[i]=true;
        uint64_t next=read_word(p);
        if(exact_tail&&p==last){found=true;break;}
        p=next;
    }
    if(exact_tail)need(first!=0&&found,"nonempty first/last batch required");
    free(seen);
}
static void admit_step(const struct memory *m,unsigned op,const uint64_t a[3]) {
    bool *active=calloc(m->count,sizeof(*active));need(active!=NULL,"active ownership set");
    active_nodes(m,active);size_t i=0;
    switch(op) {
    case 0:need(is_head(m,a[2]),"batch head");detached_chain(m,a[0],a[1],true,active);break;
    case 1:need(is_head(m,a[1])&&node_index(m,a[0],&i)&&!active[i],"single detached node");break;
    case 2:case 3:case 7:need(is_head(m,a[0]),"removal head");break;
    case 4:need(is_head(m,a[0])&&a[1]!=0&&node_index(m,a[1],&i),"nonnull live offered node");break;
    case 5:detached_chain(m,a[0],0,false,active);break;
    case 6:need(node_index(m,a[0],&i)&&!active[i],"initialization of exclusively detached node");break;
    default:die("unadmitted sequential operation");
    }
    free(active);
}
struct program_step {
    unsigned kind,op;
    const char *name;
    uint64_t args[3];
    unsigned count;
    unsigned nodes[8];
};
#include "scenario_plan.h"
static bool sequential(const struct image images[2]) {
    struct memory mem[2];memory_init(&mem[0],SEQ_NODES,0x6c6c1);memory_init(&mem[1],SEQ_NODES,0x6c6c1);
    const struct mapping *regions[4]={&mem[0].heads,&mem[0].nodes,&mem[1].heads,&mem[1].nodes};
    for(unsigned i=0;i<4;i++)for(unsigned j=0;j<i;j++)
        need((uintptr_t)regions[i]->base+regions[i]->mapping_bytes<=(uintptr_t)regions[j]->base||
             (uintptr_t)regions[j]->base+regions[j]->mapping_bytes<=(uintptr_t)regions[i]->base,
             "reference/candidate owned mappings overlap");
    int metadata_fd=create_file("sequential-layout.json");
    FILE *metadata=fdopen(metadata_fd,"w");need(metadata!=NULL,"layout stream");
    fprintf(metadata,"{\"reference\":");describe_memory(metadata,&mem[0]);
    fprintf(metadata,",\"candidate\":");describe_memory(metadata,&mem[1]);
    fprintf(metadata,",\"program_steps\":%zu,\"snapshot_order\":["
        "\"reference-head-before\",\"reference-nodes-before\",\"candidate-head-before\","
        "\"candidate-nodes-before\",\"reference-head-after\",\"reference-nodes-after\","
        "\"candidate-head-after\",\"candidate-nodes-after\"]}\n",(size_t)PROGRAM_COUNT);
    need(fclose(metadata)==0,"layout close");
    bool success=true;
    for(unsigned step=0;step<PROGRAM_COUNT;step++) {
        const struct program_step *s=&PROGRAM[step];
        char name[96];snprintf(name,sizeof(name),"sequential-%03u.maps.bin",step);
        int fd=create_file(name);
        save_maps(fd,&mem[0]);save_maps(fd,&mem[1]);
        need(complete_payloads(&mem[0])&&complete_payloads(&mem[1]),"incoming payload/canary state");
        need(same_complete_memory(&mem[0],&mem[1]),"incoming normalized complete state");
        if(s->kind==1) {
            bool active[SEQ_NODES];active_nodes(&mem[0],active);
            need(s->count>0&&s->count<=8,"private batch extent");
            for(unsigned i=0;i<s->count;i++) {
                need(s->nodes[i]<SEQ_NODES&&!active[s->nodes[i]],"private batch uses active node");
                for(unsigned j=0;j<i;j++)need(s->nodes[i]!=s->nodes[j],"batch repeats node");
            }
            for(unsigned side=0;side<2;side++)for(unsigned i=0;i<s->count;i++)
                write_word(node_address(&mem[side],s->nodes[i]),
                    i+1<s->count?node_address(&mem[side],s->nodes[i+1]):0);
            data_controls++;
            event("private-data-control",step,0,s->count,0,0,0);
            save_maps(fd,&mem[0]);save_maps(fd,&mem[1]);
            need(close(fd)==0,"control snapshot close");
            need(same_complete_memory(&mem[0],&mem[1]),"private setup comparison");
            continue;
        }
        need(s->kind==0&&s->op<8,"fixed program kind");
        uint64_t args[2][3],returns[2]={0,0},normalized[2]={0,0};
        for(unsigned side=0;side<2;side++) {
            for(unsigned i=0;i<3;i++)args[side][i]=resolve(&mem[side],s->args[i]);
            admit_step(&mem[side],s->op,args[side]);
            need(image_unchanged(&images[side]),"complete text before sequential call");
            event(side?"candidate-call-start":"reference-call-start",step,s->op,args[side][0],args[side][1],args[side][2],0);
            returns[side]=call(&images[side],s->op,args[side][0],args[side][1],args[side][2]);
            seq_returned[side][s->op]++;
            event(side?"candidate-call-return":"reference-call-return",step,s->op,args[side][0],args[side][1],args[side][2],returns[side]);
            need(image_unchanged(&images[side]),"complete text after sequential call");
        }
        save_maps(fd,&mem[0]);save_maps(fd,&mem[1]);need(close(fd)==0,"sequential snapshot close");
        seq_steps++;
        bool pointer_result=s->op==2||s->op==3||s->op==5||s->op==7;
        if(pointer_result) {
            need(normalized_pointer(&mem[0],returns[0],&normalized[0]),"original C return outside owned nodes");
            if(!normalized_pointer(&mem[1],returns[1],&normalized[1])) {
                failure_kind="SCALAR_MISMATCH";failure_detail="candidate returned an unowned pointer";success=false;
            }
        } else {normalized[0]=returns[0];normalized[1]=returns[1];}
        if(success&&normalized[0]!=normalized[1]) {
            failure_kind="SCALAR_MISMATCH";failure_detail="full-width normalized return differs from original C";success=false;
        }
        need(complete_payloads(&mem[0]),"original C changed payload/canary");
        if(success&&(!complete_payloads(&mem[1])||!same_complete_memory(&mem[0],&mem[1]))) {
            failure_kind="COMPLETE_MEMORY_MISMATCH";failure_detail="complete normalized mappings or payload/canary differ";success=false;
        }
        if(!success) {
            failure_operation=(int)s->op;failure_step=step;
            need(fprintf(journal,"{\"stage\":\"first-functional-difference\",\"step\":%u,"
                "\"case_name\":\"%s\",\"operation\":\"f%u\",\"kind\":\"%s\","
                "\"reference_normalized_return\":%" PRIu64 ",\"candidate_normalized_return\":%" PRIu64 "}\n",
                step,s->name,s->op,failure_kind,normalized[0],normalized[1])>0,"difference record");
            need(fflush(journal)==0,"difference flush");break;
        }
        if(pointer_result)for(unsigned side=0;side<2;side++)mem[side].last=returns[side];
        event("complete-comparison-pass",step,s->op,0,0,0,0);
    }
    if(success)for(unsigned side=0;side<2;side++) {
        need(read_word(head_address(&mem[side],0))==0&&read_word(head_address(&mem[side],1))==0,"sequential final heads empty");
        need(complete_payloads(&mem[side]),"sequential final complete payloads");
    }
    memory_close(&mem[0]);memory_close(&mem[1]);return success;
}

struct call_record {
    uint64_t sequence,operation,a,b,c,result,start_ns,end_ns;
};
struct node_record { uint64_t call_sequence,node_id,next_pointer; };
_Static_assert(sizeof(struct call_record)==64&&sizeof(struct node_record)==24,"trace record widths");
struct race;
struct worker {
    struct race *race;
    unsigned index;
    bool producer;
    uint64_t counts[8];
    struct call_record *calls;
    size_t call_count;
    struct node_record *nodes;
    size_t node_count,published_nodes;
};
struct race {
    const struct image *image;
    struct memory mem;
    pthread_barrier_t barrier;
    _Atomic unsigned producers_done,stop;
    _Atomic uint32_t *seen;
    unsigned consumers,consumer_operation;
    uint64_t deadline;
    const char *error;
    uint64_t error_value;
    unsigned error_thread;
    struct worker workers[MAX_THREADS];
};
static void race_error(struct worker *w,const char *message,uint64_t value) {
    unsigned expected=0;
    if(atomic_compare_exchange_strong_explicit(&w->race->stop,&expected,1,
        memory_order_acq_rel,memory_order_acquire)) {
        w->race->error=message;w->race->error_value=value;w->race->error_thread=w->index;
    }
}
static bool worker_call(struct worker *w,unsigned op,uint64_t a,uint64_t b,uint64_t c,uint64_t *result) {
    if(w->call_count>=MAX_EVENTS){race_error(w,"call-budget",w->call_count);return false;}
    struct call_record *e=&w->calls[w->call_count];
    e->sequence=w->call_count;e->operation=op;e->a=a;e->b=b;e->c=c;
    e->start_ns=tick();e->result=call(w->race->image,op,a,b,c);e->end_ns=tick();
    w->counts[op]++;w->call_count++;*result=e->result;return true;
}
static bool observe_node(struct worker *w,size_t call_sequence,uint64_t pointer) {
    struct race *r=w->race;size_t index;
    if(!node_index(&r->mem,pointer,&index)){race_error(w,"unowned-returned-node",pointer);return false;}
    uint32_t expected=0;
    if(!atomic_compare_exchange_strong_explicit(&r->seen[index],&expected,(uint32_t)(w->index+1),
        memory_order_acq_rel,memory_order_acquire)){race_error(w,"duplicate-node",index);return false;}
    if(w->node_count>=r->mem.count){race_error(w,"node-observation-budget",index);return false;}
    unsigned char *node=r->mem.nodes.logical+index*NODE_STRIDE;
    if(memcmp(node+8,r->mem.initial_nodes+index*NODE_STRIDE+8,NODE_STRIDE-8)) {
        race_error(w,"published-payload-differs",index);return false;
    }
    struct node_record *record=&w->nodes[w->node_count++];
    record->call_sequence=call_sequence;record->node_id=index;
    record->next_pointer=read_word(pointer);return true;
}
static void *worker_main(void *argument) {
    struct worker *w=argument;struct race *r=w->race;
    int barrier=pthread_barrier_wait(&r->barrier);
    need(barrier==0||barrier==PTHREAD_BARRIER_SERIAL_THREAD,"start barrier");
    if(w->producer) {
        size_t base=(size_t)w->index*(r->mem.count/PRODUCERS),used=0,sequence=0;
        size_t available=r->mem.count/PRODUCERS;
        while(used<available&&!atomic_load_explicit(&r->stop,memory_order_acquire)) {
            if(tick()>r->deadline){race_error(w,"producer-deadline",used);break;}
            size_t batch=1+((sequence+3*w->index)%8);
            if(batch>available-used)batch=available-used;
            for(size_t j=0;j<batch;j++) {
                size_t index=base+used+j;
                unsigned char *node=r->mem.nodes.logical+index*NODE_STRIDE;
                memcpy(node+8,r->mem.initial_nodes+index*NODE_STRIDE+8,NODE_STRIDE-8);
                write_word(node_address(&r->mem,index),j+1<batch?node_address(&r->mem,index+1):0);
            }
            uint64_t first=node_address(&r->mem,base+used);
            uint64_t last=node_address(&r->mem,base+used+batch-1),result=0;
            unsigned op=batch==1?1:0;
            bool returned=batch==1?
                worker_call(w,op,first,head_address(&r->mem,0),0,&result):
                worker_call(w,op,first,last,head_address(&r->mem,0),&result);
            if(!returned)break;
            if(result>1){race_error(w,"non-boolean-publication-result",result);break;}
            w->published_nodes+=batch;used+=batch;sequence++;
            if((sequence&31)==0)sched_yield();
        }
        atomic_fetch_add_explicit(&r->producers_done,1,memory_order_release);
        return NULL;
    }
    while(!atomic_load_explicit(&r->stop,memory_order_acquire)) {
        if(tick()>r->deadline){race_error(w,"consumer-deadline",w->node_count);break;}
        bool producers_finished=atomic_load_explicit(&r->producers_done,memory_order_acquire)==PRODUCERS;
        uint64_t first=0;
        if(!worker_call(w,r->consumer_operation,head_address(&r->mem,0),0,0,&first))break;
        size_t call_sequence=w->call_count-1;
        if(first==0) {
            if(producers_finished)break;
            struct timespec pause={0,50000};
            while(nanosleep(&pause,&pause)<0&&errno==EINTR){}
            continue;
        }
        if(r->consumer_operation==3) {
            if(!observe_node(w,call_sequence,first))break;
        } else {
            uint64_t p=first;size_t visited=0;
            while(p&&!atomic_load_explicit(&r->stop,memory_order_acquire)) {
                if(++visited>r->mem.count){race_error(w,"detached-chain-budget",visited);break;}
                if(!observe_node(w,call_sequence,p))break;
                p=w->nodes[w->node_count-1].next_pointer;
            }
        }
    }
    return NULL;
}
static bool race_phase(const struct image *image,unsigned side,unsigned phase,
                       unsigned consumers,unsigned operation,const char *name) {
    struct race r;memset(&r,0,sizeof(r));r.image=image;r.consumers=consumers;r.consumer_operation=operation;
    need((operation==3&&consumers==1)||(operation==2&&consumers==4),"admitted Linux consumer combinations");
    memory_init(&r.mem,CONCURRENT_NODES,0x1000+phase);
    for(size_t i=0;i<r.mem.count;i++)memset(r.mem.nodes.logical+i*NODE_STRIDE+8,0xcc,NODE_STRIDE-8);
    r.seen=calloc(r.mem.count,sizeof(*r.seen));need(r.seen!=NULL,"seen-node array");
    for(size_t i=0;i<r.mem.count;i++)atomic_init(&r.seen[i],0);
    atomic_init(&r.producers_done,0);atomic_init(&r.stop,0);
    unsigned total=PRODUCERS+consumers;need(total<=MAX_THREADS,"thread extent");
    need(pthread_barrier_init(&r.barrier,NULL,total+1)==0,"barrier initialization");
    char stem[96],file[160];snprintf(stem,sizeof(stem),"concurrent-%u-%s",phase,side?"candidate":"reference");
    snprintf(file,sizeof(file),"%s.before.maps.bin",stem);int fd=create_file(file);save_maps(fd,&r.mem);need(close(fd)==0,"initial concurrent maps");
    snprintf(file,sizeof(file),"%s.expected-node-payloads.bin",stem);fd=create_file(file);
    write_all(fd,r.mem.initial_nodes,r.mem.nodes.logical_bytes);need(close(fd)==0,"payload baseline");
    snprintf(file,sizeof(file),"%s.layout.json",stem);fd=create_file(file);FILE *layout=fdopen(fd,"w");need(layout!=NULL,"layout stream");
    fprintf(layout,"{\"name\":\"%s\",\"memory\":",name);describe_memory(layout,&r.mem);
    fprintf(layout,",\"producers\":%u,\"consumers\":%u,\"consumer_operation\":%u,"
        "\"initial_payload_poison\":204,\"payload_bytes_initialized_before_publication\":120,"
        "\"node_reuse_during_phase\":false,\"call_record_bytes\":64,\"node_record_bytes\":24}\n",
        PRODUCERS,consumers,operation);need(fclose(layout)==0,"layout close");
    need(image_unchanged(image),"complete text before concurrent phase");
    need(fprintf(journal,"{\"stage\":\"concurrent-phase-start\",\"side\":\"%s\","
        "\"phase\":%u,\"name\":\"%s\",\"nodes\":%u,\"producers\":%u,\"consumers\":%u}\n",
        side?"candidate":"reference",phase,name,CONCURRENT_NODES,PRODUCERS,consumers)>0,"phase journal");
    need(fflush(journal)==0,"phase journal flush");
    pthread_t threads[MAX_THREADS];r.deadline=tick()+20000000000ULL;
    for(unsigned i=0;i<total;i++) {
        struct worker *w=&r.workers[i];w->race=&r;w->index=i;w->producer=i<PRODUCERS;
        w->calls=calloc(MAX_EVENTS,sizeof(*w->calls));
        w->nodes=calloc(r.mem.count,sizeof(*w->nodes));need(w->calls&&w->nodes,"thread observation storage");
        need(pthread_create(&threads[i],NULL,worker_main,w)==0,"worker creation");
    }
    int barrier=pthread_barrier_wait(&r.barrier);
    need(barrier==0||barrier==PTHREAD_BARRIER_SERIAL_THREAD,"main start barrier");
    for(unsigned i=0;i<total;i++)need(pthread_join(threads[i],NULL)==0,"join every worker before observation/release");
    need(pthread_barrier_destroy(&r.barrier)==0,"barrier destroy");
    need(image_unchanged(image),"complete text after concurrent phase");
    size_t total_published=0,total_seen=0;uint64_t calls[8]={0};bool unique=true,payloads=complete_payloads(&r.mem);
    for(size_t i=0;i<r.mem.count;i++) {
        uint32_t owner=atomic_load_explicit(&r.seen[i],memory_order_relaxed);
        if(owner<PRODUCERS+1||owner>total)unique=false;
    }
    for(unsigned i=0;i<total;i++) {
        struct worker *w=&r.workers[i];total_published+=w->published_nodes;total_seen+=w->node_count;
        for(unsigned op=0;op<8;op++){calls[op]+=w->counts[op];threaded_returned[side][op]+=w->counts[op];}
        snprintf(file,sizeof(file),"%s.thread-%u.calls.bin",stem,i);fd=create_file(file);
        write_all(fd,w->calls,w->call_count*sizeof(*w->calls));need(close(fd)==0,"call trace");
        snprintf(file,sizeof(file),"%s.thread-%u.nodes.bin",stem,i);fd=create_file(file);
        write_all(fd,w->nodes,w->node_count*sizeof(*w->nodes));need(close(fd)==0,"node trace");
    }
    bool heads_empty=read_word(head_address(&r.mem,0))==0&&read_word(head_address(&r.mem,1))==0;
    unsigned char *normalized=NULL;size_t normalized_bytes=0;
    bool all_links_owned=normalized_maps(&r.mem,&normalized,&normalized_bytes);free(normalized);
    bool success=!atomic_load_explicit(&r.stop,memory_order_relaxed)&&
        atomic_load_explicit(&r.producers_done,memory_order_relaxed)==PRODUCERS&&
        total_published==r.mem.count&&total_seen==r.mem.count&&unique&&payloads&&heads_empty&&all_links_owned;
    snprintf(file,sizeof(file),"%s.after.maps.bin",stem);fd=create_file(file);save_maps(fd,&r.mem);need(close(fd)==0,"final concurrent maps");
    snprintf(file,sizeof(file),"%s.seen.bin",stem);fd=create_file(file);
    for(size_t i=0;i<r.mem.count;i++){uint32_t value=atomic_load_explicit(&r.seen[i],memory_order_relaxed);write_all(fd,&value,sizeof(value));}
    need(close(fd)==0,"seen-node artifact");
    snprintf(file,sizeof(file),"%s.result.json",stem);fd=create_file(file);FILE *result=fdopen(fd,"w");need(result!=NULL,"phase result");
    fprintf(result,"{\"status\":\"%s\",\"name\":\"%s\",\"side\":\"%s\",\"phase\":%u,"
        "\"nodes\":%zu,\"published_nodes\":%zu,\"observed_nodes\":%zu,\"producers\":%u,\"consumers\":%u,"
        "\"unique_complete_node_set\":%s,\"complete_payloads_and_canaries\":%s,"
        "\"heads_empty\":%s,\"all_links_owned\":%s,\"all_threads_joined_before_release\":true,"
        "\"every_call_recorded\":true,\"text_unchanged\":true,\"returned_calls\":[",
        success?"PASS":"FAIL",name,side?"candidate":"reference",phase,r.mem.count,total_published,total_seen,
        PRODUCERS,consumers,unique?"true":"false",payloads?"true":"false",heads_empty?"true":"false",
        all_links_owned?"true":"false");
    for(unsigned op=0;op<8;op++)fprintf(result,"%s%" PRIu64,op?",":"",calls[op]);
    fprintf(result,"],\"threads\":[");
    for(unsigned i=0;i<total;i++) {
        const struct worker *w=&r.workers[i];
        fprintf(result,"%s{\"index\":%u,\"producer\":%s,\"returned_calls\":%zu,\"observed_nodes\":%zu,"
            "\"published_nodes\":%zu,\"operation_counts\":[",i?",":"",i,w->producer?"true":"false",
            w->call_count,w->node_count,w->published_nodes);
        for(unsigned op=0;op<8;op++)fprintf(result,"%s%" PRIu64,op?",":"",w->counts[op]);
        fprintf(result,"]}");
    }
    fprintf(result,"],\"first_error\":");
    if(r.error)fprintf(result,"{\"kind\":\"%s\",\"value\":%" PRIu64 ",\"thread\":%u}",r.error,r.error_value,r.error_thread);
    else fprintf(result,"null");
    fprintf(result,"}\n");need(fclose(result)==0,"phase result close");
    need(fprintf(journal,"{\"stage\":\"concurrent-phase-return\",\"side\":\"%s\",\"phase\":%u,"
        "\"status\":\"%s\",\"published_nodes\":%zu,\"observed_nodes\":%zu}\n",
        side?"candidate":"reference",phase,success?"PASS":"FAIL",total_published,total_seen)>0,"phase journal result");
    need(fflush(journal)==0,"phase journal result flush");
    for(unsigned i=0;i<total;i++){free(r.workers[i].calls);free(r.workers[i].nodes);}
    free(r.seen);memory_close(&r.mem);completed_concurrency_phases++;
    return success;
}

static uint64_t total(const uint64_t values[8]) {
    uint64_t sum=0;for(unsigned i=0;i<8;i++)sum+=values[i];return sum;
}
static bool complete_file_unchanged(const struct image *o) {
    unsigned char block[4096];size_t at=0;
    if(fcntl(o->sealed_fd,F_GET_SEALS)!=15)return false;
    while(at<o->bytes) {
        size_t count=o->bytes-at;if(count>sizeof(block))count=sizeof(block);
        ssize_t got=pread(o->sealed_fd,block,count,(off_t)at);
        if(got<0&&errno==EINTR)continue;
        if(got!=(ssize_t)count||memcmp(block,o->file+at,count))return false;
        at+=count;
    }
    return true;
}
static void array_json(FILE *file,const uint64_t values[8]) {
    fprintf(file,"[");for(unsigned i=0;i<8;i++)fprintf(file,"%s%" PRIu64,i?",":"",values[i]);fprintf(file,"]");
}
static void summary_json(FILE *file,bool success,const uint64_t counts[2][8]) {
    fprintf(file,"{\"schema\":\"heptakernel.linux-llist-native-driver.v1\",\"status\":\"%s\","
        "\"sequential_calls_returned_per_side\":%u,\"private_data_controls\":%u,"
        "\"completed_concurrency_phases\":%u,\"candidate_native_calls_returned\":%" PRIu64
        ",\"reference_c_calls_returned\":%" PRIu64 ",\"actual_return_count_known\":true,"
        "\"pending_call\":null,\"all_created_threads_joined\":true,\"no_nodes_freed_before_join\":true,"
        "\"sequential_reference_and_candidate_mappings_disjoint\":true,\"complete_images_unchanged\":true,",
        success?"PASS":"FUNCTIONAL_DIFFERENCE",seq_steps,data_controls,completed_concurrency_phases,
        total(counts[1]),total(counts[0]));
    fprintf(file,"\"candidate_export_counts\":");array_json(file,counts[1]);
    fprintf(file,",\"reference_export_counts\":");array_json(file,counts[0]);
    fprintf(file,",\"sequential_candidate_export_counts\":");array_json(file,seq_returned[1]);
    fprintf(file,",\"sequential_reference_export_counts\":");array_json(file,seq_returned[0]);
    fprintf(file,",\"failure\":");
    if(failure_kind)fprintf(file,"{\"kind\":\"%s\",\"detail\":\"%s\",\"operation\":%d,\"program_step\":%u}",
        failure_kind,failure_detail,failure_operation,failure_step);
    else fprintf(file,"null");
    fprintf(file,",\"guest_executions\":0,\"runtime_integrated\":false,\"full_linux_acceptance\":\"HOLD\"}\n");
}

int main(int argc,char **argv) {
    if(argc!=4){fprintf(stderr,"usage: native-driver SEALED_CANDIDATE SEALED_REFERENCE FRESH_OUTPUT\n");return 2;}
    uint16_t endian=1;need(*(unsigned char *)&endian==1,"little-endian host");
    need(strlen(argv[3])<sizeof(output_root),"output directory length");
    strcpy(output_root,argv[3]);need(mkdir(output_root,0700)==0,"fresh driver output directory");
    int fd=create_file("journal.jsonl");journal=fdopen(fd,"w");need(journal!=NULL,"journal");
    struct image images[2];load_image(&images[0],argv[2],true);load_image(&images[1],argv[1],false);
    fd=create_file("loaded-images.json");FILE *metadata=fdopen(fd,"w");need(metadata!=NULL,"image metadata");
    fprintf(metadata,"{\"memfd_seal_mask\":15,\"images\":[");
    for(unsigned side=0;side<2;side++) {
        fprintf(metadata,"%s{\"side\":\"%s\",\"bytes\":%zu,\"text_bytes\":%zu,\"exports\":[",
            side?",":"",side?"candidate":"reference",images[side].bytes,images[side].text_bytes);
        for(unsigned i=0;i<8;i++)fprintf(metadata,"%s%" PRIuPTR,i?",":"",images[side].addresses[i]);
        fprintf(metadata,"]}");
    }
    fprintf(metadata,"]}\n");need(fclose(metadata)==0,"image metadata close");
    bool success=sequential(images);
    for(unsigned phase=0;phase<2&&success;phase++)for(unsigned side=0;side<2&&success;side++) {
        success=race_phase(&images[side],side,phase,phase?4:1,phase?2:3,phase?"mpmc-del-all":"mpsc-del-first");
        if(!success) {
            failure_kind=side?"CONCURRENCY_INVARIANT_MISMATCH":"REFERENCE_CONCURRENCY_FAILURE";
            failure_detail="inspect complete retained phase result and observations";
        }
    }
    for(unsigned side=0;side<2;side++)need(image_unchanged(&images[side])&&
        complete_file_unchanged(&images[side]),"final complete image identity");
    uint64_t counts[2][8];for(unsigned side=0;side<2;side++)for(unsigned i=0;i<8;i++)
        counts[side][i]=seq_returned[side][i]+threaded_returned[side][i];
    fd=create_file("summary.json");FILE *summary=fdopen(fd,"w");need(summary!=NULL,"summary");
    summary_json(summary,success,counts);need(fclose(summary)==0,"summary close");
    need(fflush(journal)==0&&fclose(journal)==0,"journal close");
    for(unsigned side=0;side<2;side++){need(dlclose(images[side].handle)==0,"library close");free(images[side].file);}
    summary_json(stdout,success,counts);return success?0:1;
}
