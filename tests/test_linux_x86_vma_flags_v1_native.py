#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact x86 Linux VMA flag/permission fragments and native mmap/mprotect plans."""
from __future__ import annotations
import argparse,ctypes as C,hashlib,importlib.util,itertools,json,os,pathlib,random,re,struct,subprocess
ROOT=pathlib.Path(__file__).resolve().parents[1]
FIX=ROOT/"tests/linux_reference/x86_vma_flags_locked"
VMFIX=ROOT/"tests/linux_reference/vm_commit_policy_locked"
HIA=ROOT/"src/linux_x86_vma_flags_v1.hepta"
LOCK=ROOT/"compatibility/native-linux-x86-vma-flags-v1-source-lock.json"
COMPILER="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
MASK=(1<<64)-1;EINVAL=MASK-21;EACCES=MASK-12;KEYMASK=15<<32
EXPORTS=["native_linux_x86_calc_vm_prot_bits_v1","native_linux_x86_calc_vm_flag_bits_v1","native_linux_x86_arch_validate_prot_v1","native_linux_x86_override_mprotect_pkey_v1","native_linux_x86_mdwe_deny_v1","native_linux_x86_mm_pkey_is_allocated_v1","native_linux_x86_mprotect_vma_plan_v1","native_linux_x86_anon_mmap_vma_plan_v1"]
def sha(b):return hashlib.sha256(b).hexdigest()
def gitblob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def run(args,**kwargs):
    p=subprocess.run([str(x) for x in args],capture_output=True,**kwargs)
    if p.returncode:raise RuntimeError((pathlib.Path(str(args[0])).name,p.returncode,p.stderr.decode(errors="replace")[:4000]))
    return p.stdout
def extract(text,signature):
    start=text.index(signature);body=text.index("{",start);end=body+1;depth=1
    while depth:
        ch=text[end];depth+=(ch=="{")-(ch=="}");end+=1
    return text[start:end]+"\n"
def macro(text,name,choice=0):
    lines=text.splitlines();indices=[i for i,line in enumerate(lines) if re.match(r"^#define\s+"+re.escape(name)+r"(?=[\s(])",line)]
    assert len(indices)>choice,name;i=indices[choice];rows=[lines[i]]
    while rows[-1].endswith("\\"):i+=1;rows.append(lines[i])
    return "\n".join(rows)+"\n"
def verify_lock():
    lock=json.loads(LOCK.read_text());assert lock["commit"]=="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
    for x in lock["files"]:
        b=(ROOT/x["path"]).read_bytes();assert (len(b),sha(b),gitblob(b))==(x["bytes"],x["sha256"],x["git_blob"]),x["origin_path"]
    return lock
def original_source(config):
    mm=(VMFIX/"include/linux/mm.h").read_text();mt=(VMFIX/"include/linux/mm_types.h").read_text()
    mman=(VMFIX/"include/linux/mman.h").read_text();uapi=(VMFIX/"include/uapi/linux/mman.h").read_text()
    xm=(FIX/"arch/x86/include/asm/mman.h").read_text()
    pk=(FIX/"arch/x86/include/asm/pkeys.h").read_text();lpk=(FIX/"include/linux/pkeys.h").read_text()
    pkc=(FIX/"arch/x86/mm/pkeys.c").read_text();vmah=(FIX/"mm/vma.h").read_text()
    mmap=(FIX/"mm/mmap.c").read_text();mprotect=(FIX/"mm/mprotect.c").read_text()
    common=(FIX/"include/uapi/asm-generic/mman-common.h").read_text()
    generic=(FIX/"include/uapi/asm-generic/mman.h").read_text()
    personality=(FIX/"include/uapi/linux/personality.h").read_text()
    assert "#define NUM_VMA_FLAG_BITS BITS_PER_LONG" in mt
    rier=re.search(r"READ_IMPLIES_EXEC\s*=\s*(0x[0-9a-fA-F]+)",personality).group(1)
    bits=["READ","WRITE","EXEC","SHARED","MAYREAD","MAYWRITE","MAYEXEC","MAYSHARE","GROWSDOWN","LOCKED","SYNC","NOHUGEPAGE","NORESERVE","WIPEONFORK","DONTDUMP","DROPPABLE"]+[f"HIGH_ARCH_{i}" for i in range(4)]
    enum=[]
    for bit in bits:
        n=re.search(r"DECLARE_VMA_BIT\("+bit+r",\s*(\d+)\)",mm).group(1);enum.append(f"VMA_{bit}_BIT={n}")
    for i in range(4):
        assert re.search(r"DECLARE_VMA_BIT_ALIAS\(PKEY_BIT"+str(i)+r",\s*HIGH_ARCH_"+str(i)+r"\)",mm)
        enum.append(f"VMA_PKEY_BIT{i}_BIT=VMA_HIGH_ARCH_{i}_BIT")
    typedefs=r"""
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>
#define __force
#define __always_inline inline
#define VM_WARN_ON_ONCE(x) ((void)(x))
#define BIT(n) (1UL<<(n))
#define BITS_PER_LONG 64
#define DECLARE_BITMAP(name,n) unsigned long name[((n)+63)/64]
#define COUNT_ARGS(...) (sizeof((const int[]){__VA_ARGS__})/sizeof(int))
#define PAGE_SHIFT 12
#define EINVAL 22
#define EACCES 13
#define EOPNOTSUPP 95
#define X86_FEATURE_OSPKE 1
#define MMF_HAS_MDWE 1
#define fallthrough __attribute__((fallthrough))
typedef unsigned long vm_flags_t;
typedef int vma_flag_t;
"""
    typedefs+="enum {"+",".join(enum)+"};\n"
    # Exact bitmap shape and empty constant from the pinned mm_types.h.
    vstart=mt.index("#define NUM_VMA_FLAG_BITS BITS_PER_LONG")
    vend=mt.index("/* Are no flags",vstart)
    typedefs+=mt[vstart:vend]
    typedefs+=r"""
struct mm_struct { struct { int execute_only_pkey; uint16_t pkey_allocation_map; } context; vma_flags_t def_vma_flags; bool mdwe; };
struct vm_area_struct {vm_flags_t vm_flags;vma_flags_t flags;struct mm_struct *vm_mm;};
struct file {int f_path;};
static struct {struct mm_struct *mm;unsigned long personality;} task;
#define current (&task)
static bool ospke;
static int sampled_execute;
static int sysctl_overcommit_memory;
static bool cpu_feature_enabled(int f){return ospke;}
static int __execute_only_pkey(struct mm_struct *mm){return sampled_execute;}
static bool mm_flags_test(int f,struct mm_struct *mm){return mm->mdwe;}
static bool path_noexec(int *p){return false;}
static bool is_file_hugepages(struct file *f){return false;}
static bool bitmap_empty(const unsigned long *a,int n){return !a[0];}
static void bitmap_or(unsigned long *d,const unsigned long *a,const unsigned long *b,int n){d[0]=a[0]|b[0];}
static bool bitmap_intersects(const unsigned long *a,const unsigned long *b,int n){return !!(a[0]&b[0]);}
static int bitmap_weight(const unsigned long *a,int n){return __builtin_popcountl(a[0]);}
static bool test_bit(int bit,const unsigned long *bitmap){return !!(bitmap[0]&(1UL<<bit));}
static void __set_bit(int bit,unsigned long *bitmap){bitmap[0]|=1UL<<bit;}
"""
    if config&1:typedefs+="#define CONFIG_X86_INTEL_MEMORY_PROTECTION_KEYS 1\n"
    if config&2:typedefs+="#define CONFIG_TRANSPARENT_HUGEPAGE 1\n"
    macros="#define READ_IMPLIES_EXEC "+rier+"\n"
    macros+="".join(macro(mm,x) for x in ["INIT_VM_FLAG","VM_NONE","VM_READ","VM_WRITE","VM_EXEC","VM_SHARED","VM_MAYREAD","VM_MAYWRITE","VM_MAYEXEC","VM_MAYSHARE","VM_GROWSDOWN","VM_LOCKED","VM_SYNC","VM_NOHUGEPAGE","VM_NORESERVE","VM_WIPEONFORK","VM_DONTDUMP","VM_DROPPABLE","VM_PKEY_SHIFT","VM_PKEY_BIT0","VM_PKEY_BIT1","VM_PKEY_BIT2","VM_PKEY_BIT3","VM_ACCESS_FLAGS","VM_FLAGS_CLEAR","mk_vma_flags","vma_flags_set","VMA_DROPPABLE"])
    macros+="#define VMA_GROWSUP EMPTY_VMA_FLAGS\n#define VM_ARCH_CLEAR VM_NONE\n"
    assert "#define VMA_GROWSUP\tEMPTY_VMA_FLAGS" in mm and "#define VM_ARCH_CLEAR\tVM_NONE" in mm
    macros+="".join(macro(common,x) for x in ["PROT_READ","PROT_WRITE","PROT_EXEC","PROT_SEM","MAP_TYPE","MAP_SYNC","MAP_STACK","MAP_HUGETLB"])
    macros+="".join(macro(generic,x) for x in ["MAP_LOCKED","MAP_GROWSDOWN","MAP_NORESERVE"])
    macros+="".join(macro(uapi,x) for x in ["MAP_SHARED","MAP_PRIVATE","MAP_DROPPABLE","OVERCOMMIT_NEVER"])
    macros+=macro(lpk,"ARCH_DEFAULT_PKEY")+macro(mman,"_calc_vm_trans")+macro(mman,"arch_calc_vm_flag_bits")
    if config&1:
        macros+=macro(xm,"arch_calc_vm_prot_bits")+macro(pk,"ARCH_VM_PKEY_FLAGS")+macro(pk,"arch_max_pkey")+macro(pk,"mm_pkey_allocation_map")
    else:
        macros+=macro(mman,"arch_calc_vm_prot_bits")+macro(lpk,"ARCH_VM_PKEY_FLAGS")+macro(lpk,"execute_only_pkey")+macro(lpk,"arch_override_mprotect_pkey")
    helpers=[extract(mt,"static __always_inline bool vma_flags_empty("),
             extract(mt,"static __always_inline void vma_flags_overwrite_word("),
             extract(mt,"static __always_inline vma_flags_t legacy_to_vma_flags(")]
    helpers += [extract(mm,x) for x in ["static __always_inline void vma_flags_set_flag(","static __always_inline vma_flags_t __mk_vma_flags(","static __always_inline int vma_flags_count(","static __always_inline bool vma_flags_test(","static __always_inline bool vma_flags_test_any_mask(","static __always_inline bool vma_flags_test_single_mask(","static __always_inline void vma_flags_set_mask(","static __always_inline bool vma_test("]]
    helpers += [extract(mm,"static inline bool vma_flags_can_grow("),extract(vmah,"static inline bool map_deny_write_exec(")]
    helpers += [extract(mman,x) for x in ["static inline bool arch_validate_prot(","static inline bool arch_validate_flags(","static inline vm_flags_t\ncalc_vm_prot_bits(","static inline vm_flags_t\ncalc_vm_flag_bits("]]
    if config&1:
        helpers += [extract(pk,"static inline int execute_only_pkey("),extract(pk,"static inline int vma_pkey("),extract(pk,"static inline\nbool mm_pkey_is_allocated("),
        extract(pkc,"static inline bool vma_is_pkey_exec_only("),extract(pkc,"int __arch_override_mprotect_pkey("),extract(pk,"static inline int arch_override_mprotect_pkey(")]
    else:
        helpers += [extract(lpk,"static inline int vma_pkey("),extract(lpk,"static inline bool mm_pkey_is_allocated(")]
    prot_start=mprotect.index("if (rier && vma_test(vma, VMA_MAYEXEC_BIT))")
    prot_end=mprotect.index("error = security_file_mprotect",prot_start)
    prot_fragment=mprotect[prot_start:prot_end]
    first=mmap.index("if ((prot & PROT_READ) && (current->personality & READ_IMPLIES_EXEC))")
    first_end=mmap.index("/* force arch specific",first)
    rie_fragment=mmap[first:first_end]
    start=mmap.index("if (prot == PROT_EXEC) {",first)
    stop=mmap.index("/* Obtain the address to map to.",start)
    initial_fragment=mmap[start:stop]
    anon_start=mmap.index("} else {",mmap.index("err = memfd_check_seals_mmap(file, &vma_flags);"))
    anon_fragment=extract(mmap[anon_start:],"switch (flags & MAP_TYPE)")
    reserve_fragment=extract(mmap[anon_start:],"if (flags & MAP_NORESERVE)")
    fragments=[prot_fragment,rie_fragment,initial_fragment,anon_fragment,reserve_fragment]
    code=typedefs+macros+"\n".join(helpers)+r"""
static void config_state(struct mm_struct *mm,uint64_t features,uint64_t exec_key,uint64_t alloc,uint64_t sampled,uint64_t person,uint64_t mdwe) {
   mm->context.execute_only_pkey=(int)(uint32_t)exec_key;
   mm->context.pkey_allocation_map=(uint16_t)alloc;mm->mdwe=!!mdwe;
   task.mm=mm;task.personality=person?READ_IMPLIES_EXEC:0;ospke=!!(features&2);
   sampled_execute=(int)(uint32_t)sampled;
}
uint64_t oracle_prot(uint64_t prot,uint64_t key){return calc_vm_prot_bits(prot,key);}
uint64_t oracle_flags(uint64_t flags){return calc_vm_flag_bits(NULL,flags);}
uint64_t oracle_validate(uint64_t prot){return arch_validate_prot(prot,0);}
uint64_t oracle_key(uint64_t old,uint64_t exec_key,uint64_t prot,uint64_t req,uint64_t sample,uint64_t features) {
    struct mm_struct mm={0};config_state(&mm,features,exec_key,0,sample,0,0);
    struct vm_area_struct area={.vm_flags=old,.flags=legacy_to_vma_flags(old),.vm_mm=&mm};
    return (uint64_t)(long)arch_override_mprotect_pkey(&area,(int)(uint32_t)prot,(int)(uint32_t)req);
}
uint64_t oracle_alloc(uint64_t key,uint64_t exec_key,uint64_t map,uint64_t features) {
    struct mm_struct mm={0};config_state(&mm,features,exec_key,map,0,0,0);
    return mm_pkey_is_allocated(&mm,(int)(uint32_t)key);
}
uint64_t oracle_mdwe(uint64_t old,uint64_t newflags,uint64_t enabled) {
    struct mm_struct mm={0};config_state(&mm,0,0,0,0,0,enabled);
    vma_flags_t o=legacy_to_vma_flags(old),n=legacy_to_vma_flags(newflags);
    return map_deny_write_exec(&o,&n);
}
uint64_t oracle_mprotect(const uint64_t *in,uint64_t *outbuf) {
    struct mm_struct mm={0};config_state(&mm,in[5],in[3],in[8],in[4],in[6],in[7]);
    struct vm_area_struct area={.vm_flags=in[0],.flags=legacy_to_vma_flags(in[0]),.vm_mm=&mm};
    struct vm_area_struct *vma=&area;
    unsigned long prot=in[1];int pkey=(int)(uint32_t)in[2];
    const bool rier=(current->personality&READ_IMPLIES_EXEC)&&(prot&PROT_READ);
    vm_flags_t mask_off_old_flags,newflags=0;vma_flags_t new_vma_flags;int new_vma_pkey=0,error;
    if (!arch_validate_prot(prot,0)) return -EINVAL;
    error=-EINVAL;
    if ((pkey!=-1)&&!mm_pkey_is_allocated(current->mm,pkey)) return error;
    error=0;
    do {
"""+prot_fragment+r"""
    } while(0);
    if(!error){outbuf[0]=prot;outbuf[1]=(uint64_t)(long)new_vma_pkey;outbuf[2]=newflags;}
    return (uint64_t)(long)error;
}
uint64_t oracle_anon(const uint64_t *in,uint64_t *outbuf) {
    struct mm_struct snapshot={0};config_state(&snapshot,in[6],0,0,in[5],in[7],0);
    struct mm_struct *mm=&snapshot;mm->def_vma_flags=legacy_to_vma_flags(in[1]);
    struct file *file=NULL;vma_flags_t vma_flags=legacy_to_vma_flags(in[0]);
    unsigned long prot=in[2],flags=in[3],addr=in[4],pgoff=0xdeadbeef;
    int pkey=0;sysctl_overcommit_memory=(int)(uint32_t)in[8];
"""+rie_fragment+initial_fragment+anon_fragment+reserve_fragment+r"""
    outbuf[0]=prot;outbuf[1]=(uint64_t)(long)pkey;outbuf[2]=vma_flags.__vma_flags[0];outbuf[3]=pgoff;
    return 0;
}
"""
    return code,helpers,fragments

def s32(x):
    x &= 0xffffffff
    return x if x<0x80000000 else x-(1<<32)
def prot_bits(prot,key,enabled):return (prot&7)|((key&15)<<32 if enabled else 0)
def flag_bits(flags,thp):return (flags&0x2100)|((flags&0x80000)<<4)|((flags&0x20000)<<13 if thp else 0)
def key_override(old,exec_key,prot,req,sample,features):
    if features&3!=3:return 0
    req=s32(req);prot=s32(prot);sample=s32(sample);old_key=(old>>32)&15
    if req!=-1:return req&MASK
    if prot==4:
        if sample>0:return sample
    elif old&7==4 and old_key==s32(exec_key):return 0
    return old_key
def allocated(key,exec_key,map_bits,features):
    key=s32(key)
    if not features&1:return key==0
    return 0<=key<(16 if features&2 else 1) and key!=s32(exec_key) and bool(map_bits&(1<<key))
def mdwe(old,new,enabled):return bool(enabled and new&4 and (new&2 or not old&4))
def mprotect_plan(a):
    old,prot,req,exec_key,sample,features,rier,enabled,map_bits=a
    if prot&~15:return EINVAL,None
    if s32(req)!=-1 and not allocated(req,exec_key,map_bits,features):return EINVAL,None
    if rier and prot&1 and old&64:prot|=4
    key=key_override(old,exec_key,prot,req,sample,features)
    new=prot_bits(prot,key,features&1)|(old&~(7|(KEYMASK if features&1 else 0))&MASK)
    if new&~(new>>4)&7 or mdwe(old,new,enabled):return EACCES,None
    return 0,(prot,key,new)
def anon_plan(a):
    initial,default,prot,flags,addr,sample,features,rier,policy=a
    if rier and prot&1:prot|=4
    key=s32(sample) if prot==4 and features&3==3 else 0
    if key<0:key=0
    vma=initial|default|prot_bits(prot,key,features&1)|flag_bits(flags,features&4)|112
    kind=flags&15
    if kind==1:
        if vma&256:return EINVAL,None
        vma|=136;pgoff=0
    elif kind==8:
        if flags&(0x2000|0x40000) or vma&256:return EINVAL,None
        vma|=(1<<40)|(1<<21)|(1<<25)|(1<<26);pgoff=addr>>12
    elif kind==2:pgoff=addr>>12
    else:return EINVAL,None
    if flags&0x4000 and s32(policy)!=2:vma|=1<<21
    return 0,(prot,key,vma,pgoff)

def compile_native(compiler,source,out,name):
    obj=out/(name+".o");obj.write_bytes(run([compiler],input=source,env={"PATH":""}))
    lib=out/(name+".so");run(["ld","-shared","-z","noexecstack","--no-undefined","-o",lib,obj]);return obj,lib
def bind(path):
    lib=C.CDLL(str(path));f={}
    argc=[3,2,1,6,3,4,4,4]
    for i,name in enumerate(EXPORTS):
        fn=getattr(lib,name)
        if i<6:fn.argtypes=[C.c_uint64]*argc[i]
        else:fn.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t]
        fn.restype=C.c_uint64;f[name]=fn
    return lib,f
def guard(raw,align,fill):
    prefix=bytes([fill])*(32+align);suffix=bytes([fill^0xff])*32
    b=C.create_string_buffer(prefix+raw+suffix,len(prefix)+len(raw)+len(suffix));addr=C.addressof(b)+len(prefix);assert addr%8==align;return b,addr,prefix,suffix
def plan_call(f,kind,a,align,input_len=72,output_len=None):
    name=EXPORTS[6 if kind=="mprotect" else 7];size=24 if kind=="mprotect" else 32
    if output_len is None:output_len=size
    raw=struct.pack("<9Q",*a);ib,ip,il,ir=guard(raw,align,0x57);ob,op,ol,orr=guard(bytes([0x66])*size,(align+3)%8,0xa1)
    status=f[name](ip,input_len,op,output_len);assert bytes(ib)==il+raw+ir
    actual=bytes(ob);assert actual.startswith(ol) and actual.endswith(orr)
    return status,actual[len(ol):-len(orr)]
def load_module(path,name):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m

def main():
    p=argparse.ArgumentParser();p.add_argument("--compiler",type=pathlib.Path,required=True);p.add_argument("--output",type=pathlib.Path,required=True);a=p.parse_args()
    assert os.uname().machine=="x86_64";compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==COMPILER
    lock=verify_lock();out=a.output.resolve();out.mkdir(parents=True,exist_ok=True);source=HIA.read_bytes()
    obj,lib=compile_native(compiler,source,out,"cold-a");obj2,_=compile_native(compiler,source,out,"cold-b")
    assert obj.read_bytes()==obj2.read_bytes();headers=run(["readelf","-Wh",obj]).decode();assert "REL (Relocatable file)" in headers and "Advanced Micro Devices X86-64" in headers
    syms=run(["readelf","-Ws",obj]).decode().splitlines();assert sorted(x.split()[-1] for x in syms if " GLOBAL " in x and " FUNC " in x)==sorted(EXPORTS)
    assert not any(" UND " in x and " GLOBAL " in x for x in syms)
    assert "There are no relocations" in run(["readelf","-Wr",obj]).decode();assert "(NEEDED)" not in run(["readelf","-Wd",lib]).decode()
    native,f=bind(lib);profiles={};source_digests={};helper_digests={};fragment_digests=None
    for config in range(4):
        code,helpers,fragments=original_source(config);frag=[sha(x.encode()) for x in fragments]
        if fragment_digests is None:fragment_digests=frag
        assert fragment_digests==frag
        source_digests[str(config)]=sha(code.encode());helper_digests[str(config)]=[sha(x.encode()) for x in helpers]
        profiles[config]=[];cf=out/f"oracle-{config}.c";cf.write_text(code)
        for opt in ["-O0","-O2"]:
            ol=out/f"oracle-{config}{opt}.so";run(["gcc",opt,"-shared","-fPIC","-o",ol,cf])
            orig=C.CDLL(str(ol))
            for name,count in [("prot",2),("flags",1),("validate",1),("key",6),("mdwe",3),("alloc",4)]:
                fn=getattr(orig,"oracle_"+name);fn.argtypes=[C.c_uint64]*count;fn.restype=C.c_uint64
            for name in ["mprotect","anon"]:
                fn=getattr(orig,"oracle_"+name);fn.argtypes=[C.POINTER(C.c_uint64)]*2;fn.restype=C.c_uint64
            profiles[config].append(orig)
    rng=random.Random(0x564D4146);digest=hashlib.sha256();counts={x:0 for x in ["prot","flags","validate","key","alloc","mdwe","mprotect","anon"]};denied={"mprotect":0,"anon":0};errors={"mprotect":{},"anon":{}}
    def scalar(name,index,args,expected,config):
        observed=f[EXPORTS[index]](*args);assert observed==expected,(name,args,expected,observed)
        if name=="prot":cargs=args[:2]
        elif name=="flags":cargs=args[:1]
        else:cargs=args
        for orig in profiles[config]:assert getattr(orig,"oracle_"+name)(*cargs)==expected,(name,args,expected)
        digest.update(struct.pack("<"+str(len(args)+1)+"Q",*args,observed));counts[name]+=1
    for prot,key,config in itertools.product(list(range(16))+[MASK,0x100000000],list(range(16))+[MASK,0x100000001],range(2)):
        scalar("prot",0,(prot,key,config),prot_bits(prot,key,config),config)
    for flags,thp in itertools.product([0,MASK,0x100,0x2000,0x80000,0x20000]+[1<<i for i in range(64)],range(2)):
        scalar("flags",1,(flags,thp),flag_bits(flags,thp),thp*2)
    for prot in list(range(32))+[MASK]+[1<<i for i in range(64)]:scalar("validate",2,(prot,),int(not prot&~15),0)
    for old_mode,old_key,exec_key,prot,req,sample,features in itertools.product(range(8),[0,1,5,15],[0,5,MASK],[0,4,5],[MASK,0,1,0x100000001],[MASK,0,5],range(4)):
        args=(old_mode|(old_key<<32),exec_key,prot,req,sample,features)
        scalar("key",3,args,key_override(*args),features&1)
    for key,exec_key,map_bits,feature in itertools.product(list(range(18))+[MASK,0xfffffffe,0x100000001],[0,5,MASK],[0,1,0x20,0xffff,MASK],range(4)):
        args=(key,exec_key,map_bits,feature);scalar("alloc",5,args,int(allocated(*args)),feature&1)
    for old,new,enabled in itertools.product(range(8),range(8),range(2)):
        scalar("mdwe",4,(old,new,enabled),int(mdwe(old,new,enabled)),0)
    arr9=C.c_uint64*9
    def check_plan(kind,a):
        config=(a[5]&1) if kind=="mprotect" else (a[6]&1)|((a[6]&4)>>1)
        status,wanted=(mprotect_plan(a) if kind=="mprotect" else anon_plan(a))
        observed,raw=plan_call(f,kind,a,counts[kind]%8)
        expected_raw=bytes([0x66])*(24 if kind=="mprotect" else 32) if wanted is None else struct.pack("<"+str(len(wanted))+"Q",*wanted)
        assert (observed,raw)==(status,expected_raw),(kind,a,status,wanted,observed,raw.hex())
        for orig in profiles[config]:
            length=3 if kind=="mprotect" else 4;buf=(C.c_uint64*length)(*[0x6666666666666666]*length)
            result=getattr(orig,"oracle_"+kind)(arr9(*a),buf);assert (result,struct.pack("<"+str(length)+"Q",*buf))==(status,expected_raw),(kind,a,result,tuple(buf),status,wanted)
        counts[kind]+=1
        if status:denied[kind]+=1;errors[kind][str(status)]=errors[kind].get(str(status),0)+1
        digest.update(struct.pack("<10Q",*a,status));digest.update(raw)
        return status,wanted
    for modes,may,prot,features,rier,enabled in itertools.product(range(8),range(8),range(16),range(4),range(2),range(2)):
        check_plan("mprotect",(modes|(may<<4)|(5<<32),prot,MASK,5,7,features,rier,enabled,0xffff))
    for _ in range(4096):
        check_plan("mprotect",(rng.getrandbits(64),rng.choice(list(range(16))+[MASK,0x1000000]),rng.choice([MASK,0,1,5,16,0x100000001,0xfffffffe]),rng.choice([0,5,MASK]),rng.choice([0,7,MASK]),rng.randrange(4),rng.randrange(2),rng.randrange(2),rng.getrandbits(16)))
    for prot,kind,extra,features,policy,rier in itertools.product(range(8),[0,1,2,3,8,15],[0,0x100,0x2000,0x4000,0x40000,0x20000,0x80000],[0,1,3,4,7],[0,2],range(2)):
        check_plan("anon",(0,0,prot,kind|extra,0x12345000,5,features,rier,policy))
    for _ in range(2048):
        check_plan("anon",(rng.getrandbits(64),rng.getrandbits(64),rng.getrandbits(32),rng.getrandbits(32),rng.getrandbits(64),rng.choice([0,5,MASK]),rng.randrange(8),rng.randrange(2),rng.getrandbits(32)))
    malformed=0
    for kind in ["mprotect","anon"]:
        size=24 if kind=="mprotect" else 32;valid=(0,0,MASK,0,0,0,0,0,0) if kind=="mprotect" else (0,0,1,2,0,0,0,0,0)
        for inp,oup,align in itertools.product([0,1,71,72,73,MASK],[0,1,size-1,size,size+1,MASK],range(8)):
            if inp==72 and oup==size:continue
            status,raw=plan_call(f,kind,valid,align,inp,oup)
            assert status==EINVAL and raw==bytes([0x66])*size;malformed+=1
    # Actual previous native mapping and PTE family are recompiled and
    # connected to accepted original VMA plans; no continuation on rejection.
    pm=load_module(ROOT/"tests/test_linux_x86_pgprot_v1_native.py","prior_pgprot")
    tm=load_module(ROOT/"tests/test_linux_x86_pte_modify_v1_native.py","prior_pte")
    pm.locked_sources();tm.verify_lock()
    pob,pl=compile_native(compiler,pm.HIA.read_bytes(),out,"prior-pgprot")
    tob,tl=compile_native(compiler,tm.HIA.read_bytes(),out,"prior-pte")
    assert sha(pob.read_bytes())=="66e37f5237a2cd2b58368b15e79b564be9502cf7bb8e2453fa5c610bf05dff81"
    assert sha(tob.read_bytes())=="a1f0cb08d71b5f3c51f164609d6624b837c3c6bbcf08f6cabc94e8aa902bf120"
    _,pi,_,get=pm.bind_native(pl);_,tf=tm.bind(tl)
    r,table_raw=pm.native_map_init(pi,0);assert r==0;table=struct.unpack("<16Q",table_raw)
    pcode,_=pm.original_source(1,1);ps=out/"prior-pgprot-original.c";ps.write_text(pcode);plo=out/"prior-pgprot-original.so";run(["gcc","-O2","-shared","-fPIC","-o",plo,ps]);po=C.CDLL(str(plo))
    at=C.c_uint64*16;po.oracle_map_init.argtypes=[C.POINTER(C.c_uint64)];po.oracle_map_init.restype=None;po.oracle_get.argtypes=[C.POINTER(C.c_uint64)]+[C.c_uint64]*3;po.oracle_get.restype=C.c_uint64
    ct=at();po.oracle_map_init(ct);assert tuple(ct)==table
    tcode,_=tm.original_source(3);ts=out/"prior-pte-original.c";ts.write_text(tcode);tlo=out/"prior-pte-original.so";run(["gcc","-O2","-shared","-fPIC","-o",tlo,ts]);to=C.CDLL(str(tlo))
    to.oracle_construct.argtypes=[C.c_uint64]*5;to.oracle_construct.restype=C.c_uint64;to.oracle_modify.argtypes=[C.c_uint64]*6;to.oracle_modify.restype=C.c_uint64;to.oracle_extract.argtypes=[C.c_uint64]*3;to.oracle_extract.restype=C.c_uint64
    composed=0;composed_denied=0;phys=(1<<52)-1;pfn=0x12345
    for oldprot,kind,newprot,req,enabled in itertools.product(range(8),[1,2,8],range(8),[MASK,1,5],range(2)):
        status,initial=check_plan("anon",(0,0,oldprot,kind,0x12345000,5,7,0,2));assert status==0
        old_flags=initial[2]
        status,next_plan=check_plan("mprotect",(old_flags,newprot,req,5,5,3,0,enabled,0xffff))
        if status:composed_denied+=1;continue
        new_flags=next_plan[2]
        def lookup(v):
            s,b=pm.native_get(get,table,v,0,MASK,1,1,composed%8);assert s==0
            val=struct.unpack("<Q",b)[0];assert po.oracle_get(ct,v,0,MASK)==val;return val
        old=lookup(old_flags);new=lookup(new_flags)
        entry=tm.cons_call(tf,0,pfn,old,MASK,phys);assert entry==to.oracle_construct(0,pfn,old,MASK,phys)
        changed=tm.mod_call(tf,0,entry,new,MASK,phys,0,3);assert changed==to.oracle_modify(0,entry,new,MASK,phys,0)
        recovered=tm.ext_call(tf,0,changed,phys);assert recovered==pfn==to.oracle_extract(0,changed,phys)
        composed+=1
    negatives=[]
    mutations=[
      ("may_permission","compare.eq(denied_bits,zero)","compare.ne(denied_bits,zero)","mprotect",(0,1,MASK,5,0,3,0,0,0xffff)),
      ("mdwe_gain_exec","bool.or(new_write,gain_exec)","bool.and(new_write,gain_exec)","mprotect",(112,4,MASK,5,5,3,0,1,0xffff)),
      ("reserved_exec_key","compare.ne(r_key,r_exec)","compare.eq(r_key,r_exec)","mprotect",(112,1,5,5,5,3,0,0,0xffff)),
      ("pkey_clear","bit.and(c_old,keep)","bit.or(c_old,keep)","mprotect",(112|(5<<32),1,1,5,5,3,0,0,0xffff)),
      ("anon_shared_grow","branch grows invalid() shared_allow","branch grows shared_allow(h_input,h_output,h_prot,h_key,h_vma) invalid()","anon",(0,0,1,0x101,0,0,0,0,0)),
      ("droppable_locked","compare.ne(combined_bad,bad_zero)","compare.eq(combined_bad,bad_zero)","anon",(0,0,1,0x2008,0,0,0,0,0)),
      ("strict_noreserve","compare.ne(policy,never)","compare.eq(policy,never)","anon",(0,0,1,0x4002,0,0,0,0,2)),
      ("rie_mayexec","bool.and(read_implies,may_exec)","bool.or(read_implies,may_exec)","mprotect",(112,1,MASK,5,5,3,0,0,0xffff))
    ]
    for name,old,new,kind,a in mutations:
        text=source.decode()
        if name=="anon_shared_grow":
            old="branch grows invalid() shared_allow(h_input,h_output,h_prot,h_key,h_vma)"
        assert text.count(old)==1,name
        _,ml=compile_native(compiler,text.replace(old,new).encode(),out,"mutant-"+name);_,mf=bind(ml)
        status,wanted=mprotect_plan(a) if kind=="mprotect" else anon_plan(a)
        expected=bytes([0x66])*(24 if kind=="mprotect" else 32) if wanted is None else struct.pack("<"+str(len(wanted))+"Q",*wanted)
        assert plan_call(mf,kind,a,0)!=(status,expected),name;negatives.append(name)
    receipt={"schema":"heptakernel.native-linux-x86-vma-flags-v1-test","status":"PASS","source_commit":lock["commit"],"source_lock_sha256":sha(LOCK.read_bytes()),"hia_sha256":sha(source),"compiler_sha256":COMPILER,"native_object_sha256":sha(obj.read_bytes()),"native_object_bytes":obj.stat().st_size,"cold_objects_identical":True,"native_exports":EXPORTS,"undefined_global_symbols":0,"object_relocations":0,"shared_library_needed":0,
      "exact_fragment_sha256":fragment_digests,"original_helper_sha256_by_config":helper_digests,"original_translation_sha256_by_config":source_digests,"original_oracle_variants":8,"scalar_and_plan_cases":counts,"denied_plans":denied,"plan_errno_counts":errors,"malformed_unchanged":malformed,"alignments":list(range(8)),"actual_native_vma_pgprot_pte_chains":composed,"rejected_chains_no_template_continuation":composed_denied,"prior_pgprot_object_sha256":sha(pob.read_bytes()),"prior_pte_object_sha256":sha(tob.read_bytes()),"executed_negative_controls":negatives,"comparison_digest":digest.hexdigest(),
      "scope":"x86_64 64-bit VMA flag bitmap, four PKEY/THP builds, sampled CPU OSPKE and execute-only allocator result; original selected anon mmap/mprotect flag plan fragments only; no full syscall earlier range/file/LSM/mmap-region/COW/TLB/live ownership or actual PKRU allocation effects"}
    (out/"receipt.json").write_text(json.dumps(receipt,indent=2,sort_keys=True)+"\n");print(json.dumps(receipt,sort_keys=True))
if __name__=="__main__":main()
