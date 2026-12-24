#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native x86 PTE/PMD/PUD value family versus exact pinned Linux C and prior pgprot."""
from __future__ import annotations
import argparse, ctypes as C, hashlib, importlib.util, itertools, json, os, pathlib, random, re, struct, subprocess
ROOT=pathlib.Path(__file__).resolve().parents[1]
FIX=ROOT/"tests/linux_reference/x86_pte_modify_locked"
PGFIX=ROOT/"tests/linux_reference/x86_pgprot_locked"
VMFIX=ROOT/"tests/linux_reference/vm_commit_policy_locked"
HIA=ROOT/"src/linux_x86_pte_modify_v1.hepta"
LOCK=ROOT/"compatibility/native-linux-x86-pte-modify-v1-source-lock.json"
COMPILER="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
MASK=(1<<64)-1;RW=2;DIRTY=64;SAVED=1<<58;PSE=128
NAMES=["pte","pmd","pud"]
EXPORTS=[*[f"native_linux_x86_{n}_modify_v1" for n in NAMES],"native_linux_x86_pgprot_modify_v1","native_linux_x86_pgprot_massage_v1",*[f"native_linux_x86_pfn_{n}_v1" for n in NAMES],*[f"native_linux_x86_{n}_pfn_v1" for n in NAMES]]

def sha(b):return hashlib.sha256(b).hexdigest()
def gitblob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def run(args,**kwargs):
    p=subprocess.run([str(x) for x in args],capture_output=True,**kwargs)
    if p.returncode:raise RuntimeError((pathlib.Path(str(args[0])).name,p.returncode,p.stderr.decode(errors="replace")[:3000]))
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
    pg=(PGFIX/"arch/x86/include/asm/pgtable.h").read_text()
    types=(PGFIX/"arch/x86/include/asm/pgtable_types.h").read_text()
    inv=(FIX/"arch/x86/include/asm/pgtable-invert.h").read_text()
    page=(VMFIX/"arch/x86/include/asm/page_types.h").read_text()
    p64=(FIX/"arch/x86/include/asm/page_64_types.h").read_text()
    pg64=(FIX/"arch/x86/include/asm/pgtable_64_types.h").read_text()
    vdso=(VMFIX/"include/vdso/page.h").read_text()
    coco=(PGFIX/"arch/x86/include/asm/coco.h").read_text()
    typedefs=r"""
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
typedef uint64_t u64;
typedef unsigned long phys_addr_t;
typedef unsigned long pgprotval_t,pteval_t,pmdval_t,pudval_t;
typedef struct {pgprotval_t pgprot;} pgprot_t;
typedef struct {pteval_t pte;} pte_t;
typedef struct {pmdval_t pmd;} pmd_t;
typedef struct {pudval_t pud;} pud_t;
_Static_assert(sizeof(unsigned long)==8,"x86_64 LP64");
#define _AT(t,x) ((t)(x))
#define _AC(x,y) x##y
#define CONFIG_PAGE_SHIFT 12
#define WARN_ON_ONCE(x) ((void)(x))
static phys_addr_t physical_mask;
static u64 cc_mask;
static unsigned long __supported_pte_mask;
"""
    macros=macro(vdso,"PAGE_SHIFT")+macro(vdso,"PAGE_MASK")+macro(p64,"__PHYSICAL_MASK_SHIFT")
    macros+="".join(macro(pg64,x) for x in ["PMD_SHIFT","PUD_SHIFT","PMD_SIZE","PMD_MASK","PUD_SIZE","PUD_MASK"])
    macros+="".join(macro(page,x) for x in ["__PHYSICAL_MASK","PHYSICAL_PAGE_MASK","PHYSICAL_PMD_PAGE_MASK","PHYSICAL_PUD_PAGE_MASK"])
    bits=["PRESENT","RW","PWT","PCD","ACCESSED","DIRTY","PSE","PAT","PAT_LARGE","GLOBAL","SOFTW1","SOFTW2","SOFTW3","SOFTW5","SPECIAL","SOFT_DIRTY","UFFD","SAVED_DIRTY","PROTNONE"]
    macros+="".join(macro(types,"_PAGE_BIT_"+x) for x in bits)
    names=["_PAGE_PRESENT","_PAGE_RW","_PAGE_PWT","_PAGE_PCD","_PAGE_ACCESSED","_PAGE_DIRTY","_PAGE_PSE","_PAGE_PAT","_PAGE_PAT_LARGE","_PAGE_SPECIAL","_PAGE_SAVED_DIRTY","_PAGE_PROTNONE","_PAGE_DIRTY_BITS","_PAGE_CC","PTE_PFN_MASK","_COMMON_PAGE_CHG_MASK","_PAGE_CHG_MASK","_HPAGE_CHG_MASK","pgprot_val","__pgprot"]
    macros+="".join(macro(types,x) for x in names)
    macros+=macro(types,"_PAGE_SOFT_DIRTY",0 if config&1 else 1)+macro(types,"_PAGE_UFFD",0 if config&2 else 1)
    macros+="".join(macro(pg,x) for x in ["pte_val","pmd_val","pud_val","__pte","__pmd","__pud"])
    bodies=[extract(coco,"static inline u64 cc_get_mask(")]
    bodies+=[extract(inv,x) for x in ["static inline bool __pte_needs_invert(","static inline u64 protnone_mask(","static inline u64 flip_protnone_guard("]]
    for n in NAMES:
        bodies+=[extract(types,f"static inline {n}_t native_make_{n}("),extract(types,f"static inline {n}val_t native_{n}_val(")]
    bodies+=[extract(types,f"static inline {n}val_t {n}_pfn_mask(") for n in ["pmd","pud"]]
    bodies+=[extract(pg,"static inline pgprotval_t "+x+"(") for x in ["mksaveddirty_shift","clear_saveddirty_shift","massage_pgprot","check_pgprot"]]
    for n in NAMES:
        bodies+=[extract(pg,f"static inline {n}_t {n}_mksaveddirty("),extract(pg,f"static inline {n}_t {n}_clear_saveddirty(")]
    bodies += [extract(pg,f"static inline {n}_t {n}_modify(") for n in NAMES]
    bodies += [extract(pg,"static inline pgprot_t pgprot_modify(")]
    bodies += [extract(pg,f"static inline {n}_t pfn_{n}(") for n in NAMES]
    bodies += [extract(pg,f"static inline unsigned long {n}_pfn(") for n in NAMES]
    code=typedefs+macros+"\n".join(bodies)+r"""
uint64_t oracle_modify(uint64_t level,uint64_t old,uint64_t newprot,uint64_t supported,uint64_t physical,uint64_t cc) {
    __supported_pte_mask=supported;physical_mask=physical;cc_mask=cc;
    switch (level) {
    case 0:return pte_val(pte_modify(__pte(old),__pgprot(newprot)));
    case 1:return pmd_val(pmd_modify(__pmd(old),__pgprot(newprot)));
    case 2:return pud_val(pud_modify(__pud(old),__pgprot(newprot)));
    default:return pgprot_val(pgprot_modify(__pgprot(old),__pgprot(newprot)));
    }
}
uint64_t oracle_massage(uint64_t prot,uint64_t supported) {__supported_pte_mask=supported;return massage_pgprot(__pgprot(prot));}
uint64_t oracle_construct(uint64_t level,uint64_t pfn,uint64_t prot,uint64_t supported,uint64_t physical) {
    __supported_pte_mask=supported;physical_mask=physical;
    switch(level){case 0:return pte_val(pfn_pte(pfn,__pgprot(prot)));case 1:return pmd_val(pfn_pmd(pfn,__pgprot(prot)));default:return pud_val(pfn_pud(pfn,__pgprot(prot)));}
}
uint64_t oracle_extract(uint64_t level,uint64_t raw,uint64_t physical) {
    physical_mask=physical;
    switch(level){case 0:return pte_pfn(__pte(raw));case 1:return pmd_pfn(__pmd(raw));default:return pud_pfn(__pud(raw));}
}
"""
    return code,bodies

def address_mask(level,physical):return physical & (MASK^((1<<[12,21,30][level])-1))
def change_mask(level,physical,cc,config):
    c=address_mask(0,physical)|8|16|512|32|DIRTY|SAVED|cc|128
    if config&1:c|=2048
    if config&2:c|=1024
    if level in (1,2):c|=4096
    return c
def needs_invert(raw):return bool(raw and not raw&1)
def massage(prot,supported):return prot&supported if prot&1 else prot
def modify(level,old,newprot,supported,physical,cc,config):
    c=change_mask(level,physical,cc,config)
    if level==3:return (old&c)|(newprot&~c&MASK)
    val=(old&c)|(massage(newprot,supported)&~c&MASK)
    if needs_invert(old)!=needs_invert(val):val^=address_mask(level,physical)
    if old&RW:
        if not val&RW:val=(val&~DIRTY)| (SAVED if val&DIRTY else 0)
    elif val&RW:val=(val&~SAVED)|(DIRTY if val&SAVED else 0)
    return val&MASK
def construct(level,pfn,prot,supported,physical):
    p=(pfn<<12)&MASK
    if needs_invert(prot):p^=MASK
    return (p&address_mask(level,physical))|massage(prot,supported)
def extract_pfn(level,raw,physical):
    m=address_mask(level if level and raw&PSE else 0,physical)
    return ((raw^(MASK if needs_invert(raw) else 0))&m)>>12

def bind(path):
    lib=C.CDLL(str(path));f={}
    for name in EXPORTS:
        fn=getattr(lib,name)
        if name.endswith("_modify_v1"):argc=5 if "pgprot" in name else 6
        elif name.endswith("_massage_v1"):argc=2
        elif "_pfn_" in name and name.startswith("native_linux_x86_pfn_"):argc=4
        else:argc=2
        fn.argtypes=[C.c_uint64]*argc;fn.restype=C.c_uint64;f[name]=fn
    return lib,f
def compile_native(compiler,source,out,name):
    obj=out/(name+".o");obj.write_bytes(run([compiler],input=source,env={"PATH":""}))
    lib=out/(name+".so");run(["ld","-shared","-z","noexecstack","--no-undefined","-o",lib,obj]);return obj,lib
def mod_call(f,level,old,new,supported,physical,cc,config):
    if level==3:return f["native_linux_x86_pgprot_modify_v1"](old,new,physical,cc,config)
    return f[f"native_linux_x86_{NAMES[level]}_modify_v1"](old,new,supported,physical,cc,config)
def cons_call(f,level,pfn,prot,supported,physical):return f[f"native_linux_x86_pfn_{NAMES[level]}_v1"](pfn,prot,supported,physical)
def ext_call(f,level,raw,physical):return f[f"native_linux_x86_{NAMES[level]}_pfn_v1"](raw,physical)

def main():
    p=argparse.ArgumentParser();p.add_argument("--compiler",type=pathlib.Path,required=True);p.add_argument("--output",type=pathlib.Path,required=True);a=p.parse_args()
    assert os.uname().machine=="x86_64";compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==COMPILER
    out=a.output.resolve();out.mkdir(parents=True,exist_ok=True);lock=verify_lock();source=HIA.read_bytes()
    obj,lib=compile_native(compiler,source,out,"cold-a");obj2,_=compile_native(compiler,source,out,"cold-b")
    assert obj.read_bytes()==obj2.read_bytes()
    hdr=run(["readelf","-Wh",obj]).decode();assert "REL (Relocatable file)" in hdr and "Advanced Micro Devices X86-64" in hdr
    syms=run(["readelf","-Ws",obj]).decode().splitlines();assert sorted(x.split()[-1] for x in syms if " GLOBAL " in x and " FUNC " in x)==sorted(EXPORTS)
    assert not any(" UND " in x and " GLOBAL " in x for x in syms)
    assert "There are no relocations" in run(["readelf","-Wr",obj]).decode();assert "(NEEDED)" not in run(["readelf","-Wd",lib]).decode()
    native,f=bind(lib);profiles={};body_digests=None;source_digests={}
    for config in range(4):
        code,bodies=original_source(config);ids=[sha(x.encode()) for x in bodies]
        if body_digests is None:body_digests=ids
        assert body_digests==ids
        source_digests[str(config)]=sha(code.encode());profiles[config]=[]
        cf=out/f"oracle-{config}.c";cf.write_text(code)
        for opt in ["-O0","-O2"]:
            ol=out/f"oracle-{config}{opt}.so";run(["gcc",opt,"-shared","-fPIC","-o",ol,cf])
            orig=C.CDLL(str(ol));orig.oracle_modify.argtypes=[C.c_uint64]*6;orig.oracle_modify.restype=C.c_uint64
            orig.oracle_massage.argtypes=[C.c_uint64]*2;orig.oracle_massage.restype=C.c_uint64
            orig.oracle_construct.argtypes=[C.c_uint64]*5;orig.oracle_construct.restype=C.c_uint64
            orig.oracle_extract.argtypes=[C.c_uint64]*3;orig.oracle_extract.restype=C.c_uint64
            profiles[config].append(orig)
    rng=random.Random(0x54E631);digest=hashlib.sha256();mod_cases=0;construct_cases=0;extract_cases=0;massage_cases=0
    phys=(1<<52)-1;physical_masks=[(1<<32)-1,(1<<40)-1,(1<<48)-1,phys,phys^(1<<47),0,MASK]
    supported_masks=[0,MASK,MASK^(1<<63),0x7ff,phys,0x0000000000000025]
    cc_masks=[0,1<<47,1<<51,MASK]
    def check_modify(level,old,new,supported,physical,cc,config):
        nonlocal mod_cases
        expected=modify(level,old,new,supported,physical,cc,config);observed=mod_call(f,level,old,new,supported,physical,cc,config)
        assert expected==observed,(level,old,new,supported,physical,cc,config,expected,observed)
        for orig in profiles[config&3]:assert orig.oracle_modify(level,old,new,supported,physical,cc)==expected
        digest.update(struct.pack("<8Q",level,old,new,supported,physical,cc,config,observed));mod_cases+=1
    # Exhaust every relevant old/new P/RW/dirty/saved-dirty combination,
    # including zero old/new words, huge-vs-4K filters and all source configs.
    flagwords=[sum(bit for i,bit in enumerate([1,RW,DIRTY,SAVED]) if x&(1<<i)) for x in range(16)]
    for level,old_flags,new_flags,config in itertools.product(range(4),flagwords,flagwords,range(4)):
        for addr in [0,0x12345000,0x40000000]:
            check_modify(level,addr|old_flags,new_flags,MASK,phys,0,config)
    for _ in range(8192):
        check_modify(rng.randrange(4),rng.getrandbits(64),rng.getrandbits(64),rng.choice(supported_masks+[rng.getrandbits(64)]),rng.choice(physical_masks+[rng.getrandbits(64)]),rng.choice(cc_masks),rng.randrange(4))
    def check_construct(level,pfn,prot,supported,physical):
        nonlocal construct_cases
        expected=construct(level,pfn,prot,supported,physical);observed=cons_call(f,level,pfn,prot,supported,physical);assert observed==expected
        for orig in profiles[0]:assert orig.oracle_construct(level,pfn,prot,supported,physical)==expected
        digest.update(struct.pack("<6Q",level,pfn,prot,supported,physical,observed));construct_cases+=1
        return observed
    def check_extract(level,raw,physical):
        nonlocal extract_cases
        expected=extract_pfn(level,raw,physical);observed=ext_call(f,level,raw,physical);assert observed==expected
        for orig in profiles[0]:assert orig.oracle_extract(level,raw,physical)==expected
        digest.update(struct.pack("<4Q",level,raw,physical,observed));extract_cases+=1
        return observed
    for level,pfn,prot,supported,physical in itertools.product(range(3),[0,1,511,512,262143,262144,1<<40,MASK],[0,1,0x120,0x25,0x27,PSE,0x80|1,1<<63,0x100|DIRTY,MASK],supported_masks[:4],physical_masks[:5]):
        raw=check_construct(level,pfn,prot,supported,physical);check_extract(level,raw,physical)
    for _ in range(4096):
        lev=rng.randrange(3);raw=check_construct(lev,rng.getrandbits(64),rng.getrandbits(64),rng.choice(supported_masks),rng.choice(physical_masks));check_extract(lev,raw,rng.choice(physical_masks));check_extract(lev,rng.getrandbits(64),rng.choice(physical_masks))
    massage_fn=f["native_linux_x86_pgprot_massage_v1"]
    for prot,supported in itertools.product([0,1,0x120,0x25,MASK,1<<63]+[1<<i for i in range(64)],supported_masks):
        expected=massage(prot,supported);assert massage_fn(prot,supported)==expected
        for orig in profiles[0]:assert orig.oracle_massage(prot,supported)==expected
        massage_cases+=1
    # Compose actual previous native pgprot with actual new native constructors,
    # modifiers and PFN extractors. Original C table and actual original C
    # page-table operations are the independent reference for the entire chain.
    module_path=ROOT/"tests/test_linux_x86_pgprot_v1_native.py"
    spec=importlib.util.spec_from_file_location("pgprot_pinned_previous",module_path);pm=importlib.util.module_from_spec(spec);spec.loader.exec_module(pm)
    pm.locked_sources()
    pg_source=pm.HIA.read_bytes();assert sha(pg_source)=="b73df0457ec07ca91ebd11cb1c6d9f1bbf1a36c8299831b2bf0c3571d3d387c9"
    pgobj,pglib=compile_native(compiler,pg_source,out,"prior-pgprot")
    assert sha(pgobj.read_bytes())=="66e37f5237a2cd2b58368b15e79b564be9502cf7bb8e2453fa5c610bf05dff81"
    _,pinit,_,pget=pm.bind_native(pglib)
    status,raw=pm.native_map_init(pinit,0);assert status==0;table=struct.unpack("<16Q",raw)
    pcode,_=pm.original_source(1,1);pfile=out/"prior-pgprot-original.c";pfile.write_text(pcode)
    pol=out/"prior-pgprot-original.so";run(["gcc","-O2","-shared","-fPIC","-o",pol,pfile])
    po=C.CDLL(str(pol));arrtype=C.c_uint64*16;po.oracle_map_init.argtypes=[C.POINTER(C.c_uint64)];po.oracle_map_init.restype=None
    po.oracle_get.argtypes=[C.POINTER(C.c_uint64)]+[C.c_uint64]*3;po.oracle_get.restype=C.c_uint64
    ctable=arrtype();po.oracle_map_init(ctable);assert tuple(ctable)==table
    chains=0;roundtrip_pfn=0
    for level,old_mode,new_mode,key in itertools.product(range(3),range(16),range(16),[0,1,15]):
        pfn=[0x12345,0x12400,0x40000][level]
        def get(mode):
            flags=mode|(key<<32);status,raw=pm.native_get(pget,table,flags,0,MASK,1,1,chains%8)
            assert status==0;value=struct.unpack("<Q",raw)[0]
            assert po.oracle_get(ctable,flags,0,MASK)==value
            return value|(PSE if level else 0)
        oldprot,newprot=get(old_mode),get(new_mode)
        old=check_construct(level,pfn,oldprot,MASK,phys)
        assert check_extract(level,old,phys)==pfn
        check_modify(level,old,newprot,MASK,phys,0,3)
        new=mod_call(f,level,old,newprot,MASK,phys,0,3)
        assert check_extract(level,new,phys)==pfn
        chains+=1;roundtrip_pfn+=2
    negatives=[]
    mutants=[
      ("protnone_transition","compare.ne(old_invert,new_invert)","compare.eq(old_invert,new_invert)",(0,0x12345001,0x120,MASK,phys,0,3)),
      ("old_writable_dirty","compare.eq(old_rw,old_rw_bit)","compare.ne(old_rw,old_rw_bit)",(0,0x12345043,1,MASK,phys,0,3)),
      ("restore_saved_dirty","int.shr.checked(saved,shift)","int.shl.checked(saved,shift)",(0,0x12345001|SAVED,3,MASK,phys,0,3)),
      ("cc_preserve","bit.or(common,cc)","bit.or(common,common)",(0,0x12345001|(1<<55),1,MASK,phys,1<<55,3)),
      ("zero_entry_exception","bool.and(nonzero,not_present)","bool.and(not_present,not_present)",(0,0,1,MASK,phys,0,3)),
      ("soft_dirty_config","bit.or(s_mask,soft_dirty_flag)","bit.or(s_mask,s_mask)",(0,0x12345001|2048,1,MASK,phys,0,1)),
      ("uffd_config","bit.or(f_mask,uffd_value)","bit.or(f_mask,f_mask)",(0,0x12345001|1024,1,MASK,phys,0,2)),
      ("large_alignment",'alignment_mask:u64 = const() {"value":18446744073707454464}','alignment_mask:u64 = const() {"value":18446744073709547520}',(1,0x200081|0x1000,0x120|PSE,MASK,phys,0,3)),
    ]
    for name,old,new,args in mutants:
        text=source.decode();assert old in text
        if name=="large_alignment":mutated=text.replace(old,new,1)
        else:assert text.count(old)==1;mutated=text.replace(old,new)
        _,mlib=compile_native(compiler,mutated.encode(),out,"mutant-"+name);_,mf=bind(mlib)
        assert mod_call(mf,*args)!=modify(*args),name;negatives.append(name)
    receipt={"schema":"heptakernel.native-linux-x86-pte-modify-v1-test","status":"PASS","source_commit":lock["commit"],"source_lock_sha256":sha(LOCK.read_bytes()),"hia_sha256":sha(source),"compiler_sha256":COMPILER,
      "native_object_sha256":sha(obj.read_bytes()),"native_object_bytes":obj.stat().st_size,"cold_objects_identical":True,"native_exports":EXPORTS,"undefined_global_symbols":0,"object_relocations":0,"shared_library_needed":0,
      "original_bodies":len(body_digests),"original_body_sha256":body_digests,"original_translation_sha256_by_config":source_digests,"original_oracle_variants":8,
      "modify_cases":mod_cases,"construct_cases":construct_cases,"extract_cases":extract_cases,"massage_cases":massage_cases,
      "actual_pgprot_construct_modify_extract_chains":chains,"physical_pfn_roundtrip_checks":roundtrip_pfn,"prior_pgprot_native_object_sha256":sha(pgobj.read_bytes()),
      "executed_negative_controls":negatives,"comparison_digest":digest.hexdigest(),
      "scope":"x86_64 LP64 non-paravirtual, DEBUG_VM off, sampled physical/CC/supported masks and SOFT_DIRTY/UFFD build profiles; value transformations and composed native templates only, no live page-table installation, warning side effects, mm locking, TLB shootdown, COW fault or hardware owner acceptance"}
    (out/"receipt.json").write_text(json.dumps(receipt,indent=2,sort_keys=True)+"\n");print(json.dumps(receipt,sort_keys=True))
if __name__=="__main__":main()
