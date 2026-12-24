#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native x86_64 page-protection lookup and map update versus exact pinned C."""
from __future__ import annotations
import argparse, ctypes as C, hashlib, itertools, json, os, pathlib, random, re, struct, subprocess

ROOT=pathlib.Path(__file__).resolve().parents[1]
FIX=ROOT/"tests/linux_reference/x86_pgprot_locked"
VMFIX=ROOT/"tests/linux_reference/vm_commit_policy_locked"
LOCK=ROOT/"compatibility/native-linux-x86-pgprot-v1-source-lock.json"
HIA=ROOT/"src/linux_x86_pgprot_v1.hepta"
MASK=(1<<64)-1
NX=1<<63
COMPILER="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
EXPORTS=["native_linux_x86_pgprot_map_init_v1","native_linux_x86_pgprot_map_encrypt_v1","native_linux_x86_vm_get_page_prot_v1"]

def sha(b):return hashlib.sha256(b).hexdigest()
def gitblob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def run(args,**kwargs):
    p=subprocess.run([str(x) for x in args],capture_output=True,**kwargs)
    if p.returncode:raise RuntimeError((pathlib.Path(str(args[0])).name,p.returncode,p.stderr.decode(errors="replace")[:3000]))
    return p.stdout
def extract(text,signature):
    begin=text.index(signature);body=text.index("{",begin);end=body+1;depth=1
    while depth:
        ch=text[end];depth+=(ch=="{")-(ch=="}");end+=1
    return text[begin:end]+"\n"
def macro(text,name,choice=0):
    rows=re.findall(r"^#define\s+"+re.escape(name)+r"(?=[\s(]).*$",text,re.M)
    assert len(rows)>choice,(name,rows)
    return rows[choice]+"\n"

def locked_sources():
    lock=json.loads(LOCK.read_text());assert lock["commit"]=="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
    for x in lock["files"]:
        b=(ROOT/x["path"]).read_bytes();assert (len(b),sha(b),gitblob(b))==(x["bytes"],x["sha256"],x["git_blob"]),x["origin_path"]
    return lock

def original_source(pkeys,sme):
    pg=(FIX/"arch/x86/mm/pgprot.c").read_text()
    types=(FIX/"arch/x86/include/asm/pgtable_types.h").read_text()
    header=(FIX/"arch/x86/include/asm/pgtable.h").read_text()
    cc=(FIX/"arch/x86/coco/core.c").read_text()
    cocoh=(FIX/"arch/x86/include/asm/coco.h").read_text()
    mem=(FIX/"include/linux/mem_encrypt.h").read_text()
    msr=(FIX/"arch/x86/include/asm/msr-index.h").read_text()
    mm=(VMFIX/"include/linux/mm.h").read_text()
    vm_defs=[]
    for name,bit in [("READ",0),("WRITE",1),("EXEC",2),("SHARED",3)]+[("HIGH_ARCH_"+str(i),32+i) for i in range(4)]:
        assert re.search(r"DECLARE_VMA_BIT\("+name+r",\s*"+str(bit)+r"\)",mm)
        vm_defs.append("#define VMA_"+name+"_BIT "+str(bit))
    for i in range(4):
        assert re.search(r"DECLARE_VMA_BIT_ALIAS\(PKEY_BIT"+str(i)+r",\s*HIGH_ARCH_"+str(i)+r"\)",mm)
        vm_defs.append("#define VMA_PKEY_BIT"+str(i)+"_BIT VMA_HIGH_ARCH_"+str(i)+"_BIT")
    vm_macros="".join(macro(mm,x) for x in ["INIT_VM_FLAG","VM_NONE","VM_READ","VM_WRITE","VM_EXEC","VM_SHARED","VM_PKEY_BIT0","VM_PKEY_BIT1","VM_PKEY_BIT2","VM_PKEY_BIT3"])
    names=["_PAGE_BIT_PRESENT","_PAGE_BIT_RW","_PAGE_BIT_USER","_PAGE_BIT_ACCESSED","_PAGE_BIT_GLOBAL","_PAGE_BIT_NX"]+["_PAGE_BIT_PKEY_BIT"+str(i) for i in range(4)]
    names+=["_PAGE_PRESENT","_PAGE_RW","_PAGE_USER","_PAGE_ACCESSED","_PAGE_GLOBAL","_PAGE_NX","__PP","__RW","_USR","___A","___G","__NX","pgprot_val","__pgprot","__pg","PAGE_NONE","PAGE_COPY","PAGE_COPY_EXEC","PAGE_READONLY","PAGE_READONLY_EXEC","PAGE_SHARED","PAGE_SHARED_EXEC"]
    pte_macros="".join(macro(types,x) for x in names)
    pte_macros+="".join(macro(types,"_PAGE_PKEY_BIT"+str(i),0 if pkeys else 1) for i in range(4))
    sme_macro=macro(mem,"__sme_set",0 if sme else 1)
    cc_enum=extract(cocoh,"enum cc_vendor {").rstrip()+";\n"
    exact=[
      extract(pg,"static pgprot_t protection_map[16]").rstrip()+";\n",
      extract(cc,"u64 cc_mkenc(u64 val)"),
      extract(pg,"void add_encrypt_protection_map(void)"),
      extract(pg,"pgprot_t vm_get_page_prot(vm_flags_t vm_flags)")
    ]
    stub=r"""
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>
_Static_assert(sizeof(unsigned long)==8 && sizeof(int)==4,"x86_64 LP64");
typedef uint64_t u64;
typedef unsigned long pteval_t;
typedef unsigned long vm_flags_t;
typedef struct { unsigned long pgprot; } pgprot_t;
#define _AT(t,x) ((t)(x))
#define BIT(n) (1UL<<(n))
#define BIT_ULL(n) (1ULL<<(n))
#define __force
#define __ro_after_init
#define ARRAY_SIZE(x) (sizeof(x)/sizeof((x)[0]))
static u64 cc_mask,sev_status,sme_me_mask;
static unsigned long __supported_pte_mask;
"""
    if pkeys:stub+="#define CONFIG_X86_INTEL_MEMORY_PROTECTION_KEYS 1\n"
    source=stub+"\n".join(vm_defs)+"\n"+vm_macros+pte_macros+sme_macro+cc_enum+"static enum cc_vendor cc_vendor;\n"+macro(msr,"MSR_AMD64_SNP_VTOM_BIT")+macro(msr,"MSR_AMD64_SNP_VTOM")+macro(header,"pgprot_encrypted")+"\n".join(exact)
    source+=r"""
static pgprot_t initial[16];
static int initialized;
void oracle_map_init(uint64_t *out) {
  if(!initialized) {memcpy(initial,protection_map,sizeof(initial));initialized=1;}
  memcpy(protection_map,initial,sizeof(initial));
  for(unsigned i=0;i<16;i++) out[i]=pgprot_val(protection_map[i]);
}
void oracle_map_encrypt(uint64_t vendor,uint64_t sev,uint64_t mask,uint64_t *map) {
  for(unsigned i=0;i<16;i++) protection_map[i]=__pgprot(map[i]);
  cc_vendor=(enum cc_vendor)(uint32_t)vendor;sev_status=sev;cc_mask=mask;
  add_encrypt_protection_map();
  for(unsigned i=0;i<16;i++) map[i]=pgprot_val(protection_map[i]);
}
uint64_t oracle_get(const uint64_t *map,uint64_t flags,uint64_t sme,uint64_t supported) {
  for(unsigned i=0;i<16;i++) protection_map[i]=__pgprot(map[i]);
  sme_me_mask=sme;__supported_pte_mask=supported;
  return pgprot_val(vm_get_page_prot(flags));
}
"""
    return source,exact

def base_reference(index):
    if index&7==0:return 0x120
    return 0x25 | (2 if index&10==10 else 0) | (0 if index&4 else NX)
def encrypt_reference(words,vendor,sev,mask):
    vendor &= 0xffffffff
    if vendor==1 and not sev&8:return tuple(x|mask for x in words)
    if vendor==2 or vendor==1 and sev&8:return tuple(x&(~mask&MASK) for x in words)
    return tuple(words)
def get_reference(words,flags,sme,supported,pkey_profile,sme_profile):
    val=words[flags&15]
    if pkey_profile:val|=((flags>>32)&15)<<59
    if sme_profile:val|=sme
    if val&1:val &= supported
    return val

def guard(raw,alignment,fill):
    prefix=bytes([fill])*(32+alignment);suffix=bytes([fill^0xff])*32
    buf=C.create_string_buffer(prefix+raw+suffix,len(prefix)+len(raw)+len(suffix))
    address=C.addressof(buf)+len(prefix);assert address%8==alignment
    return buf,address,prefix,suffix
def guard_after(buf,prefix,suffix):
    result=bytes(buf);assert result.startswith(prefix) and result.endswith(suffix)
    return result[len(prefix):-len(suffix)]
def native_map_init(fn,alignment,length=128):
    b,ptr,p,s=guard(bytes([0x66])*128,alignment,0xa5)
    result=fn(ptr,length)
    return result,guard_after(b,p,s)
def native_map_enc(fn,words,vendor,sev,mask,alignment,length=128):
    raw=struct.pack("<16Q",*words);b,ptr,p,s=guard(raw,alignment,0x53)
    result=fn(vendor,sev,mask,ptr,length)
    return result,guard_after(b,p,s)
def native_get(fn,words,flags,sme,supported,pkey_profile,sme_profile,alignment,input_length=168,output_length=8):
    raw=struct.pack("<21Q",*words,flags,sme,supported,pkey_profile,sme_profile)
    ib,ip,il,ir=guard(raw,alignment,0x4c)
    ob,op,ol,orr=guard(bytes([0x66])*8,(alignment+5)%8,0xa9)
    result=fn(ip,input_length,op,output_length)
    assert bytes(ib)==il+raw+ir
    return result,guard_after(ob,ol,orr)

def bind_native(path):
    lib=C.CDLL(str(path))
    a=lib.native_linux_x86_pgprot_map_init_v1;a.argtypes=[C.c_void_p,C.c_size_t];a.restype=C.c_uint64
    b=lib.native_linux_x86_pgprot_map_encrypt_v1;b.argtypes=[C.c_uint64]*3+[C.c_void_p,C.c_size_t];b.restype=C.c_uint64
    c=lib.native_linux_x86_vm_get_page_prot_v1;c.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];c.restype=C.c_uint64
    return lib,a,b,c

def compile_native(compiler,source,out,name):
    obj=out/(name+".o");obj.write_bytes(run([compiler],input=source,env={"PATH":""}))
    lib=out/(name+".so");run(["ld","-shared","-z","noexecstack","--no-undefined","-o",lib,obj])
    return obj,lib

def main():
    p=argparse.ArgumentParser();p.add_argument("--compiler",type=pathlib.Path,required=True);p.add_argument("--output",type=pathlib.Path,required=True);a=p.parse_args()
    assert os.uname().machine=="x86_64";compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==COMPILER
    out=a.output.resolve();out.mkdir(parents=True,exist_ok=True)
    lock=locked_sources();source=HIA.read_bytes()
    obj,lib=compile_native(compiler,source,out,"cold-a");obj2,_=compile_native(compiler,source,out,"cold-b")
    assert obj.read_bytes()==obj2.read_bytes()
    hdr=run(["readelf","-Wh",obj]).decode();assert "REL (Relocatable file)" in hdr and "Advanced Micro Devices X86-64" in hdr
    syms=run(["readelf","-Ws",obj]).decode().splitlines()
    assert sorted(x.split()[-1] for x in syms if " GLOBAL " in x and " FUNC " in x)==sorted(EXPORTS)
    assert not any(" UND " in x and " GLOBAL " in x for x in syms)
    assert "There are no relocations" in run(["readelf","-Wr",obj]).decode()
    assert "(NEEDED)" not in run(["readelf","-Wd",lib]).decode()
    nl,ni,ne,ng=bind_native(lib);profiles={}
    source_digests={};original_body_digests=None
    base=tuple(base_reference(i) for i in range(16));arr_type=C.c_uint64*16
    for keys,sme in itertools.product(range(2),repeat=2):
        code,bodies=original_source(keys,sme);ids=[sha(x.encode()) for x in bodies]
        if original_body_digests is None:original_body_digests=ids
        assert ids==original_body_digests
        profiles[(keys,sme)]=[];source_digests[f"{keys}-{sme}"]=sha(code.encode())
        c_path=out/f"oracle-{keys}-{sme}.c";c_path.write_text(code)
        for opt in ["-O0","-O2"]:
            path=out/f"oracle-{keys}-{sme}{opt}.so";run(["gcc",opt,"-shared","-fPIC","-o",path,c_path])
            original=C.CDLL(str(path));original.oracle_map_init.argtypes=[C.POINTER(C.c_uint64)];original.oracle_map_init.restype=None
            original.oracle_map_encrypt.argtypes=[C.c_uint64]*3+[C.POINTER(C.c_uint64)];original.oracle_map_encrypt.restype=None
            original.oracle_get.argtypes=[C.POINTER(C.c_uint64)]+[C.c_uint64]*3;original.oracle_get.restype=C.c_uint64
            vals=arr_type();original.oracle_map_init(vals);assert tuple(vals)==base
            profiles[(keys,sme)].append(original)
    for align in range(8):
        status,raw=native_map_init(ni,align);assert status==0 and struct.unpack("<16Q",raw)==base
    rng=random.Random(0x50726f74);digest=hashlib.sha256();map_cases=0
    masks=[0,1,2,0x20,1<<47,1<<51,NX,MASK,0x7800000000000000]
    map_states=[base]
    for vendor,sev,mask in [(1,0,1<<47),(1,8,1<<47),(2,0,1<<51),(2,0,1),(1,0,1),(1,8,NX),(3,0,MASK)]:
        map_states.append(encrypt_reference(map_states[-1],vendor,sev,mask))
    transition_inputs=[]
    for words in map_states:
        transition_inputs.extend((words,vendor,sev,mask) for vendor,sev,mask in itertools.product([0,1,2,3,0x100000001,0xffffffff],[0,8,7,MASK],masks))
    for _ in range(1024):
        transition_inputs.append((tuple(rng.getrandbits(64) for _ in range(16)),rng.choice([0,1,2,MASK]),rng.getrandbits(64),rng.getrandbits(64)))
    for words,vendor,sev,mask in transition_inputs:
        expected=encrypt_reference(words,vendor,sev,mask)
        status,raw=native_map_enc(ne,words,vendor,sev,mask,map_cases%8)
        assert status==0 and struct.unpack("<16Q",raw)==expected,(vendor,sev,mask)
        for variants in profiles.values():
            for original in variants:
                arr=arr_type(*words);original.oracle_map_encrypt(vendor,sev,mask,arr);assert tuple(arr)==expected
        digest.update(struct.pack("<19Q",*expected,vendor,sev,mask));map_cases+=1
    get_cases=0;present_cases=0;nonpresent_cases=0
    def check_get(words,flags,sme,supported,k,p):
        nonlocal get_cases,present_cases,nonpresent_cases
        expected=get_reference(words,flags,sme,supported,k,p)
        status,raw=native_get(ng,words,flags,sme,supported,k,p,get_cases%8)
        assert status==0 and struct.unpack("<Q",raw)[0]==expected,(flags,sme,supported,k,p,expected,raw.hex())
        for original in profiles[(k,p)]:assert original.oracle_get(arr_type(*words),flags,sme,supported)==expected
        before_mask=words[flags&15] | (((flags>>32)&15)<<59 if k else 0) | (sme if p else 0)
        if before_mask&1:present_cases+=1
        else:nonpresent_cases+=1
        digest.update(struct.pack("<6Q",flags,sme,supported,k,p,expected));get_cases+=1
    for words,mode,pkey,k,p,sme,supported in itertools.product(map_states[:4],range(16),range(16),range(2),range(2),[0,1<<47,1, NX],[0,MASK,MASK^NX,0x25]):
        flags=mode | (pkey<<32) | (rng.getrandbits(64)&~(15|(15<<32))&MASK)
        check_get(words,flags,sme,supported,k,p)
    for _ in range(4096):
        check_get(tuple(rng.getrandbits(64) for _ in range(16)),rng.getrandbits(64),rng.getrandbits(64),rng.getrandbits(64),rng.randrange(2),rng.randrange(2))
    invalid=0
    for length,align in itertools.product([0,1,127,129,MASK],range(8)):
        status,raw=native_map_init(ni,align,length);assert status==MASK-21 and raw==bytes([0x66])*128;invalid+=1
        status,raw=native_map_enc(ne,base,1,0,MASK,align,length);assert status==MASK-21 and raw==struct.pack("<16Q",*base);invalid+=1
    for i,o,k,p,align in itertools.product([0,1,167,168,169,MASK],[0,1,7,8,9,MASK],[0,1,2,MASK],[0,1,2,MASK],range(8)):
        if i==168 and o==8 and k<=1 and p<=1:continue
        status,raw=native_get(ng,base,0,0,MASK,k,p,align,i,o)
        assert status==MASK-21 and raw==bytes([0x66])*8;invalid+=1
    negatives=[]
    mutations=[
      ("private_cow","compare.eq(ws_bits,write_shared)","compare.ne(ws_bits,write_shared)","init"),
      ("none_protnone",'none_word:u64 = const() {"value":288}','none_word:u64 = const() {"value":32}',"init"),
      ("cc_clear",'bit.xor(c_mask,full_ones)','bit.or(c_mask,full_ones)',"enc"),
      ("pkey_position",'pte_pkey_shift:u64 = const() {"value":59}','pte_pkey_shift:u64 = const() {"value":58}',"get_key"),
      ("present_only","compare.eq(present_bits,present_bit)","compare.ne(present_bits,present_bit)","get_present"),
      ("sme_or","bit.or(w_base,sme_mask)","bit.and(w_base,sme_mask)","get_sme"),
    ]
    for name,old,new,operation in mutations:
        text=source.decode();assert text.count(old)==1
        _,mlib=compile_native(compiler,text.replace(old,new).encode(),out,"mutant-"+name)
        _,mi,me,mg=bind_native(mlib)
        if operation=="init":
            _,raw=native_map_init(mi,0);assert struct.unpack("<16Q",raw)!=base
        elif operation=="enc":
            _,raw=native_map_enc(me,base,2,0,0x20,0);assert struct.unpack("<16Q",raw)!=encrypt_reference(base,2,0,0x20)
        else:
            args={"get_key":(1|(1<<32),0,MASK,1,0),"get_present":(0,0,0,0,0),"get_sme":(1,1<<47,MASK,0,1)}[operation]
            _,raw=native_get(mg,base,*args,0);assert struct.unpack("<Q",raw)[0]!=get_reference(base,*args)
        negatives.append(name)
    receipt={"schema":"heptakernel.native-linux-x86-pgprot-v1-test","status":"PASS","source_commit":lock["commit"],
      "source_lock_sha256":sha(LOCK.read_bytes()),"hia_sha256":sha(source),"compiler_sha256":COMPILER,
      "native_object_sha256":sha(obj.read_bytes()),"native_object_bytes":obj.stat().st_size,"cold_objects_identical":True,
      "native_exports":EXPORTS,"undefined_global_symbols":0,"object_relocations":0,"shared_library_needed":0,
      "original_body_sha256":original_body_digests,"original_translation_sha256_by_config":source_digests,
      "original_oracle_variants":8,"initial_map_entries":16,"initial_map_alignment_cases":8,
      "map_transition_cases":map_cases,"map_transition_chain_states":len(map_states),"lookup_cases":get_cases,
      "present_before_mask":present_cases,"nonpresent_before_mask":nonpresent_cases,"malformed_unchanged":invalid,
      "alignments":list(range(8)),"executed_negative_controls":negatives,"comparison_digest":digest.hexdigest(),
      "scope":"x86_64 LP64 sampled state; exact source table/access flags, four compile-time PKEY/SME profiles, CC vendor and vTOM transformations; no live PTE installation, TLB, hardware encryption, COW fault handler or whole-owner adoption"}
    (out/"receipt.json").write_text(json.dumps(receipt,indent=2,sort_keys=True)+"\n")
    print(json.dumps(receipt,sort_keys=True))
if __name__=="__main__":main()
