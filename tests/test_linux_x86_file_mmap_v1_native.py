#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""File-backed mmap selected policy, exact source order and native VMA linkage."""
from __future__ import annotations
import argparse,ctypes as C,hashlib,importlib.util,itertools,json,os,pathlib,random,re,struct,subprocess
ROOT=pathlib.Path(__file__).resolve().parents[1]
FIX=ROOT/"tests/linux_reference/x86_file_mmap_locked"
VFIX=ROOT/"tests/linux_reference/x86_vma_flags_locked"
VMFIX=ROOT/"tests/linux_reference/vm_commit_policy_locked"
LOCK=ROOT/"compatibility/native-linux-x86-file-mmap-v1-source-lock.json"
HIA=ROOT/"src/linux_x86_file_mmap_v1.hepta"
COMPILER="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
MASK=(1<<64)-1;EINVAL=MASK-21;EACCES=MASK-12;EPERM=MASK;EOVERFLOW=MASK-74;EOPNOTSUPP=MASK-94;ETXTBSY=MASK-25;ENODEV=MASK-18
LEGACY=0x7c07f9f3
EXPORTS=["native_linux_x86_file_mmap_size_max_v1","native_linux_x86_file_mmap_ok_v1","native_linux_x86_can_mmap_file_v1","native_linux_x86_memfd_seals_mmap_v1","native_linux_x86_file_mmap_vma_plan_v1"]
IMPORTS=["native_linux_x86_calc_vm_prot_bits_v1","native_linux_x86_calc_vm_flag_bits_v1"]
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
    while rows[-1].endswith("\\") or "\n".join(rows).count("/*")>"\n".join(rows).count("*/"):i+=1;rows.append(lines[i])
    return "\n".join(rows)+"\n"
def verify_lock():
    lock=json.loads(LOCK.read_text());assert lock["commit"]=="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
    for x in lock["files"]:
        b=(ROOT/x["path"]).read_bytes();assert (len(b),sha(b),gitblob(b))==(x["bytes"],x["sha256"],x["git_blob"]),x["origin_path"]
    return lock
def mod(path,name):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m

def original_source(config,vm):
    # Reuse the prior independently verified exact VMA helper translation,
    # replacing only its sampled file/environment stub structure.
    code,prior_helpers,prior_fragments=vm.original_source(config&3)
    cut=code.index("static void config_state(")
    tail=code[cut:code.index("uint64_t oracle_prot(",cut)]
    prior=code[:cut]
    assert prior.count("struct file {int f_path;};")==1
    prior=prior.replace("struct file {int f_path;};",r"""
typedef uint64_t u64;
typedef unsigned int fmode_t,fop_flags_t;
typedef unsigned short umode_t;
typedef long loff_t;
struct inode {umode_t i_mode;unsigned int i_flags;};
struct address_space {struct inode *host;};
struct file_operations { fop_flags_t fop_flags; void *mmap,*mmap_prepare; };
struct file {int f_path; fmode_t f_mode;struct file_operations *f_op;struct inode *f_inode;struct address_space *f_mapping;bool huge;bool seals_present;unsigned int seals;};
""")
    prior=prior.replace("static bool path_noexec(int *p){return false;}","static bool path_noexec(int *p){return !!*p;}")
    prior=prior.replace("static bool is_file_hugepages(struct file *f){return false;}","static bool is_file_hugepages(struct file *f){return f->huge;}")
    prior+="#include <limits.h>\n#define WARN_ON_ONCE(x) (!!(x))\nstatic void bitmap_andnot(unsigned long *d,const unsigned long *a,const unsigned long *b,int n){d[0]=a[0]&~b[0];}\n"
    fs=(FIX/"include/linux/fs.h").read_text();stat=(FIX/"include/uapi/linux/stat.h").read_text();memfd=(FIX/"mm/memfd.c").read_text();memh=(FIX/"include/linux/memfd.h").read_text();fcntl=(FIX/"include/uapi/linux/fcntl.h").read_text()
    huge=(FIX/"include/uapi/asm-generic/hugetlb_encode.h").read_text();mmap=(VFIX/"mm/mmap.c").read_text();xmm=(VFIX/"arch/x86/include/uapi/asm/mman.h").read_text();common=(VFIX/"include/uapi/asm-generic/mman-common.h").read_text();generic=(VFIX/"include/uapi/asm-generic/mman.h").read_text();uapi=(VMFIX/"include/uapi/linux/mman.h").read_text();mman=(VMFIX/"include/linux/mman.h").read_text();mm=(VMFIX/"include/linux/mm.h").read_text()
    macros="".join(macro(fs,x) for x in ["FMODE_READ","FMODE_WRITE","FOP_MMAP_SYNC","FOP_UNSIGNED_OFFSET","S_APPEND","S_SWAPFILE","IS_APPEND"])
    macros+=macro(fs,"IS_SWAPFILE",0 if config&4 else 1)+macro(fs,"MAX_LFS_FILESIZE",1)
    macros+="".join(macro(stat,x) for x in ["S_IFMT","S_IFREG","S_IFBLK","S_IFSOCK","S_ISREG","S_ISBLK","S_ISSOCK"])
    macros+="".join(macro(xmm,x) for x in ["MAP_32BIT","MAP_ABOVE4G"])
    macros+="".join(macro(common,x) for x in ["MAP_FIXED","MAP_ANONYMOUS","MAP_POPULATE","MAP_NONBLOCK","MAP_UNINITIALIZED"])
    macros+="".join(macro(generic,x) for x in ["MAP_DENYWRITE","MAP_EXECUTABLE"])
    macros+="".join(macro(uapi,x) for x in ["MAP_SHARED_VALIDATE","MAP_HUGE_2MB","MAP_HUGE_1GB"])
    macros+="".join(macro(huge,x) for x in ["HUGETLB_FLAG_ENCODE_SHIFT","HUGETLB_FLAG_ENCODE_2MB","HUGETLB_FLAG_ENCODE_1GB"])
    macros+=macro(mman,"LEGACY_MAP_MASK")+macro(mm,"vma_flags_clear")
    macros+=macro(fcntl,"F_SEAL_WRITE")+macro(fcntl,"F_SEAL_FUTURE_WRITE")
    macros+="#define EOVERFLOW 75\n#define ETXTBSY 26\n#define ENODEV 19\n#define EPERM 1\n"
    helpers=[extract(mm,"static __always_inline void vma_flags_clear_mask("),extract(fs,"static inline struct inode *file_inode("),extract(fs,"static inline bool can_mmap_file("),extract(mmap,"static inline u64 file_mmap_size_max("),extract(mmap,"static inline bool file_mmap_ok(")]
    if config&8:
        prior+="static unsigned int *memfd_file_seals_ptr(struct file *f){return f->seals_present?&f->seals:NULL;}\n"
        helpers += [extract(memfd,"static inline bool is_write_sealed("),extract(memfd,"static int check_write_seal("),extract(memfd,"int memfd_check_seals_mmap(")]
    else:helpers += [extract(memh,"static inline int memfd_check_seals_mmap(")]
    anchor=mmap.index("if (!mlock_future_ok(mm, vma_flags_test(&vma_flags, VMA_LOCKED_BIT), len))")
    fragment=extract(mmap[anchor:],"if (file) {")
    # These are exact source text fragments retained by the previous gate.
    rie,initial,reserve=prior_fragments[1],prior_fragments[2],prior_fragments[4]
    code=prior+macros+"\n".join(helpers)+tail+r"""
uint64_t oracle_size(uint64_t mode,uint64_t flags) {
    struct inode inode={.i_mode=(umode_t)mode};struct file_operations ops={.fop_flags=(fop_flags_t)flags};
    struct file file={.f_op=&ops};return file_mmap_size_max(&file,&inode);
}
uint64_t oracle_ok(uint64_t mode,uint64_t flags,uint64_t pgoff,uint64_t len) {
    struct inode inode={.i_mode=(umode_t)mode};struct file_operations ops={.fop_flags=(fop_flags_t)flags};
    struct file file={.f_op=&ops};return file_mmap_ok(&file,&inode,pgoff,len);
}
uint64_t oracle_hooks(uint64_t hooks) {
    struct file_operations ops={.mmap=(hooks&1)?(void*)1:NULL,.mmap_prepare=(hooks&2)?(void*)1:NULL};
    struct file file={.f_op=&ops};return can_mmap_file(&file);
}
uint64_t oracle_seals(uint64_t vma,uint64_t seals,uint64_t present,uint64_t *out) {
    struct file file={.seals=(unsigned int)seals,.seals_present=!!present};
    vma_flags_t flags=legacy_to_vma_flags(vma);int err=memfd_check_seals_mmap(&file,&flags);
    if(!err)*out=flags.__vma_flags[0];return (uint64_t)(long)err;
}
uint64_t oracle_plan(const uint64_t *in,uint64_t *out) {
    struct mm_struct snapshot={0};config_state(&snapshot,in[13],0,0,in[14],in[15],0);
    struct mm_struct *mm=&snapshot;mm->def_vma_flags=legacy_to_vma_flags(in[1]);
    struct inode inode={.i_mode=(umode_t)in[6],.i_flags=(unsigned int)in[9]},host={.i_flags=(unsigned int)in[10]};
    struct address_space mapping={.host=&host};
    struct file_operations ops={.fop_flags=(fop_flags_t)in[8],.mmap=(in[12]&1)?(void*)1:NULL,.mmap_prepare=(in[12]&2)?(void*)1:NULL};
    struct file object={.f_path=!!in[11],.f_mode=(fmode_t)in[7],.f_op=&ops,.f_inode=&inode,.f_mapping=&mapping,.huge=!!in[19],.seals_present=!!in[18],.seals=(unsigned int)in[17]};
    struct file *file=&object;
    vma_flags_t vma_flags=legacy_to_vma_flags(in[0]);
    unsigned long prot=in[2],flags=in[3],pgoff=in[4],len=in[5];
    int pkey=0;sysctl_overcommit_memory=(int)(uint32_t)in[16];
"""+rie+initial+fragment+reserve+r"""
    out[0]=prot;out[1]=(uint64_t)(long)pkey;out[2]=vma_flags.__vma_flags[0];out[3]=flags;out[4]=pgoff;
    return 0;
}
"""
    return code,helpers,[rie,initial,fragment,reserve]
def s32(x):
    x&=0xffffffff;return x if x<0x80000000 else x-(1<<32)
def size_max(mode,fop):
    if mode&0xf000 in (0x8000,0x6000,0xc000):return (1<<63)-1
    if fop&32:return 0
    return MASK
def mmap_ok(mode,fop,pgoff,length):
    m=size_max(mode,fop);return not (m and length>m) and pgoff<=((m-length)&MASK)>>12
def hooks_ok(hooks):return hooks&3 in (1,2)
def seal_plan(vma,seals,present,config):
    if config and present and seals&24 and vma&8:
        if vma&2:return EPERM,None
        vma&=~32
    return 0,vma
def file_plan(a,vm):
    initial,default,prot,flags,pgoff,length,mode,fmode,fop,inode_flags,host_flags,noexec,hooks,features,sample,rier,overcommit,seals,seals_present,huge=a
    if rier and prot&1 and not noexec:prot|=4
    key=s32(sample) if prot==4 and features&3==3 else 0
    if key<0:key=0
    vma=initial|default|vm.prot_bits(prot,key,features&1)|vm.flag_bits(flags,features&4)|112
    if not mmap_ok(mode,fop,pgoff,length):return EOVERFLOW,None
    kind=flags&15
    if kind in (1,3):
        if kind==1:flags&=LEGACY
        supported=LEGACY|(0x80000 if fop&4 else 0)
        if flags&~supported:return EOPNOTSUPP,None
        if prot&2:
            if not fmode&2:return EACCES,None
            if features&8 and host_flags&256:return ETXTBSY,None
        if inode_flags&4 and fmode&2:return EACCES,None
        vma|=136
        if not fmode&2:vma&=~40
    elif kind!=2:return EINVAL,None
    if not fmode&1:return EACCES,None
    if noexec:
        if vma&4:return EPERM,None
        vma&=~64
    if not hooks_ok(hooks):return ENODEV,None
    if vma&256:return EINVAL,None
    status,vma=seal_plan(vma,seals,seals_present,features&16)
    if status:return status,None
    if flags&0x4000 and (s32(overcommit)!=2 or huge):vma|=1<<21
    return 0,(prot,key,vma,flags,pgoff)
def guard(raw,align,fill):
    prefix=bytes([fill])*(32+align);suffix=bytes([fill^0xff])*32
    b=C.create_string_buffer(prefix+raw+suffix,len(prefix)+len(raw)+len(suffix));addr=C.addressof(b)+len(prefix);assert addr%8==align;return b,addr,prefix,suffix
def bind(path):
    lib=C.CDLL(str(path));f={}
    for name,args in zip(EXPORTS,[[C.c_uint64]*2,[C.c_uint64]*4,[C.c_uint64],[C.c_uint64]*4+[C.c_void_p,C.c_size_t],[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t]]):
        n=getattr(lib,name);n.argtypes=args;n.restype=C.c_uint64;f[name]=n
    return lib,f
def seal_call(f,vma,seals,present,config,align,length=8):
    b,ptr,p,s=guard(bytes([0x66])*8,align,0x6c);status=f[EXPORTS[3]](vma,seals,present,config,ptr,length);raw=bytes(b)
    assert raw.startswith(p) and raw.endswith(s);return status,raw[len(p):-len(s)]
def plan_call(f,a,align,ilen=160,olen=40):
    raw=struct.pack("<20Q",*a);ib,ip,il,ir=guard(raw,align,0x51);ob,op,ol,orr=guard(bytes([0x66])*40,(align+5)%8,0xa7)
    status=f[EXPORTS[4]](ip,ilen,op,olen);assert bytes(ib)==il+raw+ir
    b=bytes(ob);assert b.startswith(ol) and b.endswith(orr);return status,b[len(ol):-len(orr)]
def compile_native(compiler,source,out,name,provider):
    obj=out/(name+".o");obj.write_bytes(run([compiler],input=source,env={"PATH":""}))
    lib=out/(name+".so");run(["ld","-shared","-Bsymbolic","-z","noexecstack","--no-undefined","-o",lib,obj,provider]);return obj,lib
def cfg(features):return (features&1)|((features&4)>>1)|((features&8)>>1)|((features&16)>>1)
def main():
    p=argparse.ArgumentParser();p.add_argument("--compiler",type=pathlib.Path,required=True);p.add_argument("--output",type=pathlib.Path,required=True);a=p.parse_args()
    assert os.uname().machine=="x86_64";compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==COMPILER;out=a.output.resolve();out.mkdir(parents=True,exist_ok=True)
    lock=verify_lock();vm=mod(ROOT/"tests/test_linux_x86_vma_flags_v1_native.py","prior_vma");vm.verify_lock()
    provider_source=vm.HIA.read_bytes();assert sha(provider_source)=="8fa915c17162d1295723b4548ecd2d4f92f65455619e5b96d00324ab02f5da1d"
    provider=out/"prior-vma.o";provider.write_bytes(run([compiler],input=provider_source,env={"PATH":""}));assert sha(provider.read_bytes())=="c6deda0072e5b4f5bb709bfae56637d15f8fd3fbb90a6441bb3601c28b43df29"
    source=HIA.read_bytes();obj,lib=compile_native(compiler,source,out,"cold-a",provider);obj2,_=compile_native(compiler,source,out,"cold-b",provider)
    assert obj.read_bytes()==obj2.read_bytes();hdr=run(["readelf","-Wh",obj]).decode();assert "REL (Relocatable file)" in hdr and "Advanced Micro Devices X86-64" in hdr
    syms=run(["readelf","-Ws",obj]).decode().splitlines()
    assert sorted(x.split()[-1] for x in syms if " GLOBAL " in x and " FUNC " in x and " UND " not in x)==sorted(EXPORTS)
    assert sorted(x.split()[-1] for x in syms if " UND " in x and " GLOBAL " in x)==sorted(IMPORTS)
    rels=[x for x in run(["readelf","-Wr",obj]).decode().splitlines() if "R_X86_64_" in x]
    assert len(rels)==2 and all("R_X86_64_PLT32" in x and x.endswith(" - 4") for x in rels)
    assert sorted(x.split()[-3] for x in rels)==sorted(IMPORTS)
    linked=run(["readelf","-Ws",lib]).decode().splitlines();assert not any(" GLOBAL " in x and " UND " in x for x in linked)
    assert "(NEEDED)" not in run(["readelf","-Wd",lib]).decode()
    native,f=bind(lib);profiles={};source_digests={};helper_digests={};fragment_digests=None
    for config in range(16):
        code,helpers,fragments=original_source(config,vm);ids=[sha(x.encode()) for x in fragments]
        if fragment_digests is None:fragment_digests=ids
        assert fragment_digests==ids
        source_digests[str(config)]=sha(code.encode());helper_digests[str(config)]=[sha(x.encode()) for x in helpers]
        profiles[config]=[];cf=out/f"oracle-{config}.c";cf.write_text(code)
        for opt in ["-O0","-O2"]:
            ol=out/f"oracle-{config}{opt}.so";run(["gcc",opt,"-shared","-fPIC","-o",ol,cf]);orig=C.CDLL(str(ol))
            orig.oracle_size.argtypes=[C.c_uint64]*2;orig.oracle_size.restype=C.c_uint64
            orig.oracle_ok.argtypes=[C.c_uint64]*4;orig.oracle_ok.restype=C.c_uint64
            orig.oracle_hooks.argtypes=[C.c_uint64];orig.oracle_hooks.restype=C.c_uint64
            orig.oracle_seals.argtypes=[C.c_uint64]*3+[C.POINTER(C.c_uint64)];orig.oracle_seals.restype=C.c_uint64
            orig.oracle_plan.argtypes=[C.POINTER(C.c_uint64)]*2;orig.oracle_plan.restype=C.c_uint64
            profiles[config].append(orig)
    rng=random.Random(0xf11e4a9);digest=hashlib.sha256();counts={"size":0,"bounds":0,"hooks":0,"seals":0,"plans":0};err={}
    for mode,fop in itertools.product([i<<12 for i in range(16)]+[MASK,0x100000000|0x8000],range(64)):
        expected=size_max(mode,fop);assert f[EXPORTS[0]](mode,fop)==expected
        for orig in profiles[0]:assert orig.oracle_size(mode,fop)==expected
        digest.update(struct.pack("<3Q",mode,fop,expected));counts["size"]+=1
    edges=[0,1,4095,4096,4097,(1<<51)-1,1<<51,(1<<63)-1,1<<63,MASK]
    for mode,fop,pgoff,length in itertools.product([0,0x8000,0x6000,0xc000,0x2000],[0,4,32,36],edges,edges):
        expected=int(mmap_ok(mode,fop,pgoff,length));assert f[EXPORTS[1]](mode,fop,pgoff,length)==expected
        for orig in profiles[0]:assert orig.oracle_ok(mode,fop,pgoff,length)==expected
        digest.update(struct.pack("<5Q",mode,fop,pgoff,length,expected));counts["bounds"]+=1
    for hooks in list(range(16))+[MASK,1<<32|1]:
        expected=int(hooks_ok(hooks));assert f[EXPORTS[2]](hooks)==expected
        for orig in profiles[0]:assert orig.oracle_hooks(hooks)==expected
        counts["hooks"]+=1
    for vma,seals,present,enabled in itertools.product(range(64),range(32),range(2),range(2)):
        status,wanted=seal_plan(vma,seals,present,enabled);observed,raw=seal_call(f,vma,seals,present,enabled,counts["seals"]%8)
        expected=bytes([0x66])*8 if wanted is None else struct.pack("<Q",wanted);assert (observed,raw)==(status,expected)
        for orig in profiles[8*enabled]:
            dst=C.c_uint64(0x6666666666666666);result=orig.oracle_seals(vma,seals,present,C.byref(dst));assert (result,struct.pack("<Q",dst.value))==(status,expected)
        counts["seals"]+=1
    def check_plan(a):
        status,wanted=file_plan(a,vm);observed,raw=plan_call(f,a,counts["plans"]%8)
        expected=bytes([0x66])*40 if wanted is None else struct.pack("<5Q",*wanted)
        assert (observed,raw)==(status,expected),(a,status,wanted,observed,raw.hex())
        for orig in profiles[cfg(a[13])]:
            v=(C.c_uint64*5)(*[0x6666666666666666]*5)
            result=orig.oracle_plan((C.c_uint64*20)(*a),v)
            assert (result,struct.pack("<5Q",*v))==(status,expected),(a,result,tuple(v),status,wanted)
        digest.update(struct.pack("<21Q",*a,status));digest.update(raw);counts["plans"]+=1
        err[str(status)]=err.get(str(status),0)+1
        return status,wanted
    base=[0,0,1,2,1,4096,0x8000,3,0,0,0,0,1,31,5,0,2,0,1,0]
    for kind,prot,fmode,append,swap,noexec,hooks,sealed in itertools.product([0,1,2,3,8],range(8),range(4),[0,4],[0,256],range(2),range(4),[0,24]):
        a=base.copy();a[2]=prot;a[3]=kind;a[7]=fmode;a[9]=append;a[10]=swap;a[11]=noexec;a[12]=hooks;a[17]=sealed;check_plan(tuple(a))
    for kind,extra,fop,features,huge,policy,rier in itertools.product([1,2,3],[0,0x80000,0x4000,0x100,0x20000,0x40000,0x100000,0x8000000000000000],[0,4,32,36],[0,1,3,7,8,16,31],range(2),[0,2],range(2)):
        a=base.copy();a[3]=kind|extra;a[8]=fop;a[13]=features;a[19]=huge;a[16]=policy;a[15]=rier;check_plan(tuple(a))
    for _ in range(8192):
        a=[rng.getrandbits(64) for _ in range(20)]
        a[0]=rng.choice([0,a[0]]);a[1]=rng.choice([0,a[1]]);a[2]=rng.choice(list(range(8))+[a[2]])
        a[3]=rng.choice([1,2,3,8,0x80003,0x4002,a[3]]);a[4]=rng.choice([1,4096,(1<<51)-1,a[4]]);a[5]=rng.choice([4096,(1<<63)-1,MASK,a[5]])
        a[6]=rng.choice([0x8000,0x6000,0xc000,0x2000,a[6]]);a[7]=rng.randrange(4);a[8]=rng.choice([0,4,32,36]);a[11]=rng.randrange(2);a[12]=rng.randrange(4);a[13]=rng.randrange(32);a[14]=rng.choice([0,5,MASK]);a[15]=rng.randrange(2);a[16]=rng.choice([0,2,a[16]]);a[18]=rng.randrange(2);a[19]=rng.randrange(2)
        check_plan(tuple(a))
    malformed=0
    for inp,outp,align in itertools.product([0,1,159,160,161,MASK],[0,1,39,40,41,MASK],range(8)):
        if inp==160 and outp==40:continue
        status,raw=plan_call(f,base,align,inp,outp);assert status==EINVAL and raw==bytes([0x66])*40;malformed+=1
    for length,align in itertools.product([0,1,7,9,MASK],range(8)):
        assert seal_call(f,10,24,1,1,align,length)==(EINVAL,bytes([0x66])*8);malformed+=1
    # Link native file plan to exact original native calc_vm_* provider, then
    # feed successful proposals through prior actual pgprot and PTE helpers.
    pm=mod(ROOT/"tests/test_linux_x86_pgprot_v1_native.py","file_prior_pgprot")
    tm=mod(ROOT/"tests/test_linux_x86_pte_modify_v1_native.py","file_prior_pte")
    pm.locked_sources();tm.verify_lock()
    pgo=out/"pgprot.o";pgo.write_bytes(run([compiler],input=pm.HIA.read_bytes(),env={"PATH":""}));assert sha(pgo.read_bytes())=="66e37f5237a2cd2b58368b15e79b564be9502cf7bb8e2453fa5c610bf05dff81"
    tgo=out/"pte.o";tgo.write_bytes(run([compiler],input=tm.HIA.read_bytes(),env={"PATH":""}));assert sha(tgo.read_bytes())=="a1f0cb08d71b5f3c51f164609d6624b837c3c6bbcf08f6cabc94e8aa902bf120"
    pgl=out/"pgprot.so";tpl=out/"pte.so";run(["ld","-shared","-z","noexecstack","--no-undefined","-o",pgl,pgo]);run(["ld","-shared","-z","noexecstack","--no-undefined","-o",tpl,tgo])
    _,pi,_,get=pm.bind_native(pgl);_,tf=tm.bind(tpl)
    status,raw=pm.native_map_init(pi,0);assert status==0;table=struct.unpack("<16Q",raw)
    pcode,_=pm.original_source(1,1);pcfile=out/"prior-pgprot-original.c";pcfile.write_text(pcode);pcl=out/"prior-pgprot-original.so";run(["gcc","-O2","-shared","-fPIC","-o",pcl,pcfile])
    po=C.CDLL(str(pcl));at=C.c_uint64*16;po.oracle_map_init.argtypes=[C.POINTER(C.c_uint64)];po.oracle_map_init.restype=None;po.oracle_get.argtypes=[C.POINTER(C.c_uint64)]+[C.c_uint64]*3;po.oracle_get.restype=C.c_uint64;ct=at();po.oracle_map_init(ct);assert tuple(ct)==table
    tcode,_=tm.original_source(3);tcfile=out/"prior-pte-original.c";tcfile.write_text(tcode);tcl=out/"prior-pte-original.so";run(["gcc","-O2","-shared","-fPIC","-o",tcl,tcfile])
    to=C.CDLL(str(tcl));to.oracle_construct.argtypes=[C.c_uint64]*5;to.oracle_construct.restype=C.c_uint64;to.oracle_extract.argtypes=[C.c_uint64]*3;to.oracle_extract.restype=C.c_uint64
    composed=0;rejected=0;phys=(1<<52)-1;pfn=0x12345
    for kind,prot,fmode,seals,noexec in itertools.product([1,2,3],range(8),range(4),[0,24],range(2)):
        a=base.copy();a[2]=prot;a[3]=kind;a[7]=fmode;a[17]=seals;a[11]=noexec
        status,plan=check_plan(tuple(a))
        if status:rejected+=1;continue
        flags=plan[2]
        status,raw=pm.native_get(get,table,flags,0,MASK,1,1,composed%8);assert status==0
        protection=struct.unpack("<Q",raw)[0];assert po.oracle_get(ct,flags,0,MASK)==protection
        entry=tm.cons_call(tf,0,pfn,protection,MASK,phys);assert entry==to.oracle_construct(0,pfn,protection,MASK,phys)
        assert tm.ext_call(tf,0,entry,phys)==pfn==to.oracle_extract(0,entry,phys)
        composed+=1
    mutants=[
      ("legacy_strip","bit.and(s2_flags,legacy)","bit.or(s2_flags,legacy)",{3:1|0x80000}),
      ("shared_validate_sync","compare.eq(sync_bits,sync_bit)","compare.ne(sync_bits,sync_bit)",{3:3|0x80000,8:0}),
      ("swapfile_order","bool.and(swap_on,host_swap)","bool.or(swap_on,host_swap)",{3:1,2:3,7:3,10:0}),
      ("append_gate","bool.and(append_only,a_writable)","bool.or(append_only,a_writable)",{3:1,2:1,7:3,9:0}),
      ("noexec_personality","bool.and(read_implies,path_exec)","bool.or(read_implies,path_exec)",{3:2,2:1,11:1,15:1}),
      ("readonly_shared_clear",'clear_mask:u64 = const() {"value":18446744073709551575}','clear_mask:u64 = const() {"value":18446744073709551583}',{3:1,2:1,7:1}),
      ("dual_mmap_hooks","compare.eq(bits,mmap)","compare.ge(bits,mmap)",{3:2,12:3}),
      ("write_seal_readonly","bool.and(active,writable)","bool.or(active,writable)",{3:1,2:1,7:3,17:24}),
      ("hugetlb_noreserve","bool.or(policy_allows,hugetlb)","bool.and(policy_allows,hugetlb)",{3:2|0x4000,16:2,19:1}),
      ("file_size_precedes_flags","compare.gt(len,maxsize)","compare.lt(len,maxsize)",{3:3|0x80000,5:MASK})
    ]
    negatives=[]
    for name,old,new,updates in mutants:
        text=source.decode();assert text.count(old)==1,name;_,ml=compile_native(compiler,text.replace(old,new).encode(),out,"mutant-"+name,provider);_,mf=bind(ml)
        a=base.copy()
        for i,v in updates.items():a[i]=v
        status,wanted=file_plan(a,vm);expected=bytes([0x66])*40 if wanted is None else struct.pack("<5Q",*wanted)
        assert plan_call(mf,a,0)!=(status,expected),name;negatives.append(name)
    receipt={"schema":"heptakernel.native-linux-x86-file-mmap-v1-test","status":"PASS","source_commit":lock["commit"],"source_lock_sha256":sha(LOCK.read_bytes()),"hia_sha256":sha(source),"compiler_sha256":COMPILER,"native_object_sha256":sha(obj.read_bytes()),"native_object_bytes":obj.stat().st_size,"cold_objects_identical":True,"native_exports":EXPORTS,"exact_imports":IMPORTS,"object_relocations":2,"relocation_type":"R_X86_64_PLT32 -4","linked_undefined_global_symbols":0,"linked_shared_library_needed":0,"prior_vma_provider_sha256":sha(provider.read_bytes()),"prior_pgprot_sha256":sha(pgo.read_bytes()),"prior_pte_sha256":sha(tgo.read_bytes()),"exact_fragment_sha256":fragment_digests,"exact_helper_sha256_by_config":helper_digests,"original_translation_sha256_by_config":source_digests,"original_oracle_variants":32,"case_counts":counts,"plan_status_counts":err,"malformed_unchanged":malformed,"alignments":list(range(8)),"actual_native_accepted_file_vma_pgprot_pte_chains":composed,"rejected_chains_no_template_continuation":rejected,"executed_negative_controls":negatives,"comparison_digest":digest.hexdigest(),"scope":"x86_64 sampled file/inode/fop/seals/pgoff and original ordered file-backed mmap flag-policy fragment, 16 PKEY/THP/SWAP/MEMFD compile profiles, live VFS file/locking/security/ownership/mmap_region/COW/TLB and allocator/warning effects outside scope"}
    (out/"receipt.json").write_text(json.dumps(receipt,indent=2,sort_keys=True)+"\n");print(json.dumps(receipt,sort_keys=True))
if __name__=="__main__":main()
