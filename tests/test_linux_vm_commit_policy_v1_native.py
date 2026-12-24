#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original pinned C against two fresh native HIA compiler outputs, x86_64 snapshot ABI."""
from __future__ import annotations
import argparse, ctypes as C, hashlib, itertools, json, os, pathlib, random, re, shutil, struct, subprocess

ROOT = pathlib.Path(__file__).resolve().parents[1]
LOCK = ROOT / "compatibility/native-linux-vm-commit-policy-v1-source-lock.json"
HIA = ROOT / "src/linux_vm_commit_policy_v1.hepta"
FIX = ROOT / "tests/linux_reference/vm_commit_policy_locked"
MASK = (1 << 64) - 1
SIGN = 1 << 63
PAGE_SHIFT = 12
COMPILER_SHA = "f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
EXPORTS = ["native_linux_vm_commit_limit_v1", "native_linux_vm_enough_memory_v1"]

def sha(b): return hashlib.sha256(b).hexdigest()
def gitblob(b): return hashlib.sha1(b"blob " + str(len(b)).encode() + b"\0" + b).hexdigest()
def u(x): return x & MASK
def s(x): return x if x < SIGN else x - (1 << 64)
def int32(x):
    x &= 0xffffffff
    return x if x < 0x80000000 else x - (1 << 32)

def invoke(args, **kwargs):
    p = subprocess.run([str(x) for x in args], capture_output=True, **kwargs)
    if p.returncode: raise RuntimeError((pathlib.Path(str(args[0])).name,p.returncode,p.stderr.decode(errors="replace")[:2000]))
    return p.stdout

def extract(text, signature):
    start = text.index(signature)
    body = text.index("{", start)
    depth = 1
    end = body + 1
    while depth:
        ch = text[end]
        depth += (ch == "{") - (ch == "}")
        end += 1
    return text[start:end] + "\n"

def verify_original():
    lock = json.loads(LOCK.read_text())
    assert lock["commit"] == "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
    for item in lock["files"]:
        b = (ROOT/item["path"]).read_bytes()
        assert (len(b),sha(b),gitblob(b)) == (item["bytes"],item["sha256"],item["git_blob"]),item["origin_path"]
    util = (FIX/"mm/util.c").read_text()
    counter = (FIX/"include/linux/percpu_counter.h").read_text()
    mman = (FIX/"include/linux/mman.h").read_text()
    uapi = (FIX/"include/uapi/linux/mman.h").read_text()
    assert "static int sysctl_overcommit_ratio" in util
    assert "static unsigned long sysctl_overcommit_kbytes" in util
    assert "unsigned long sysctl_user_reserve_kbytes" in util
    assert "unsigned long sysctl_admin_reserve_kbytes" in util
    assert "extern long total_swap_pages;" in (FIX/"include/linux/swap.h").read_text()
    assert re.search(r"unsigned long\s+total_vm;",(FIX/"include/linux/mm_types.h").read_text())
    assert "unsigned long totalram_pages(void)" in (FIX/"include/linux/mm.h").read_text()
    assert "unsigned long hugetlb_total_pages(void)" in (FIX/"include/linux/hugetlb.h").read_text()
    assert "select HAVE_PAGE_SIZE_4KB" in (FIX/"arch/x86/Kconfig").read_text()
    assert re.search(r"default\s+12 if PAGE_SIZE_4KB",(FIX/"arch/Kconfig").read_text())
    assert re.search(r"#define PAGE_SHIFT\s+CONFIG_PAGE_SHIFT",(FIX/"include/vdso/page.h").read_text())
    defines = "\n".join(line for line in uapi.splitlines() if line.startswith("#define OVERCOMMIT_"))
    assert len(defines.splitlines()) == 3
    bodies = [
        extract(counter,"static inline s64 percpu_counter_read_positive("),
        extract(mman,"static inline void vm_acct_memory("),
        extract(mman,"static inline void vm_unacct_memory("),
        extract(util,"unsigned long vm_commit_limit(void)"),
        extract(util,"int __vm_enough_memory("),
    ]
    return defines,bodies,lock

def original_source(defines,bodies):
    # All five original bodies are byte-for-byte extractions. Only sampled
    # external services and original C type/config environment are shimmed.
    return r"""
#include <stdint.h>
#include <stddef.h>
#include <limits.h>
#include <stdlib.h>
_Static_assert(sizeof(unsigned long)==8 && sizeof(long)==8 && sizeof(int)==4,
               "x86_64 LP64 source model required");
typedef int64_t s64;
#define PAGE_SHIFT 12
#define ENOMEM 12
#define READ_ONCE(x) (x)
#define min_t(type,a,b) ({ type _a=(a),_b=(b); _a<_b?_a:_b; })
""" + defines + r"""
static int sysctl_overcommit_memory,sysctl_overcommit_ratio;
static unsigned long sysctl_overcommit_kbytes,sysctl_admin_reserve_kbytes,sysctl_user_reserve_kbytes;
static unsigned long ram_pages,huge_pages;
static long total_swap_pages;
static unsigned long totalram_pages(void) {return ram_pages;}
static unsigned long hugetlb_total_pages(void) {return huge_pages;}
struct mm_struct { unsigned long total_vm; };
struct percpu_counter {s64 count;};
static struct percpu_counter vm_committed_as;
static int vm_committed_as_batch;
static uint64_t *receipt;
static unsigned phase;
static struct {int pid;char comm[16];} current_stub;
#define current (&current_stub)
static void percpu_counter_add_batch(struct percpu_counter *counter,long pages,int batch) {
    if (counter!=&vm_committed_as) abort();
    if (phase==0) {receipt[0]=(uint64_t)pages;phase=1;}
    else if (phase==2) {receipt[1]=(uint64_t)pages;phase=3;}
    else abort();
}
#define pr_warn_ratelimited(fmt,fun,pid,comm,bytes) do { \
    if (phase!=1) abort(); receipt[2]=1; receipt[3]=(uint64_t)(bytes);phase=2; \
} while(0)
""" + "\n".join(bodies) + r"""
uint64_t oracle_limit(uint64_t ram,uint64_t huge,uint64_t swap,uint64_t raw_ratio,uint64_t kbytes) {
    ram_pages=ram; huge_pages=huge; total_swap_pages=(long)swap;
    sysctl_overcommit_ratio=(int)(uint32_t)raw_ratio;sysctl_overcommit_kbytes=kbytes;
    return vm_commit_limit();
}
uint64_t oracle_policy(const uint64_t *input,uint64_t *output) {
    ram_pages=input[4];huge_pages=input[5];total_swap_pages=(long)input[6];
    sysctl_overcommit_memory=(int)(uint32_t)input[1];
    sysctl_overcommit_ratio=(int)(uint32_t)input[7];sysctl_overcommit_kbytes=input[8];
    sysctl_admin_reserve_kbytes=input[9];sysctl_user_reserve_kbytes=input[10];
    struct mm_struct mm={ .total_vm=input[11] };
    vm_committed_as.count=(s64)input[12]; receipt=output;
    for (unsigned i=0;i<4;i++) output[i]=0;
    phase=0;
    int status=__vm_enough_memory(input[3]?&mm:NULL,(long)input[0],(int)(uint32_t)input[2]);
    if (phase!=(status==0?1:3)) abort();
    return (uint64_t)(long)status;
}
"""

def limit_reference(ram,huge,swap,raw_ratio,kbytes):
    if kbytes: allowed=kbytes>>2
    else: allowed=u(u(ram-huge)*int32(raw_ratio))//100
    return u(allowed+swap)

def policy_reference(a):
    pages,mode,cap,mm,ram,huge,swap,ratio,kbytes,admin,user,total_vm,count=a
    mode=int32(mode);cap=int32(cap)
    if mode==1: accept=True
    elif mode==0: accept=pages<=u(ram+swap)
    else:
        allowed=limit_reference(ram,huge,swap,ratio,kbytes)
        if not cap: allowed=u(allowed-(admin>>2))
        if mm: allowed=u(allowed-min(total_vm//32,user>>2))
        accept=max(0,s(count)) < s(allowed)
    return (0,(pages,0,0,0)) if accept else (u(-12),(pages,u(-pages),1,u(pages<<PAGE_SHIFT)))

def guarded(payload, alignment, byte):
    prefix=bytes([byte])*(32+alignment)
    suffix=bytes([byte ^ 0xff])*32
    owner=C.create_string_buffer(prefix+payload+suffix,len(prefix)+len(payload)+len(suffix))
    addr=C.addressof(owner)+len(prefix)
    assert addr % 8 == alignment
    return owner,addr,prefix,suffix

def native_call(fn,a,alignment,output_len=32,input_len=104):
    raw=struct.pack("<13Q",*a)
    inp,pin,left,right=guarded(raw,alignment,0xa5)
    out,pout,oleft,oright=guarded(bytes([0x66])*32,(alignment+3)%8,0x53)
    status=fn(pin,input_len,pout,output_len)
    assert bytes(inp)==left+raw+right
    observed=bytes(out)
    assert observed.startswith(oleft) and observed.endswith(oright)
    result=observed[len(oleft):-len(oright)]
    return status,result

def vectors():
    values=[0,1,2,3,4,31,32,33,99,100,101,0xffffffff,0x80000000,0x100000000,SIGN-1,SIGN,SIGN+1,MASK-1,MASK]
    limits=[]
    for v in values:
        limits.extend([(v,0,0,50,0),(v,v,0,100,0),(0,v,0,100,0),(v,0,MASK,0,0),(v,0,v,0x80000000,0),(v,0,v,0xffffffff,0),(v,0,v,50,v)])
    rng=random.Random(0xC04D17)
    for _ in range(4096):
        limits.append((rng.getrandbits(64),rng.getrandbits(64),rng.getrandbits(64),rng.choice(values+[rng.getrandbits(64)]),rng.choice([0,0,rng.getrandbits(64)])))
    rows=[]
    base=[1,2,0,1,1024,0,128,100,0,8,16,128,1143]
    for index in range(13):
        for v in values:
            a=base.copy();a[index]=v;rows.append(tuple(a))
    for mode,cap,mm,count in itertools.product([0,1,2,3,0x100000001,0xffffffff],[0,1,0x100000000,0xffffffff],[0,1,MASK],values):
        a=base.copy();a[1]=mode;a[2]=cap;a[3]=mm;a[12]=count;rows.append(tuple(a))
    # Exact strict boundary after both reserves and GUESS equality/one-past.
    for mode in [0,2]:
        for offset in [-2,-1,0,1,2]:
            a=base.copy();a[1]=mode;a[0]=u(1152+offset);a[12]=u(1146+offset);rows.append(tuple(a))
    for _ in range(8192):
        a=[rng.getrandbits(64) for _ in range(13)]
        a[0]=rng.choice([rng.randrange(1<<51),a[0]])
        a[1]=rng.choice([0,1,2,3,0x100000000,0x100000001,0xffffffff,a[1]])
        a[2]=rng.choice([0,1,0x100000000,a[2]])
        a[3]=rng.choice([0,1,a[3]])
        a[8]=rng.choice([0,0,a[8]])
        rows.append(tuple(a))
    return limits,rows

def main():
    parser=argparse.ArgumentParser();parser.add_argument("--compiler",type=pathlib.Path,required=True);parser.add_argument("--output",type=pathlib.Path,required=True);args=parser.parse_args()
    assert os.uname().machine == "x86_64"
    out=args.output.resolve();out.mkdir(parents=True,exist_ok=True)
    compiler=args.compiler.resolve();assert sha(compiler.read_bytes())==COMPILER_SHA
    defines,bodies,lock=verify_original()
    oracle=original_source(defines,bodies)
    (out/"oracle.c").write_text(oracle)
    objects=[]
    for label in ["cold-a","cold-b"]:
        b=invoke([compiler],input=HIA.read_bytes(),env={"PATH":""})
        assert b.startswith(b"\x7fELF");(out/(label+".o")).write_bytes(b);objects.append(b)
    assert objects[0]==objects[1]
    obj=out/"cold-a.o"
    headers=invoke(["readelf","-Wh",obj]).decode()
    assert "REL (Relocatable file)" in headers and "Advanced Micro Devices X86-64" in headers
    symbols=invoke(["readelf","-Ws",obj]).decode().splitlines()
    globals_seen=[x.split()[-1] for x in symbols if " GLOBAL " in x and " FUNC " in x]
    assert sorted(globals_seen)==sorted(EXPORTS)
    assert not any(" UND " in x and " GLOBAL " in x for x in symbols)
    assert "There are no relocations" in invoke(["readelf","-Wr",obj]).decode()
    lib=out/"vm-native.so";invoke(["ld","-shared","-z","noexecstack","--no-undefined","-o",lib,obj])
    assert "(NEEDED)" not in invoke(["readelf","-Wd",lib]).decode()
    native=C.CDLL(str(lib));native_limit=native.native_linux_vm_commit_limit_v1;native_limit.argtypes=[C.c_uint64]*5;native_limit.restype=C.c_uint64
    native_policy=native.native_linux_vm_enough_memory_v1;native_policy.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];native_policy.restype=C.c_uint64
    oracles=[]
    for opt in ["-O0","-O2"]:
        c_lib=out/("oracle"+opt+".so")
        invoke(["gcc",opt,"-shared","-fPIC","-fwrapv","-fno-strict-overflow","-o",c_lib,out/"oracle.c"])
        c=C.CDLL(str(c_lib));c.oracle_limit.argtypes=[C.c_uint64]*5;c.oracle_limit.restype=C.c_uint64
        c.oracle_policy.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];c.oracle_policy.restype=C.c_uint64
        oracles.append(c)
    limits,rows=vectors();digest=hashlib.sha256();rejects=0
    for a in limits:
        wanted=limit_reference(*a);observed=native_limit(*a)
        assert observed==wanted==oracles[0].oracle_limit(*a)==oracles[1].oracle_limit(*a),(a,wanted,observed)
        digest.update(struct.pack("<6Q",*a,observed))
    for i,a in enumerate(rows):
        wanted,trace=policy_reference(a);observed,raw=native_call(native_policy,a,i%8)
        assert (observed,struct.unpack("<4Q",raw))==(wanted,trace),(a,wanted,trace,observed,raw.hex())
        for c in oracles:
            ins=(C.c_uint64*13)(*a);outs=(C.c_uint64*4)()
            assert (c.oracle_policy(ins,outs),tuple(outs))==(wanted,trace),(a,wanted,trace,tuple(outs))
        rejects+=observed==u(-12);digest.update(struct.pack("<18Q",*a,observed,*trace))
    shape_refusals=0
    for a in list(itertools.product([0,1,103,104,105,MASK],[0,1,31,32,33,MASK])):
        if a==(104,32):continue
        for alignment in range(8):
            observed,raw=native_call(native_policy,rows[0],alignment,a[1],a[0])
            assert observed==u(-22) and raw==bytes([0x66])*32
            shape_refusals+=1
    # Independent executable mutants must be rejected by the exact same
    # original formulas, not merely by a source identity check.
    negative_controls=[]
    base=[1,2,0,1,1024,0,128,100,0,8,16,128,1146]
    mutants=[
        ("strict_equality", "compare.lt(ordered_count,ordered_allowed)", "compare.le(ordered_count,ordered_allowed)", tuple(base)),
        ("guess_equality", "compare.gt(guess_pages,guess_limit)", "compare.ge(guess_pages,guess_limit)", tuple([1152,0]+base[2:])),
        ("root_reserve", "compare.eq(cap,cap_zero)", "compare.ne(cap,cap_zero)", tuple(base)),
        ("user_reserve", "compare.ne(mm_token,mm_zero)", "compare.eq(mm_token,mm_zero)", tuple(base)),
    ]
    for name,old,new,a in mutants:
        source=HIA.read_text();assert source.count(old)==1
        mutated=source.replace(old,new)
        obj=out/("mutant-"+name+".o");obj.write_bytes(invoke([compiler],input=mutated.encode(),env={"PATH":""}))
        mlib=out/("mutant-"+name+".so")
        invoke(["ld","-shared","-z","noexecstack","--no-undefined","-o",mlib,obj])
        ml=C.CDLL(str(mlib));fn=ml.native_linux_vm_enough_memory_v1
        fn.argtypes=native_policy.argtypes;fn.restype=native_policy.restype
        observed,raw=native_call(fn,a,0)
        expected=policy_reference(a)
        assert (observed,struct.unpack("<4Q",raw))!=expected,name
        negative_controls.append(name)
    source=HIA.read_text();assert source.count("int.add.wrap(abs_pages,abs_swap)")==1
    mutated=source.replace("int.add.wrap(abs_pages,abs_swap)","int.sub.wrap(abs_pages,abs_swap)")
    obj=out/"mutant-absolute-swap.o";obj.write_bytes(invoke([compiler],input=mutated.encode(),env={"PATH":""}))
    mlib=out/"mutant-absolute-swap.so";invoke(["ld","-shared","-z","noexecstack","--no-undefined","-o",mlib,obj])
    ml=C.CDLL(str(mlib));fn=ml.native_linux_vm_commit_limit_v1;fn.argtypes=native_limit.argtypes;fn.restype=native_limit.restype
    absolute_args=(0,0,1,0,8);assert fn(*absolute_args)!=limit_reference(*absolute_args)
    negative_controls.append("absolute_swap")
    receipt={"schema":"heptakernel.vm-commit-policy-native-test.v1","status":"PASS","compiler_sha256":COMPILER_SHA,
      "source_commit":lock["commit"],"source_lock_sha256":sha(LOCK.read_bytes()),"hia_source_sha256":sha(HIA.read_bytes()),
      "original_function_body_sha256":[sha(x.encode()) for x in bodies],"original_extract_fixture_sha256":sha(oracle.encode()),
      "native_object_sha256":sha(objects[0]),"native_object_bytes":len(objects[0]),"cold_objects_identical":True,
      "native_exports":EXPORTS,"undefined_global_symbols":0,"object_relocations":0,"shared_library_needed":0,
      "limit_cases":len(limits),"policy_cases":len(rows),"policy_accepts":len(rows)-rejects,"policy_rejects":rejects,
      "shape_rejections_unchanged":shape_refusals,"executed_negative_controls":negative_controls,"alignment_residues":list(range(8)),"comparison_digest":digest.hexdigest(),
      "oracle_profiles":["exact sliced Linux bodies at GCC -O0","exact sliced Linux bodies at GCC -O2","independent integer Python reference"],
      "scope":"x86_64 LP64, PAGE_SHIFT=12, bounded sampled post-account counter and pure accounting/warning plan; no active kernel accounting, mm lifetime, real percpu, locking, scheduling or whole-Linux acceptance"}
    (out/"receipt.json").write_text(json.dumps(receipt,indent=2,sort_keys=True)+"\n")
    print(json.dumps(receipt,sort_keys=True))

if __name__=="__main__":main()
