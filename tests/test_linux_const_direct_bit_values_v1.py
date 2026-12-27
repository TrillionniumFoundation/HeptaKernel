#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Direct UAPI constant macros, using exact existing interval providers; zero new HIA."""
import argparse
import ctypes as C
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess as S

ROOT=Path(__file__).resolve().parents[1]
PIN=ROOT/"compatibility/linux-const-direct-bit-values-v1-source-lock.json"
EXPORTS=("native_linux_mask_interval_value_v1","native_linux_mask_interval128_value_v1")


def ident(b):
    return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),
            "git_blob_sha1":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}


def run(*cmd,**kw):return S.run([str(x) for x in cmd],capture_output=True,check=True,**kw).stdout


def guard(d):
    st=os.statvfs(d);sz=sum(p.stat().st_size for p in d.rglob("*") if p.is_file())
    assert st.f_bavail*st.f_frsize>=5.3*1024**3 and st.f_favail>=70000 and sz<=15*1024**2
    return sz


def native(d,compiler,srcs,l,reverse):
    d.mkdir()
    objs=[d/(name+".o") for name in ("interval","interval128")]
    for i in ((1,0) if reverse else (0,1)):
        objs[i].write_bytes(run(compiler,input=srcs[i],env={"PATH":""}))
        assert ident(objs[i].read_bytes())["sha256"]==l["providers"][i]["prior_object_sha256"]
        expected_undef="" if i==0 else EXPORTS[0]
        assert " ".join(run("nm","-u",objs[i]).decode().split()[1:])==expected_undef
    so=d/"provider.so";run("ld","-shared","-Bsymbolic","-z","noexecstack","--no-undefined","-o",so,*objs)
    assert not run("nm","-u",so).strip()
    observed=sorted(s.split()[-1] for s in run("nm","-D","--defined-only",so).decode().splitlines())
    assert observed==sorted(EXPORTS)
    lib=C.CDLL(str(so));fs=[]
    for name in EXPORTS:
        f=getattr(lib,name);f.argtypes=[C.c_uint64]*3;f.restype=C.c_uint64;fs.append(f)
    return fs,ident(so.read_bytes()),[ident(p.read_bytes()) for p in objs]


def original(arch,negative=False):
    bits=32 if arch=="i386" else 64
    pre=f'''#include "const.h"
typedef unsigned long long u64;
_Static_assert(sizeof(unsigned long)*8=={bits},"UL width");
_Static_assert(sizeof(unsigned long long)*8==64,"ULL width");
_Static_assert(__builtin_types_compatible_p(__typeof__(_BITUL(0)),unsigned long),"UL type");
_Static_assert(__builtin_types_compatible_p(__typeof__(_BITULL(0)),unsigned long long),"ULL type");
'''
    if arch=="lp64":
        pre+='''_Static_assert(__SIZEOF_INT128__==16,"int128 size");
_Static_assert(__builtin_types_compatible_p(__typeof__(_BIT128(0)),unsigned __int128),"int128 type");
'''
    else:pre+="#ifdef __SIZEOF_INT128__\n#error unexpectedly supports int128\n#endif\n"
    pre+="static int eval(void){\n"
    for name,w in (("_BITUL",bits),("_BITULL",64),*([("_BIT128",128)] if arch=="lp64" else [])):
        pre+="{ const u64 lo[]={"
        pre+=",".join(f"0x{((1<<i)&(2**64-1))^(1 if negative and name=='_BITULL' and i==0 else 0):016x}ULL" for i in range(w))
        pre+="};\n"
        if w==128:
            pre+="const u64 hi[]={"+",".join(f"0x{(1<<i)>>64:016x}ULL" for i in range(w))+"};\n"
            pre+=f"for(volatile unsigned i=0;i<{w};i++){{unsigned __int128 v={name}(i);if((u64)v!=lo[i]||(u64)(v>>64)!=hi[i])return 2;}}\n"
        else:pre+=f"for(volatile unsigned i=0;i<{w};i++)if((u64){name}(i)!=lo[i])return 2;\n"
        pre+="}\n"
    pre+="return 0;}\n"
    if arch=="i386":
        pre+='__attribute__((force_align_arg_pointer)) void _start(void){int r=eval();__asm__ volatile("int $0x80"::"a"(1),"b"(r):"memory");__builtin_unreachable();}\n'
    else:pre+="int main(void){return eval();}\n"
    return pre.encode()


def main():
    p=argparse.ArgumentParser()
    for n in ("header","interval","interval128","compiler","qemu-i386","build"):p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args();d=a.build.resolve();d.mkdir(parents=True,exist_ok=False);peak=guard(d)
    l=json.loads(PIN.read_bytes());header=a.header.read_bytes();assert ident(header)==l["header"]
    (d/"const.h").write_bytes(header)
    compiler=a.compiler.resolve();qemu=a.qemu_i386.resolve();srcs=[a.interval.read_bytes(),a.interval128.read_bytes()]
    for i,s in enumerate(srcs):assert ident(s)==l["providers"][i]["source"]
    assert hashlib.sha256(compiler.read_bytes()).hexdigest()==l["compiler_sha256"]
    assert hashlib.sha256(qemu.read_bytes()).hexdigest()==l["qemu_sha256"]
    for name,w in l["host_tools"].items():
        assert hashlib.sha256(Path(shutil.which(name)).read_bytes()).hexdigest()==w["sha256"]
        assert run(name,"--version").decode().splitlines()[0]==w["version"]
    ns=[native(d/n,compiler,srcs,l,rev) for n,rev in (("cold_a",False),("cold_b",True))]
    assert ns[0][1:]==ns[1][1:];peak=max(peak,guard(d))
    checks={};transcript=hashlib.sha256()
    for arch,width in (("lp64",64),("i386",32)):
        count=0
        for macro,w in (("_BITUL",width),("_BITULL",64),*([("_BIT128",128)] if arch=="lp64" else [])):
            for i in range(w):
                want=1<<i
                for fs,*_ in ns:
                    if w==128:assert fs[1](0,i,i)==want%(2**64) and fs[1](1,i,i)==want>>64
                    else:assert fs[0](w,i,i)==want
                transcript.update(macro.encode()+struct.pack("<IQQ",i,want%(2**64),want>>64));count+=1
        checks[arch]=count
    # Adapter has a separate checked domain; never call original C on invalid shifts.
    refusals=0
    for fs,*_ in ns:
        for w in (32,64):
            for i in (w,w+1,2**64-1):
                assert fs[0](w,i,i)==0;refusals+=1
        for i in (128,129,2**64-1):
            for half in (0,1):assert fs[1](half,i,i)==0;refusals+=1
    cresults={};compile_rejections={}
    for arch,width in (("lp64",64),("i386",32)):
        extra=["-m32","-ffreestanding","-fno-builtin","-fno-pie","-fno-stack-protector","-nostdlib","-static","-Wl,-e,_start"] if arch=="i386" else ["-m64"]
        for opt,negative in (("O0",False),("O2",False),("O2",True)):
            label=arch+"_"+opt+("_negative" if negative else "");c=d/(label+".c");exe=d/label
            c.write_bytes(original(arch,negative));run("gcc","-"+opt,*extra,c,"-o",exe)
            hdr=run("readelf","-Wh",exe);assert (b"ELF32" in hdr and b"Intel 80386" in hdr if arch=="i386" else b"ELF64" in hdr and b"X86-64" in hdr)
            rc=S.run([str(qemu),str(exe)] if arch=="i386" else [str(exe)]).returncode
            assert rc==(2 if negative else 0)
            cresults[label]={"source":ident(c.read_bytes()),"binary":ident(exe.read_bytes()),"rc":rc}
            peak=max(peak,guard(d))
        for macro,w in (("_BITUL",width),("_BITULL",64),*([("_BIT128",128)] if arch=="lp64" else [])):
            for idx in (-1,w):
                label=arch+macro+"_"+str(idx);c=d/(label+".c")
                c.write_text(f'#include "const.h"\n__typeof__({macro}(0)) f(void){{return {macro}({idx});}}\n')
                res=S.run(["gcc","-m"+str(width),"-c","-Werror=shift-count-overflow","-Werror=shift-count-negative",str(c),"-o",str(d/(label+".o"))],capture_output=True)
                assert res.returncode!=0 and b"shift count" in res.stderr.lower(),(label,res.stderr)
                compile_rejections[label]={"rc":res.returncode,"source":ident(c.read_bytes()),"diagnostic":"invalid constant shift rejected; no UB executed"}
    c=d/"i386_no_int128.c";c.write_text('#include "const.h"\n__typeof__(_BIT128(0)) f(void){return _BIT128(0);}\n')
    res=S.run(["gcc","-m32","-c",str(c),"-o",str(d/"i386_no_int128.o")],capture_output=True)
    assert res.returncode!=0 and b"__int128" in res.stderr
    compile_rejections["i386_no_int128"]={"rc":res.returncode,"source":ident(c.read_bytes()),"diagnostic":"compiler target lacks __int128; not an original numeric result"}
    peak=max(peak,guard(d))
    result={"status":"PASS_DIRECT_PUBLIC_CONST_MACRO_TYPES_AND_VALUES","new_hia_exports":0,
            "original_profile_rows":checks,"native_joint_objects":ns[0][2],"native_joint_provider":ns[0][1],
            "compile_order":["forward","reverse"],"originals":cresults,
            "actual_c_compile_rejections":compile_rejections,"adapter_invalid_value_refusals":refusals,
            "transcript_sha256":transcript.hexdigest(),"source_lock":ident(PIN.read_bytes()),
            "peak_build_bytes_before_receipt":peak,
            "scope":"supplied anonymous integer exponents only; actual direct raw C macros on valid domains; no actual address, system, device, or state; no new HIA source; no merge into prior173"}
    (d/"receipt.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps({"valid":checks,"adapter_invalid":refusals,"C_compile_rejections":len(compile_rejections),"peak":peak}))

if __name__=="__main__":main()
