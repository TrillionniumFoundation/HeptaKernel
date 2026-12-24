#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Anonymous ELF UAPI macro operands; no ELF data, file parsing or relocation execution."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import random
import re
import struct
import shutil
import subprocess as S
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
from author_linux_elf_macro_values_v1 import author,EXPORTS,PROFILES

ERROR=2**64-22
NAMES=("ELF_ST_BIND","ELF_ST_TYPE","ELF32_ST_BIND","ELF32_ST_TYPE",
       "ELF64_ST_BIND","ELF64_ST_TYPE","ELF32_R_SYM","ELF32_R_TYPE",
       "ELF64_R_SYM","ELF64_R_TYPE")


def ident(b):
    return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),
            "git_blob_sha1":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}


def run(*cmd,**kw):
    return S.run([str(x) for x in cmd],check=True,capture_output=True,**kw).stdout


def macros(header):
    out=[]
    for name in NAMES:
        rows=re.findall(rb"^#define[ \t]+"+name.encode()+rb"\([^\n]*$",header,re.M)
        assert len(rows)==1,name
        out.append(rows[0])
    absent=("ELF_ST_INFO","ELF32_ST_INFO","ELF64_ST_INFO","ELF_R_INFO","ELF32_R_INFO","ELF64_R_INFO")
    assert not any(re.search(rb"^#define[ \t]+"+n.encode()+rb"\b",header,re.M) for n in absent)
    return b"\n".join(out)+b"\n"


def model(name,x):
    if name=="st":
        return divmod(x,16)
    if name=="r32":
        return divmod(x,256)
    if name=="r64":
        return divmod(x,2**32)
    raise ValueError(name)


def pack(name,x):
    a,b=model(name,x)
    return bytes((a,b)) if name=="st" else struct.pack("<II",a,b)


def records():
    rng=random.Random(0xE1F3264)
    rows={"st":list(range(256))}
    for name,bits,k in (("r32",32,8),("r64",64,32)):
        hi=bits-k
        upper=(0,1,2,2**(hi-1)-1,2**(hi-1),2**hi-2,2**hi-1)
        lower=(0,1,2,2**(k-1)-1,2**(k-1),2**k-2,2**k-1)
        vals=[p*2**k+q for p in upper for q in lower]
        vals += [1<<j for j in range(bits)]
        vals += [(2**bits-1)^(1<<j) for j in range(bits)]
        vals += [rng.getrandbits(bits) for _ in range(1024)]
        rows[name]=list(dict.fromkeys(vals))
    return rows


def native(d,compiler,source):
    d.mkdir(parents=True,exist_ok=True)
    obj=d/"fields.o";so=d/"fields.so"
    obj.write_bytes(run(compiler,input=source,env={"PATH":""}))
    assert not run("nm","-u",obj).strip()
    symbols=[row.split()[-1] for row in run("nm","--extern-only","--defined-only",obj).decode().splitlines()]
    assert sorted(symbols)==sorted(EXPORTS)
    run("ld","-shared","-Bsymbolic","-z","noexecstack","--no-undefined","-o",so,obj)
    lib=C.CDLL(str(so));func={}
    for (name,_,_),symbol in zip(PROFILES,EXPORTS):
        f=getattr(lib,symbol)
        f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t]
        f.restype=C.c_uint64
        func[name]=f
    return func,ident(obj.read_bytes()),ident(so.read_bytes())


def invoke(f,raw,n,il=None,ol=None):
    il=len(raw) if il is None else il;ol=n if ol is None else ol
    i=C.create_string_buffer(b"A"*13+raw+b"B"*16)
    o=C.create_string_buffer(b"\xA7"*(n+30))
    before=bytes(o);prior=bytes(i)
    rc=f(C.addressof(i)+13,il,C.addressof(o)+13,ol)
    assert bytes(i)==prior and bytes(o)[:13]==before[:13] and bytes(o)[13+n:]==before[13+n:]
    if rc:assert bytes(o)==before
    return rc,bytes(o)[13:13+n]


def c_program(defs,rows,arch,negative):
    s=defs.decode()+'''
typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned long long u64;
_Static_assert(sizeof(u8)==1&&sizeof(u32)==4&&sizeof(u64)==8,"operand widths");
'''
    s+="\n_Static_assert(sizeof(unsigned long)=="+("4" if arch=="i386" else "8")+',"ABI word");\n'
    for name,ty in (("st","u8"),("r32","u32"),("r64","u64")):
        s+=f"struct row_{name} {{ {ty} input; u32 first,second; }};\n"
        s+=f"static const struct row_{name} rows_{name}[]={{\n"
        for i,x in enumerate(rows[name]):
            a,b=model(name,x)
            if negative and name=="r64" and i==0:a^=1
            s+="{%dULL,%dU,%dU},\n"%(x,a,b)
        s+="};\n"
    s+='''
static int evaluate(void) {
 for (u32 j=0;j<sizeof(rows_st)/sizeof(rows_st[0]);j++) {
  u8 x=rows_st[j].input; u32 a=rows_st[j].first,b=rows_st[j].second;
  if (ELF_ST_BIND(x)!=a || ELF_ST_TYPE(x)!=b ||
      ELF32_ST_BIND(x)!=a || ELF32_ST_TYPE(x)!=b ||
      ELF64_ST_BIND(x)!=a || ELF64_ST_TYPE(x)!=b) return 2;
 }
 for (u32 j=0;j<sizeof(rows_r32)/sizeof(rows_r32[0]);j++) {
  u32 x=rows_r32[j].input;
  if (ELF32_R_SYM(x)!=rows_r32[j].first || ELF32_R_TYPE(x)!=rows_r32[j].second) return 2;
 }
 for (u32 j=0;j<sizeof(rows_r64)/sizeof(rows_r64[0]);j++) {
  u64 x=rows_r64[j].input;
  if (ELF64_R_SYM(x)!=rows_r64[j].first || ELF64_R_TYPE(x)!=rows_r64[j].second) return 2;
 }
 return 0;
}
'''
    if arch=="i386":
        s+='__attribute__((force_align_arg_pointer)) void _start(void){int r=evaluate();__asm__ volatile("int $0x80"::"a"(1),"b"(r):"memory");__builtin_unreachable();}\n'
    else:s+="int main(void){return evaluate();}\n"
    return s.encode()


def main():
    p=argparse.ArgumentParser()
    for name in ("header","build","compiler","qemu-i386"):p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args();d=a.build.resolve();d.mkdir(parents=True,exist_ok=True)
    lock=json.loads((ROOT/"compatibility/linux-elf-macro-values-v1-source-lock.json").read_bytes())
    h=a.header.read_bytes();assert ident(h)==lock["original_header"]
    defs=macros(h);assert ident(defs)==lock["exact_macro_lines"]
    src=(ROOT/"src/linux_elf_macro_values_v1.hepta").read_bytes()
    assert src==author().encode() and ident(src)==lock["source"]
    assert ident((ROOT/"tools/author_linux_elf_macro_values_v1.py").read_bytes())==lock["author"]
    assert ident(Path(__file__).read_bytes())==lock["test"]
    for tool,meta in lock["host_tools"].items():
        assert hashlib.sha256(Path(shutil.which(tool)).read_bytes()).hexdigest()==meta["sha256"]
        assert run(tool,"--version").decode().splitlines()[0]==meta["version"]
    compiler=a.compiler.resolve();qemu=a.qemu_i386.resolve()
    assert ident(compiler.read_bytes())["sha256"]==lock["compiler_sha256"]
    assert ident(qemu.read_bytes())["sha256"]==lock["qemu_sha256"]
    providers=[native(d/("cold_"+i),compiler,src) for i in ("a","b")]
    assert providers[0][1:]==providers[1][1:]
    rows=records();guards=0;transcript=hashlib.sha256()
    for name,ni,no in PROFILES:
        for x in rows[name]:
            raw=x.to_bytes(ni,"little");want=pack(name,x);transcript.update(want)
            for f,*_ in providers:assert invoke(f[name],raw,no)==(0,want)
        for f,*_ in providers:
            for il,ol in ((0,no),(ni-1,no),(ni+1,no),(ni,0),(ni,no-1),(ni,no+1)):
                assert invoke(f[name],bytes([255])*ni,no,il,ol)[0]==ERROR;guards+=1
    originals={}
    for arch in ("lp64","i386"):
        for opt,negative in (("O0",False),("O2",False),("O2",True)):
            label=arch+"_"+opt+("_negative" if negative else "")
            c=d/(label+".c");exe=d/label;c.write_bytes(c_program(defs,rows,arch,negative))
            extra=["-m32","-ffreestanding","-fno-builtin","-fno-pie","-fno-stack-protector","-nostdlib","-static","-Wl,-e,_start"] if arch=="i386" else ["-m64"]
            run("gcc","-"+opt,*extra,c,"-o",exe)
            hdr=run("readelf","-Wh",exe)
            assert (b"ELF32" in hdr and b"Intel 80386" in hdr if arch=="i386" else b"ELF64" in hdr and b"X86-64" in hdr) and b"little endian" in hdr
            rc=S.run([str(qemu),str(exe)] if arch=="i386" else [str(exe)]).returncode
            assert rc==(2 if negative else 0),(label,rc)
            originals[label]={"source":ident(c.read_bytes()),"binary":ident(exe.read_bytes()),"rc":rc}
    mutants={}
    for label,name,old,new,x in (
      ("wrong_st_shift","st",'shift:u64 = const() {"value":4}','shift:u64 = const() {"value":3}',0x80),
      ("wrong_st_mask","st",'nibble:u64 = const() {"value":15}','nibble:u64 = const() {"value":7}',0x08),
      ("wrong_r32_selector","r32","buffer.store(po,oi0,b1)","buffer.store(po,oi0,b0)",0x12345678),
      ("wrong_r64_selector","r64","buffer.store(po,oi0,b4)","buffer.store(po,oi0,b3)",0x123456789ABCDEF0)):
        mut=src.replace(old.encode(),new.encode(),1);assert mut!=src
        f,obj,_=native(d/label,compiler,mut)
        ni,no=next((i,o) for n,i,o in PROFILES if n==name)
        assert invoke(f[name],x.to_bytes(ni,"little"),no)!=(0,pack(name,x))
        mutants[label]=obj
    receipt={"status":"PASS","cases_each_provider":{k:len(v) for k,v in rows.items()},
             "guards":guards,"new_hia_exports":len(EXPORTS),"original_macros":list(NAMES),
             "aliases_not_duplicates":4,"originals":originals,"mutants":mutants,
             "object":providers[0][1],"provider":providers[0][2],
             "transcript_sha256":transcript.hexdigest(),
             "source_lock":ident((ROOT/"compatibility/linux-elf-macro-values-v1-source-lock.json").read_bytes()),
             "scope":"only anonymous fixed unsigned 8/32/64-bit operands; not object parse/load, relocation execution, kernel operation, or actual target HIA",
             "missing_original_pack_macros":"ST_INFO and R_INFO absent; no claimed or added original mappings"}
    (d/"receipt.json").write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:receipt[k] for k in ("cases_each_provider","guards","new_hia_exports")}))
if __name__=="__main__":main()
