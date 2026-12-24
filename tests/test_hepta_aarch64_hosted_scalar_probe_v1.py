#!/usr/bin/env python3
"""Public hosted direct A64 scalar object probe; target execution remains HOLD."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import re
import subprocess as S
import sys

ROOT=Path(__file__).resolve().parents[1]
LOCK=ROOT/"compatibility/hepta-aarch64-backend-audit-v1-source-lock.json"
TARGET="aarch64-unknown-linux-gnu"


def ident(b):
    return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),
            "git_blob_sha1":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}


def checked_upstream(root):
    l=json.loads(LOCK.read_bytes())
    for row in l["main_source_files"]:
        i=ident((root/row["path"]).read_bytes())
        assert i["git_blob_sha1"]==row["sha"] and i["bytes"]==row["bytes"]
    return l


def core_document():
    p=lambda name:{"name":name,"type":"u64"}
    op=lambda name,args,out,**attrs:{"op":name,"args":args,"out":[p(out)],"attrs":attrs}
    return {"schema":"hepta.hia.program.v1","module":"anonymous_scalar_a64_probe","functions":[
        {"name":"anonymous_scalar","params":[p("a"),p("b")],"returns":["u64"],"effects":[],
         "entry":"entry","blocks":[{"id":"entry","params":[p("a"),p("b")],
          "ops":[op("int.add.wrap",["a","b"],"s"),op("const",[],"k",value=3),
                 op("int.mul.wrap",["s","k"],"answer")],
          "term":{"op":"ret","values":["answer"]}}]}],"exports":["anonymous_scalar"]}


def producer(root,out):
    # Fresh hosted producer with explicit deny of other backends and external
    # subprocesses. Public Core API and verifier sources are not modified.
    import builtins
    checked_upstream(root)
    sys.path.insert(0,str(root));original=builtins.__import__
    def limited(name,*args,**kw):
        if any(part in name for part in ("llvm","hia_program_native","hia_machine_x64")):
            raise AssertionError("unselected producer import")
        return original(name,*args,**kw)
    builtins.__import__=limited
    def no_process(*args,**kw):raise AssertionError("external object producer launched")
    S.Popen=no_process;os.system=no_process
    from hepta.hia_core_api import build_core
    raw=(json.dumps(core_document(),sort_keys=True,indent=2)+"\n").encode()
    (out/"core.json").write_bytes(raw)
    o=out/"core.o"
    r=build_core(raw,str(o),backend="aarch64-direct",target=TARGET)
    assert r["target"]==TARGET and r["profile"]=="hepta.hia.program.direct-linux-aarch64-main-reference.v1"
    assert r["kind"]=="object" and r["exports"]==["anonymous_scalar"]
    assert r["artifact_sha256"]==r["object_sha256"]==ident(o.read_bytes())["sha256"]
    assert all(hashlib.sha256((root/"hepta"/n).read_bytes()).hexdigest()==v
               for n,v in r["source_identity"].items())
    assert not any("llvm" in n for n in sys.modules)
    negatives={}
    for label,opts,reason in (
        ("wrong_target",{"target":"x86_64-unknown-linux-gnu"},"requires target"),
        ("wrong_kind",{"target":TARGET,"kind":"shared"},"object emission"),
        ("wrong_linker",{"target":TARGET,"linker":"ld"},"object emission")):
        dst=out/(label+".o")
        try:build_core(raw,str(dst),backend="aarch64-direct",**opts)
        except ValueError as e:assert reason in str(e) and not dst.exists();negatives[label]=str(e)
        else:raise AssertionError(label)
    r.pop("output")
    (out/"producer.json").write_text(json.dumps({"receipt":r,"selection_refusals":negatives},
                                                 sort_keys=True,indent=2)+"\n")


def run(*args,env=None):
    return S.run([str(a) for a in args],check=True,capture_output=True,env=env).stdout


def require_a64(path,typ):
    hdr=run("readelf","-Wh",path)
    assert b"ELF64" in hdr and b"AArch64" in hdr and b"little endian" in hdr and typ.encode() in hdr


def c_source():
    mask=2**64-1
    e=(0,1,2,3,2**32-1,2**32,2**63-1,2**63,mask-1,mask)
    rng=random.Random(0xA64)
    rows=[(x,y) for x in e for y in e]+[(rng.getrandbits(64),rng.getrandbits(64)) for _ in range(64)]
    s='''typedef unsigned long long U;
_Static_assert(sizeof(U)==8,"u64");
static U reference(U a,U b){return (a+b)*3ULL;}
struct row {U a,b,want;};
static const struct row rows[]={
'''
    s+="".join("{%dULL,%dULL,%dULL},\n"%(a,b,((a+b)*3)&mask) for a,b in rows)
    s+='''};
#ifdef TARGET_LINK
extern U anonymous_scalar(U,U);
#endif
static int evaluate(void){
 for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){
  if(reference(rows[i].a,rows[i].b)!=rows[i].want)return 2;
#ifdef TARGET_LINK
  if(anonymous_scalar(rows[i].a,rows[i].b)!=rows[i].want)return 3;
#endif
 }
 return 0;
}
#ifdef TARGET_LINK
static __attribute__((noreturn)) void fixture_exit(unsigned rc){
 register U x0 __asm__("x0")=rc;
 register U x8 __asm__("x8")=93;
 __asm__ volatile("svc 0"::"r"(x0),"r"(x8):"memory");
 __builtin_unreachable();
}
__attribute__((noreturn)) void abort(void){fixture_exit(77);}
__attribute__((noreturn)) void _start(void){fixture_exit(evaluate());}
#else
int main(void){return evaluate();}
#endif
'''
    return s.encode(),len(rows)


def guard(d):
    st=os.statvfs(d);sz=sum(p.stat().st_size for p in d.rglob("*") if p.is_file())
    assert st.f_bavail*st.f_frsize>=5.3*1024**3 and st.f_favail>=70000 and sz<=15*1024**2
    return sz


def main():
    p=argparse.ArgumentParser()
    p.add_argument("--upstream",type=Path,required=True)
    p.add_argument("--build",type=Path,required=True)
    p.add_argument("--cross-root",type=Path)
    p.add_argument("--producer-child",action="store_true")
    a=p.parse_args();d=a.build.resolve();root=a.upstream.resolve()
    if a.producer_child:
        producer(root,d)
        return
    d.mkdir();peak=guard(d);checked_upstream(root)
    for name in ("cold_a","cold_b"):
        out=d/name;out.mkdir()
        run(sys.executable,"-B",Path(__file__).resolve(),"--upstream",root,"--build",out,"--producer-child",
            env={"PATH":"/usr/bin:/bin","PYTHONHASHSEED":"0","PYTHONDONTWRITEBYTECODE":"1"})
        require_a64(out/"core.o","REL (Relocatable file)")
        assert run("nm","-g",out/"core.o").decode().splitlines()==["                 U abort","00000000000000b4 T anonymous_scalar"]
        peak=max(peak,guard(d))
    for n in ("core.o","core.json","producer.json"):
        assert (d/"cold_a"/n).read_bytes()==(d/"cold_b"/n).read_bytes()
    producer_receipt=json.loads((d/"cold_a/producer.json").read_bytes())
    c,count=c_source();cfile=d/"reference.c";cfile.write_bytes(c)
    cc=a.cross_root.resolve();gcc=cc/"usr/bin/aarch64-linux-gnu-gcc"
    ld=cc/"usr/bin/aarch64-linux-gnu-ld"
    env=dict(os.environ,LD_LIBRARY_PATH=str(cc/"usr/lib/x86_64-linux-gnu"),
             PATH=str(cc/"usr/bin")+":/usr/bin:/bin")
    profiles={}
    for opt in ("O0","O2"):
        host=d/("host_"+opt)
        run("gcc","-"+opt,cfile,"-o",host)
        assert S.run([str(host)]).returncode==0
        target_obj=d/("caller_"+opt+".o")
        run(gcc,"-"+opt,"-DTARGET_LINK","-ffreestanding","-fno-builtin","-fno-stack-protector",
            "-fno-pie","-c",cfile,"-o",target_obj,env=env)
        require_a64(target_obj,"REL (Relocatable file)")
        linked=d/("target_"+opt)
        run(ld,"-static","-e","_start","-o",linked,target_obj,d/"cold_a/core.o",env=env)
        require_a64(linked,"EXEC (Executable file)")
        assert not run("nm","-u",linked).strip()
        profiles[opt]={"actual_host_C_value_model_rows":count,"actual_host_C_rc":0,
                       "aarch64_c_caller":ident(target_obj.read_bytes()),
                       "aarch64_linked_unexecuted":ident(linked.read_bytes()),
                       "target_execution":"HOLD"}
        peak=max(peak,guard(d))
    result={"status":"PASS_HOSTED_A64_OBJECT_AND_TARGET_LINK_ONLY","source_lock":ident(LOCK.read_bytes()),
            "actual_public_core_api":True,"hosted_producer":producer_receipt,
            "actual_two_cold_produced_identical":True,
            "aarch64_object":ident((d/"cold_a/core.o").read_bytes()),
            "cross_compiler":{"sha256":ident(gcc.read_bytes())["sha256"],"version":run(gcc,"--version",env=env).decode().splitlines()[0]},
            "cross_linker":{"sha256":ident(ld.read_bytes())["sha256"],"version":run(ld,"--version",env=env).decode().splitlines()[0]},
            "fixture_source":ident(c),"original_C_profiles":profiles,
            "target_value_differential":"HOLD; AArch64 linked image not executed",
            "native_physical_target_hia":"HOLD","kernel_disjoint_selfhost_adoption":"HOLD unchanged",
            "no_external_backend_process_during_production":True,"peak_build_bytes_before_receipt":peak}
    (d/"receipt.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n");guard(d)
    print(json.dumps({"status":result["status"],"object":result["aarch64_object"],"target_link_profiles":list(profiles),"host_C_model_rows":count,"target_value_differential":result["target_value_differential"]}))


if __name__=="__main__":main()
