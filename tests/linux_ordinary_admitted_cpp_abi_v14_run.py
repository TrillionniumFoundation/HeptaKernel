#!/usr/bin/env python3
"""Actual independent C++17 scalar ABI consumer against exact admitted providers."""
import argparse,hashlib,json,os,re,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/"tools"))
import generate_ordinary_admitted_scalar_c_abi_v14 as gen
C=ROOT/"tests/linux_ordinary_admitted_scalar_c_abi_v14.c"
RECEIPT=ROOT/"docs/evidence/native-linux-ordinary-admitted-scalar-c-abi-v14-20261224.json"
ALT=ROOT/"docs/evidence/native-linux-ordinary-combined-scalar-alternate-v14-20261224.json"
HEADER=ROOT/"compatibility/ordinary_admitted_scalar_v14.h"
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--admitted-output",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args();o=a.output.resolve();ad=a.admitted_output.resolve()
    assert not o.exists() and not o.is_relative_to(ROOT)
    assert hashlib.sha256(C.read_bytes()).hexdigest()=="859dbcbc5db9339386a9102545f12bf868db1338310e8f8312c04fd3f1748940"
    assert hashlib.sha256(RECEIPT.read_bytes()).hexdigest()=="24e7983bece871becceae2d0959af8ed2e03b0621a541cf71ec76bfb82215f9e"
    assert hashlib.sha256(ALT.read_bytes()).hexdigest()=="64a7d389a98d8916a3b7e30411379dd41174d3d8c538581f1e14b2d5b3c506f8"
    r0=json.loads(RECEIPT.read_bytes());alternate=json.loads(ALT.read_bytes());assert ident(HEADER.read_bytes())==r0["header"] and HEADER.read_bytes()==gen.header()
    raw=(ad/"admitted-corpus.bin").read_bytes();assert ident(raw)==r0["admitted_corpus"]
    all_names={n for n,d in gen.rows()};assert len(all_names)==290
    for name,r in alternate["positive"].items():
        for f,k in (("ordinary_math_v15.so","math"),("ordinary_scalar_extension_v1.so","extension")):assert ident((ad/name/f).read_bytes())==r[k]
    # Adapt only C/C++ syntax. Worker logic, original preflight, guard and
    # dispatch are unchanged. Additional static type checks cover every export.
    old=C.read_text();src=old
    changes=[("#define _GNU_SOURCE\n","#ifndef _GNU_SOURCE\n#define _GNU_SOURCE\n#endif\n"),("_Static_assert(","static_assert("),("corpus=mmap(NULL,bytes,PROT_READ,MAP_PRIVATE,fd,0);","corpus=static_cast<const unsigned char *>(mmap(NULL,bytes,PROT_READ,MAP_PRIVATE,fd,0));"),("unsigned char *mapping=mmap(NULL,STACK+2*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);","unsigned char *mapping=static_cast<unsigned char *>(mmap(NULL,STACK+2*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0));")]
    for x,y in changes:assert src.count(x)==1;src=src.replace(x,y)
    src,n=re.subn(r'"PRIu64"',r'" PRIu64 "',src);assert n==3,n
    types=["#include <type_traits>"]
    for name,d in gen.rows():
        args=", ".join(gen.T[t] for t in d["params"]);result=gen.T[d["result"]];types.append(f"static_assert(std::is_same_v<decltype(&{name}), {result}(*)({args})>);")
    src=src.replace('#include "ordinary_admitted_scalar_v14.h"','#include "ordinary_admitted_scalar_v14.h"\n'+"\n".join(types))
    st=os.statvfs(o.parent);assert st.f_bavail*st.f_frsize>5*(1<<30)+(16<<20) and st.f_favail>71000
    o.mkdir();(o/"consumer.cpp").write_text(src);(o/"admitted_invoke.inc").write_bytes(gen.dispatch());(o/"admitted_arity.inc").write_bytes(gen.arity());(o/"corpus.bin").write_bytes(raw)
    report=dict(status="FAIL",scope="ordinary scalar C++17 external ABI; not actual kernel caller",source_c=ident(C.read_bytes()),source_cpp=ident(src.encode()),header=ident(HEADER.read_bytes()),compile_time_type_assertions=290,corpus=ident(raw),whole_linux_acceptance="HOLD",full_290_conservative_gate="PASS_290_ORDINARY_SCALAR_ONLY",whole_math_including_buffers_conservative_gate="HOLD",production_changed=False,positive={},commands={})
    env={k:v for k,v in os.environ.items() if not k.startswith("LD_")};env["LC_ALL"]="C"
    def run(n,args,cwd=o,expected=0):
        q=subprocess.run(list(map(str,args)),cwd=cwd,env=env,capture_output=True,timeout=90);(o/(n+".stdout")).write_bytes(q.stdout);(o/(n+".stderr")).write_bytes(q.stderr)
        report["commands"][n]=dict(exit=q.returncode,stdout=ident(q.stdout),stderr=ident(q.stderr));assert q.returncode==expected,(n,q.stderr);return q.stdout
    try:
        binaries=[]
        for name,v in alternate["positive"].items():
            stage=o/name;stage.mkdir()
            for fn in ("ordinary_math_v15.so","ordinary_scalar_extension_v1.so"):(stage/fn).write_bytes((ad/name/fn).read_bytes())
            exe=stage/"consumer";run(name+"-compile",["g++","-std=c++17","-O2","-Wall","-Wextra","-Werror","-pthread","-fPIE","-pie","-ffile-prefix-map="+str(ROOT)+"=heptakernel-source","-ffile-prefix-map="+str(o)+"=heptakernel-generated","-I",ROOT/"compatibility","-I",o,o/"consumer.cpp","-L.","-Wl,--no-as-needed","-Wl,-z,now","-Wl,-z,relro","-Wl,-rpath,$ORIGIN","-l:ordinary_scalar_extension_v1.so","-l:ordinary_math_v15.so","-o",exe],cwd=stage)
            sy=run(name+"-symbols",["readelf","-W","--dyn-syms",exe]);undefined={f[-1] for l in sy.decode().splitlines() if len(f:=l.split())>=8 and f[-2]=="UND" and "native_linux_" in f[-1]};assert undefined==all_names
            rel=run(name+"-relocs",["readelf","-Wr",exe]);assert sum(b"R_X86_64_JUMP_SLOT" in l and b"native_linux_" in l for l in rel.splitlines())==290
            z=json.loads(run(name+"-execute",["sh","-c",'ulimit -c 0; exec "$@"',"guard",exe,o/"corpus.bin"],cwd=stage));assert z==r0["positive"][name]["observed"]
            b=exe.read_bytes();binaries.append(b);report["positive"][name]=dict(consumer=ident(b),actual_unmangled_dynamic_symbols=290,actual_jump_slots=290,observed=z)
        assert len(binaries)==4 and all(b==binaries[0] for b in binaries)
        # Negative: explicitly remove extern C from the copied header; real g++
        # produces mangled undefined references and must fail link, not run.
        bad=o/"bad";bad.mkdir();h=HEADER.read_text();assert h.count('extern "C" {')==1
        h=h.replace('extern "C" {','').replace('#ifdef __cplusplus\n}\n#endif','');(bad/HEADER.name).write_text(h)
        name=next(iter(alternate["positive"]));stage=o/name;ex=o/"bad-consumer"
        run("missing-c-linkage",["g++","-std=c++17","-O2","-pthread","-I",bad,"-I",o,o/"consumer.cpp","-L",stage,"-l:ordinary_scalar_extension_v1.so","-l:ordinary_math_v15.so","-o",ex],expected=1)
        assert not ex.exists() and b"undefined reference" in (o/"missing-c-linkage.stderr").read_bytes()
        report.update(status="PASS",consumer_bytes_identical=True,actual_native_calls=20952,unique_exports=290,missing_c_linkage_refused=True)
    finally:(o/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:report[k] for k in ("status","actual_native_calls","unique_exports","missing_c_linkage_refused")}))
if __name__=="__main__":main()
