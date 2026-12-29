#!/usr/bin/env python3
"""Independent ordinary neutral 17-byte align32 emitter in the hosted A64 borrowed ABI."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import random
import struct
import subprocess as S
import sys

TARGET="aarch64-unknown-linux-gnu";SIZE=824;PAYLOAD=17;BUDGET=15*1024**2
UPSTREAM_LOCK="72ab5b27d16e63e5ec801e45ebf4e3d52e1a6d5df012f8205a3f169ca02721a3"
ALPINE_RECEIPT="b2f1dffa639afa28168b650159968b3313553cd5df56f22a2a0965657c769860"
ALPINE_VERIFIER="72b3b7a05f5960ead440c12528219b5f9afc0c0b"
CROSS_RECEIPT="fa8ccfe40a59f421714e35599fe917ac7585fd9d2faaced0b5cbc6347adc7883"
ROOT_AUTHOR="cd1b10e7a2559f2b0971cbe32e395a078ea2123a533aa79e4cecc2e0fac41700"
ROOT_RECEIPT="1e93c9352c72be73cd260e4e96bbb96b95f0c85909788025374ef72a0dd96c2d"
EXPORT="emit_neutral_a64_rodata"


def ident(b):
    return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),
            "git_blob_sha1":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}


def checked(path,sha):
    raw=path.read_bytes();assert ident(raw)["sha256"]==sha
    return json.loads(raw)


def run(*args,**kw):return S.run([str(x) for x in args],check=True,capture_output=True,**kw).stdout


def template(author):
    assert ident(author.read_bytes())["sha256"]==ROOT_AUTHOR
    spec=importlib.util.spec_from_file_location("fixed_neutral_template",author)
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    x=mod.structural_template()
    assert len(x)==SIZE and struct.unpack_from("<H",x,18)[0]==62 and x[64:320]==bytes(256)
    # Only the inert target identification field changes. The neutral payload
    # never enters the author or template; actual A64 HIA copies it at runtime.
    struct.pack_into("<H",x,18,183)
    struct.pack_into("<Q",x,344+16,17)
    struct.pack_into("<Q",x,440+64+32,17)
    struct.pack_into("<Q",x,440+64+48,32)
    return bytes(x)


def upstream(root,lock):
    l=checked(lock,UPSTREAM_LOCK)
    for row in l["main_source_files"]:
        i=ident((root/row["path"]).read_bytes())
        assert i["git_blob_sha1"]==row["sha"] and i["bytes"]==row["bytes"]
    return l


def p(n,t):return {"name":n,"type":t}
def pair(i,o):return [p(i,"readbuf"),p(o,"mutbuf")]
def op(n,args,out=(),**attrs):return {"op":n,"args":args,"out":[p(x,t) for x,t in out],"attrs":attrs}
def const(n,t,v):return op("const",[],[(n,t)],value=v)
def block(n,params,ops,term):return {"id":n,"params":params,"ops":ops,"term":term}
def jump(n,*args):return {"op":"jump","target":n,"args":list(args)}
def branch(c,y,ya,n,na):return {"op":"branch","cond":c,"then":{"target":y,"args":ya},"else":{"target":n,"args":na}}
def ret(n):return {"op":"ret","values":[n]}


def core(b):
    params=pair("input","out")
    entry=block("entry",params,[op("buffer.len",["input"],[("il","usize")]),op("buffer.len",["out"],[("ol","usize")]),
        const("i256","usize",17),const("o824","usize",824),const("zero_idx","usize",0),
        op("compare.eq",["il","i256"],[("iok","bool")]),op("compare.eq",["ol","o824"],[("ook","bool")]),
        op("bool.and",["iok","ook"],[("ok","bool")])],branch("ok","clear",["input","out","zero_idx"],"invalid",["input","out"]))
    clear=block("clear",pair("ci","co")+[p("cj","usize")],[const("c0","u8",0),const("c1","usize",1),
        const("c824","usize",824),op("buffer.store",["co","cj","c0"]),
        op("int.add.wrap",["cj","c1"],[("cnext","usize")]),op("compare.lt",["cnext","c824"],[("cmore","bool")])],
        branch("cmore","clear",["ci","co","cnext"],"header",["ci","co"]))
    ops=[]
    for i,x in enumerate(b):
        if x:ops += [const("hidx"+str(i),"usize",i),const("hbyte"+str(i),"u8",x),
                     op("buffer.store",["ho","hidx"+str(i),"hbyte"+str(i)])]
    ops += [const("hzero","usize",0)]
    header=block("header",pair("hi","ho"),ops,jump("copy","hi","ho","hzero"))
    copy=block("copy",pair("pi","po")+[p("pj","usize")],[const("p1","usize",1),const("p64","usize",64),
        const("p256","usize",17),op("buffer.load",["pi","pj"],[("pb","u8")]),
        op("int.add.wrap",["pj","p64"],[("pdst","usize")]),op("buffer.store",["po","pdst","pb"]),
        op("int.add.wrap",["pj","p1"],[("pnext","usize")]),op("compare.lt",["pnext","p256"],[("pmore","bool")])],
        branch("pmore","copy",["pi","po","pnext"],"done",["pi","po"]))
    done=block("done",pair("di","do"),[const("success","u32",824)],ret("success"))
    bad=block("invalid",pair("bi","bo"),[const("error","u32",2**32-1)],ret("error"))
    return {"schema":"hepta.hia.program.v8","module":"anonymous_a64_data_emitter","functions":[
        {"name":EXPORT,"params":params,"returns":["u32"],"effects":["read","write","trap"],
         "entry":"entry","blocks":[entry,clear,header,copy,done,bad]}]}


def producer(root,lock,author,out):
    import builtins
    upstream(root,lock);skeleton=template(author)
    sys.path.insert(0,str(root));imp=builtins.__import__
    def limited(n,*args,**kw):
        if any(x in n for x in ("llvm","hia_program_native","hia_machine_x64")):raise AssertionError("unselected backend")
        return imp(n,*args,**kw)
    builtins.__import__=limited
    def no_proc(*a,**k):raise AssertionError("external object producer")
    S.Popen=no_proc;os.system=no_proc
    from hepta.hia_core_api import build_core
    raw=(json.dumps(core(skeleton),sort_keys=True,indent=2)+"\n").encode();(out/"emitter.core.json").write_bytes(raw)
    r=build_core(raw,str(out/"emitter.o"),backend="aarch64-direct",target=TARGET,
                 foreign_buffer_exports=((EXPORT,SIZE),))
    assert r["profile"]=="hepta.hia.program.direct-linux-aarch64-borrowed-bytes-main-reference.v1"
    assert r["exports"]==[EXPORT] and r["claims"]["direct_machine_code"] and not r["claims"]["self_hosted"]
    assert r["object_sha256"]==ident((out/"emitter.o").read_bytes())["sha256"]
    assert all(hashlib.sha256((root/"hepta"/n).read_bytes()).hexdigest()==h for n,h in r["source_identity"].items())
    r.pop("output")
    negatives={}
    for n,opts in (
      ("wrong_manifest_list",{"foreign_buffer_exports":[(EXPORT,SIZE)]}),
      ("missing_loan_name",{"foreign_buffer_exports":(("not_an_export",SIZE),)}),
      ("zero_extent",{"foreign_buffer_exports":((EXPORT,0),)})):
        f=out/(n+".o")
        try:build_core(raw,str(f),backend="aarch64-direct",target=TARGET,**opts)
        except ValueError as e:assert not f.exists() and "E_HIA_BYTE_ABI" in str(e);negatives[n]=str(e)
        else:raise AssertionError("invalid borrowed manifest admitted")
    (out/"producer.json").write_text(json.dumps({"receipt":r,"actual_manifest_refusals":negatives},sort_keys=True,indent=2)+"\n")


def patterns(root_receipt):
    rng=random.Random(20261224)
    data=[bytes(256),bytes([255])*256,bytes(range(256)),rng.randbytes(256)]
    assert [ident(v)["sha256"] for v in data]==[r["input_sha256"] for r in root_receipt["actual_hia_data_object_profiles"]]
    return [v[:17] for v in data]


HEADER='''typedef unsigned char U8;
typedef unsigned long long U64;
typedef unsigned long Size;
_Static_assert(sizeof(U64)==8 && sizeof(Size)==8,"A64 LP64 ordinary harness");
static __attribute__((noreturn)) void fixture_exit(unsigned rc){
 register U64 x0 __asm__("x0")=rc;
 register U64 x8 __asm__("x8")=93;
 __asm__ volatile("svc 0"::"r"(x0),"r"(x8):"memory");
 __builtin_unreachable();
}
__attribute__((noreturn)) void abort(void){fixture_exit(77);}
'''


def driver(values):
    s=HEADER+'''
#define N 824
#define CAP 825
extern U64 emit_neutral_a64_rodata(const U8*,Size,U8*,Size);
static const U8 patterns[4][17]={
'''
    s+="".join("{"+",".join(str(x) for x in v)+"},\n" for v in values)
    s+='''};
static int stdout_bytes(const U8*p,Size n){
 while(n){
  register U64 x0 __asm__("x0")=1;
  register const U8 *x1 __asm__("x1")=p;
  register Size x2 __asm__("x2")=n;
  register U64 x8 __asm__("x8")=64;
  __asm__ volatile("svc 0":"+r"(x0):"r"(x1),"r"(x2),"r"(x8):"memory");
  if(!x0 || x0>n)return 1;
  p+=x0;n-=x0;
 }return 0;
}
struct area {U8 l[16],b[CAP],r[16];};
static void fill(struct area*a,U8 v){for(Size i=0;i<sizeof(*a);i++)((U8*)a)[i]=v;}
static int uniform(const U8*p,Size n,U8 v){for(Size i=0;i<n;i++)if(p[i]!=v)return 0;return 1;}
static int evaluate(void){
 struct area input,output;
 for(unsigned k=0;k<4;k++){
  fill(&input,0x5d);fill(&output,0xa7);
  for(unsigned i=0;i<17;i++)input.b[i]=patterns[k][i];
  U64 ans=emit_neutral_a64_rodata(input.b,17,output.b,N);
  if(ans!=824)return 2;
  if(!uniform(input.l,16,0x5d)||!uniform(input.r,16,0x5d)||
     !uniform(input.b+17,CAP-17,0x5d)||!uniform(output.l,16,0xa7)||
     !uniform(output.r,16,0xa7)||output.b[N]!=0xa7)return 3;
  for(unsigned i=0;i<17;i++)if(input.b[i]!=patterns[k][i])return 4;
  if(stdout_bytes(output.b,N))return 5;
 }
 fill(&input,0x5d);fill(&output,0xa7);
 const U64 core_error=0xffffffffULL;
 #define GUARD(q,v) do{if((q)!=(v))return 6;if(!uniform((const U8*)&input,sizeof(input),0x5d)||!uniform((const U8*)&output,sizeof(output),0xa7))return 7;}while(0)
 GUARD(emit_neutral_a64_rodata(input.b,16,output.b,N),core_error);
 GUARD(emit_neutral_a64_rodata(input.b,17,output.b,823),core_error);
 GUARD(emit_neutral_a64_rodata(input.b,0,output.b,N),core_error);
 GUARD(emit_neutral_a64_rodata(input.b,17,output.b,0),core_error);
 GUARD(emit_neutral_a64_rodata(input.b,825,output.b,N),1ULL<<32);
 GUARD(emit_neutral_a64_rodata(input.b,17,output.b,825),1ULL<<32);
 GUARD(emit_neutral_a64_rodata((const U8*)0,17,output.b,N),2ULL<<32);
 GUARD(emit_neutral_a64_rodata(input.b,17,(U8*)0,N),2ULL<<32);
 GUARD(emit_neutral_a64_rodata(input.b,17,input.b,N),4ULL<<32);
 return 0;
}
__attribute__((noreturn)) void _start(void){fixture_exit(evaluate());}
'''
    return s.encode()


def consumer(v,negative):
    w=bytearray(v)
    if negative:w[0]^=1
    return (HEADER+"extern const U8 __ordinary_rodata[17];\n"
            +"static const U8 expected[17]={"+",".join(str(x) for x in w)+"};\n"
            +"static int evaluate(void){if(((Size)__ordinary_rodata)&31)return 8;for(unsigned i=0;i<17;i++)if(__ordinary_rodata[i]!=expected[i])return 2;return 0;}\n"
            +"__attribute__((noreturn)) void _start(void){fixture_exit(evaluate());}\n").encode()


def verify_data(raw,skeleton,data):
    predicted=bytearray(skeleton);predicted[64:81]=data
    assert raw==bytes(predicted) and len(raw)==824
    h=struct.unpack_from("<HHIQQQIHHHHHH",raw,16)
    assert (h[0],h[1],h[2],h[3],h[4],h[5],h[7],h[9],h[10],h[11],h[12])==(1,183,1,0,0,440,64,0,64,6,4)
    sh=[struct.unpack_from("<IIQQQQIIQQ",raw,h[5]+64*i) for i in range(6)]
    def content(k):s=sh[k];assert s[4]+s[5]<=len(raw);return raw[s[4]:s[4]+s[5]]
    names=[content(4)[s[0]:].split(b"\0",1)[0].decode() for s in sh]
    assert names==["",".rodata",".symtab",".strtab",".shstrtab",".note.GNU-stack"]
    assert sh[1][2]==2 and sh[1][8]==32 and content(1)==data
    assert all(not(s[2]&5) and s[1] not in (4,9) for s in sh)
    sym=struct.unpack_from("<IBBHQQ",content(2),24)
    assert sym==(1,0x11,0,1,0,17) and content(3)[1:].split(b"\0")[0]==b"__ordinary_rodata"
    return {"bytes":ident(raw),"machine":183,"sections":names,"symbol":"__ordinary_rodata",
            "symbol_type":"OBJECT","binding":"GLOBAL","rodata_flags":2,"alignment":32,"data_sha256":ident(data)["sha256"]}


def guard(stage,external):
    n=external+sum(p.stat().st_size for p in stage.rglob("*") if p.is_file())
    st=os.statvfs(stage);assert st.f_bavail*st.f_frsize>=5.3*1024**3 and st.f_favail>=70000 and n<=BUDGET,(n,BUDGET)
    return n


def build(cc,source,objects,out,opt):
    gcc=cc/"usr/bin/aarch64-linux-gnu-gcc";ld=cc/"usr/bin/aarch64-linux-gnu-ld"
    env=dict(os.environ,PATH=str(cc/"usr/bin")+":/usr/bin:/bin",LD_LIBRARY_PATH=str(cc/"usr/lib/x86_64-linux-gnu"))
    obj=out.with_suffix(".caller.o")
    run(gcc,"-"+opt,"-ffreestanding","-fno-builtin","-fno-pie","-fno-stack-protector","-c",source,"-o",obj,env=env)
    run(ld,"-static","-e","_start","-o",out,obj,*objects,env=env)
    hdr=run("readelf","-Wh",out);assert b"AArch64" in hdr and b"ELF64" in hdr and b"EXEC" in hdr
    assert not run("nm","-u",out).strip()
    return {"caller":ident(obj.read_bytes()),"binary":ident(out.read_bytes())}


def main():
    p0=argparse.ArgumentParser()
    for n in ("upstream","source-lock","author","stage","build"):p0.add_argument("--"+n,type=Path,required=True)
    for n in ("root-receipt","alpine-receipt","alpine-package","alpine-verifier","qemu","cross-receipt","cross-root"):
        p0.add_argument("--"+n,type=Path)
    p0.add_argument("--producer-child",action="store_true")
    a=p0.parse_args();root=a.upstream.resolve();lock=a.source_lock.resolve();author=a.author.resolve();stage=a.stage.resolve();d=a.build.resolve()
    if a.producer_child:producer(root,lock,author,d);return
    assert d.parent==stage;d.mkdir()
    ul=upstream(root,lock);old=checked(a.root_receipt,ROOT_RECEIPT);x=template(author);xs=patterns(old)
    alp=checked(a.alpine_receipt,ALPINE_RECEIPT);cross=checked(a.cross_receipt,CROSS_RECEIPT)
    ver=a.alpine_verifier.resolve();assert ident(ver.read_bytes())["git_blob_sha1"]==ALPINE_VERIFIER
    spec=importlib.util.spec_from_file_location("fixed_signed_verifier",ver);mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    pack=a.alpine_package.resolve();q=a.qemu.resolve()
    binary,sign=mod.signed_verify(pack,d);assert sign==alp["signed_package"] and q.read_bytes()==binary;del binary
    assert b"INTERP" not in run("readelf","-Wl",q) and b"(NEEDED)" not in run("readelf","-Wd",q)
    dependencies=[root/row["path"] for row in ul["main_source_files"]]+[lock,author,a.root_receipt,a.alpine_receipt,
        a.cross_receipt,ver,q]+[pack/n for n in mod.PINS]
    external=sum(v.stat().st_size for v in dependencies);peak=guard(stage,external)
    cc=a.cross_root.resolve()
    assert ident((cc/"usr/bin/aarch64-linux-gnu-gcc").read_bytes())["sha256"]==cross["cross_compiler"]["sha256"]
    assert ident((cc/"usr/bin/aarch64-linux-gnu-ld").read_bytes())["sha256"]==cross["cross_linker"]["sha256"]
    src=d/"driver.c";src.write_bytes(driver(xs));results=[]
    clean={"PATH":"/usr/bin:/bin","LC_ALL":"C","HOME":str(d)}
    for name in ("cold_a","cold_b"):
        out=d/name;out.mkdir()
        run(sys.executable,"-B",Path(__file__).resolve(),"--upstream",root,"--source-lock",lock,
            "--author",author,"--stage",stage,"--build",out,"--producer-child",
            env={"PATH":"/usr/bin:/bin","PYTHONHASHSEED":"0","PYTHONDONTWRITEBYTECODE":"1"})
        obj=out/"emitter.o"
        hdr=run("readelf","-Wh",obj);sects=run("readelf","-SW",obj)
        assert b"AArch64" in hdr and b"REL (Relocatable file)" in hdr and b".text" in sects and b".rodata" not in sects
        once={};produced=[]
        for opt in ("O0","O2"):
            exe=out/("driver_"+opt);i=build(cc,src,[obj],exe,opt)
            res=S.run([str(q),str(exe)],capture_output=True,timeout=20,env=clean)
            assert res.returncode==0 and not res.stderr and len(res.stdout)==4*SIZE,(name,opt,res.returncode,len(res.stdout),res.stderr)
            objects=[res.stdout[k*SIZE:(k+1)*SIZE] for k in range(4)]
            metas=[verify_data(raw,x,v) for raw,v in zip(objects,xs)]
            if produced:assert objects==produced
            else:
                produced=objects
                for k,raw in enumerate(objects):
                    f=out/f"neutral_{k}.o";f.write_bytes(raw)
                    syms=run("readelf","-Ws",f);assert b"OBJECT" in syms and b"GLOBAL" in syms and b"__ordinary_rodata" in syms
            once[opt]={"driver":i,"exit":0,"actual_HIA_emits":4,"actual_guard_calls":9,"captured_data_objects":metas}
            peak=max(peak,guard(stage,external))
        consumers={}
        for k,v in enumerate(xs):
            for opt in ("O0","O2"):
                c=d/f"consumer_{k}.c";raw=consumer(v,False)
                if c.exists():assert c.read_bytes()==raw
                else:c.write_bytes(raw)
                exe=out/f"consumer_{k}_{opt}";ci=build(cc,c,[out/f"neutral_{k}.o"],exe,opt)
                res=S.run([str(q),str(exe)],capture_output=True,timeout=20,env=clean)
                assert res.returncode==0 and not res.stdout and not res.stderr
                consumers[f"{k}_{opt}"]={**ci,"exit":0,"values_compared":17};peak=max(peak,guard(stage,external))
        wrong=d/"wrong_consumer.c";raw=consumer(xs[0],True)
        if wrong.exists():assert wrong.read_bytes()==raw
        else:wrong.write_bytes(raw)
        exe=out/"wrong_consumer";ci=build(cc,wrong,[out/"neutral_0.o"],exe,"O2")
        res=S.run([str(q),str(exe)],capture_output=True,timeout=20,env=clean)
        assert res.returncode==2 and not res.stdout and not res.stderr
        peak=max(peak,guard(stage,external))
        results.append({"drivers":once,"consumers":consumers,"wrong_expected":{"artifact":ci,"exit":2},
                        "producer":json.loads((out/"producer.json").read_bytes()),"emitter_object":ident(obj.read_bytes())})
    assert results[0]==results[1]
    for file in (d/"cold_a").iterdir():
        assert file.read_bytes()==(d/"cold_b"/file.name).read_bytes(),file.name
    assert ident(q.read_bytes())==sign["binary"]
    r={"status":"PASS_CURRENT_HOSTED_A64_NEUTRAL_17_BYTE_ALIGN32_EMITTER_USER_EMULATED",
       "upstream_lock":UPSTREAM_LOCK,"root_fixed_author":ROOT_AUTHOR,"root_fixed_receipt":ROOT_RECEIPT,
       "signed_Alpine_receipt":ALPINE_RECEIPT,"signed_qemu":sign["binary"],"source":ident((d/"cold_a/emitter.core.json").read_bytes()),
       "structural_template":ident(x),"actual_two_cold_results":results[0],
       "actual_HIA_emitter_calls":16,"actual_local_buffer_guard_calls":36,
       "actual_external_A64_C_runs":16,"actual_external_A64_C_values_compared":272,"wrong_external_expected_exits":2,
       "external_inputs_bytes":external,"complete_peak_stage_bytes_before_receipt":peak,"budget":BUDGET,
       "one_neutral_data_object_schema":"inert ELF64 AArch64 ET_REL global OBJECT readonly 17-byte aligned-32 payload, no relocations or executable sections",
       "native_current_compiler_data_grammar":"HOLD unchanged; direct producer emitter object .text only",
       "prelink_changed":False,"physical_target_hia":"HOLD","kernel_adoption":"HOLD",
       "scope":"only supplied anonymous bytes and actual ordinary local borrowed buffers; test stdout captures artifact and exit status; no real kernel, device, filesystem or original symbol"}
    (d/"receipt.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n");guard(stage,external)
    print(json.dumps({"status":r["status"],"emits":16,"guards":36,"external_C_runs":16,"values":272,"peak":peak}))

if __name__=="__main__":main()
