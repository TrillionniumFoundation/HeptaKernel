#!/usr/bin/env python3
"""Pinned Linux original C, independently coded model, qualified native HIA."""
import argparse,ctypes as C,hashlib,json,shutil,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import bootstrap_hia_link_disjoint as disjoint
from virtio_blk_legacy_support import elf
import check_disk_init_boot_stack as stack
import linux_zone_watermark_v1_compare as compare
FIX=ROOT/"tests/fixtures/linux_zone_watermark_v1"
SRC=ROOT/"src/linux_zone_watermark_v1.hepta"
LOCK=ROOT/"compatibility/native-linux-zone-watermark-v1-linux-source-lock.json"
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def text(b):return elf(b)["sections"][".text"]["data"]
def function(s,start):
    i=s.index(start);a=s.index("{",i);n=1;b=a+1
    while n:
        if s[b]=="{":n+=1
        elif s[b]=="}":n-=1
        b+=1
    return s[i:b]+"\n"
def between(s,a,b):
    i=s.index(a);return s[i:s.index(b,i)]
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--compiler-dir",type=Path,required=True);p.add_argument("--upstream-dir",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args()
    o=a.output.resolve();assert o==a.output and not o.is_relative_to(ROOT);o.mkdir()
    r=dict(status="FAIL",full_linux_acceptance="HOLD",production_changed=False);cmds={};r["commands"]=cmds
    def run(n,args,**kw):
        q=subprocess.run(list(map(str,args)),cwd=ROOT,capture_output=True,timeout=180,**kw);(o/(n+".stdout")).write_bytes(q.stdout);(o/(n+".stderr")).write_bytes(q.stderr)
        cmds[n]=dict(exit=q.returncode,stdout=ident(q.stdout),stderr=ident(q.stderr));assert q.returncode==0,n;return q.stdout
    try:
        lock=json.loads(LOCK.read_bytes());assert lock["linux_commit"]=="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
        upstream={}
        for n,row in lock["source_files"].items():
            x=a.upstream_dir/Path(n).name;b=x.read_bytes();assert ident(b)=={k:row[k] for k in ("bytes","sha256")}
            assert run("git-blob-"+x.name,["git","hash-object",x]).decode().strip()==row["git_blob"];upstream[x.name]=b.decode()
        pa=upstream["page_alloc.c"];ph=upstream["page_alloc.h"];mz=upstream["mmzone.h"]
        excerpts={
            "page_alloc_functions.inc":function(pa,"static inline long __zone_watermark_unusable_free(")+"\n"+function(pa,"bool __zone_watermark_ok(")+"\n"+function(pa,"static inline bool zone_watermark_fast("),
            "page_alloc_flags.inc":between(ph,"#define ALLOC_DEFAULT","/*\n * Structure for holding the mostly immutable allocation parameters"),
            "mmzone_constants.inc":between(mz,"#ifndef CONFIG_ARCH_FORCE_MAX_ORDER","/* Defines the order")+"\n"+between(mz,"enum migratetype {","/* In mm/page_alloc.c")+"\n"+between(mz,"enum zone_watermarks {","/*\n * One per migratetype"),
            "free_area_empty.inc":function(ph,"static inline bool free_area_empty(")}
        for n,s in excerpts.items():
            # Exclude the terminal blank separator outside the selected declarations.
            s=s.rstrip("\n")+"\n"
            assert (FIX/n).read_bytes()==s.encode() and ident(s.encode())==lock["exact_excerpts"][n]
        r["upstream_lock"]=ident(LOCK.read_bytes());r["exact_excerpts"]=lock["exact_excerpts"];r["original_source_files"]=lock["source_files"]
        comp=a.compiler_dir.resolve(strict=True);qualification=disjoint.validate_compiler(comp);compiler=comp/"compiler-rebuilt-2"
        r["compiler"]=ident(compiler.read_bytes());source=SRC.read_bytes()
        r["source"]=ident(source);r["harnesses"]={x.relative_to(ROOT).as_posix():ident(x.read_bytes()) for x in (Path(__file__).resolve(),Path(compare.__file__),FIX/"oracle.c")}
        def native(n,raw):
            two=[run(n+"-compile-"+str(i),[compiler],input=raw,env={"PATH":""}) for i in range(2)]
            assert two[0]==two[1] and all(cmds[n+"-compile-"+str(i)]["stderr"]["bytes"]==0 for i in range(2))
            obj=o/(n+".o");obj.write_bytes(two[0]);assert not run(n+"-undefined",["nm","-u",obj]).strip()
            assert not any(v["size"] for v in elf(two[0])["sections"].values() if v["type"] in (4,9))
            lib=o/(n+".so");run(n+"-link",["ld","-shared","-z","noexecstack","--no-undefined","-o",lib,obj]);assert text(two[0])==text(lib.read_bytes())
            f=compare.native(lib);el=elf(lib.read_bytes());t=el["sections"][".text"];base=C.cast(f,C.c_void_p).value-el["symbols"]["native_linux_zone_watermark_v1"]["value"]
            assert C.string_at(base+t["address"],t["size"])==t["data"]
            return obj,lib,f,dict(source=ident(raw),object=ident(two[0]),library=ident(lib.read_bytes()),text=ident(t["data"]))
        obj,lib,fun,r["native"]=native("native",source)
        r["original_c"]={}
        for config,extra in (("no-cma",[]),("cma",["-DCONFIG_CMA"])):
            out=o/(config+".so");flags=["-shared","-fPIC","-O2","-fno-strict-overflow","-Wall","-Wextra","-Wno-unused-parameter","-Wno-sign-compare","-Werror","-DCONFIG_MMU","-DCONFIG_MEMORY_ISOLATION",*extra]
            run(config+"-compile",["gcc",*flags,FIX/"oracle.c","-o",out]);r["original_c"][config]=dict(flags=flags,library=ident(out.read_bytes()))
        r["host_tools"]={n:ident(Path(shutil.which(n)).resolve().read_bytes()) for n in ("gcc","ld","nm","objdump","git")}
        run("comparison",[sys.executable,"-I","-S","-B",ROOT/"tests/linux_zone_watermark_v1_compare.py","--native",lib,"--cma",o/"cma.so","--no-cma",o/"no-cma.so","--output",o/"comparison.json"])
        r["comparison"]=json.loads((o/"comparison.json").read_bytes())
        mutants={
            "equal-watermark":(b"compare.gt(threshold__biased,threshold__bmin)",b"compare.ge(threshold__biased,threshold__bmin)"),
            "reserve-access":(b'start__rmask:u64 = const() {"value":568}',b'start__rmask:u64 = const() {"value":0}'),
            "wrong-quarter":(b"int.shr.checked(reduced__m1,reduced__two)",b"int.shr.checked(reduced__m1,reduced__one)"),
            "ignore-free-count":(b"bool.and(row__nrfree,row__oca)",b"bool.and(row__oca,row__oca)"),
            "cma-permission":(b"bool.and(row__ce,row__hascma)",b"bool.and(row__hascma,row__hascma)"),
            "scan-earlier-order":(b"scan(order__ob,order__of,order__ord)",b"scan(order__ob,order__of,order__z2)"),
            "ignore-boost-eligibility":(b"bool.and(fallback__om,fallback__bw)",b"bool.and(fallback__om,fallback__om)"),
            "unsigned-free-comparison":(b"compare.gt(threshold__biased,threshold__bmin)",b"compare.gt(threshold__tha,threshold__thmin)"),
        };r["mutants"]={}
        original_c=[compare.oracle(o/"no-cma.so"),compare.oracle(o/"cma.so")]
        for n,(old,new) in mutants.items():
            assert source.count(old)==1;mut=source.replace(old,new)
            _,_,f,binding=native(n,mut);assert binding["text"]!=r["native"]["text"]
            for raw in compare.directed():
                wanted=compare.model(raw)
                if wanted==compare.MASK:continue
                b=C.create_string_buffer(raw);got=f(b,len(raw))
                if got!=wanted:
                    config=int.from_bytes(raw[8:16],"little");assert original_c[config](b)==wanted
                    r["mutants"][n]=dict(status="DETECTED",binding=binding,original_c=wanted,model=wanted,mutant=got,request=raw.hex());break
            else:raise AssertionError(n+" escaped original/model")
        parsed=elf(obj.read_bytes());t=parsed["sections"][".text"];decoded=stack.decode(t["data"],t["address"],str(Path(shutil.which("objdump")).resolve()))
        sy={n:z["value"] for n,z in parsed["symbols"].items()};an=stack.Analyzer(decoded,[(t["address"],t["address"]+t["size"])],sy,-1,16384)
        b=an.function(sy["native_linux_zone_watermark_v1"]);assert b["return_sites"]
        r["stack"]=dict(raw_synchronous_bytes=b["bytes"],kernel_deployment_qualified=False,conservative_three_context_plus_4k=3*(b["bytes"]+8)+4096)
        assert disjoint.validate_compiler(comp)==qualification and SRC.read_bytes()==source
        r["status"]="PASS"
    finally:(o/"report.json").write_text(json.dumps(r,indent=2,sort_keys=True)+"\n")
    print(r["status"],r["comparison"],len(r["mutants"]),r["stack"])
if __name__=="__main__":main()
