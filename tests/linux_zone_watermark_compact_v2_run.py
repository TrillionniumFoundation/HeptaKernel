#!/usr/bin/env python3
"""Compact HIA watermark: four-arm equivalence and strict 16KiB host stack."""
import argparse,ctypes as C,hashlib,json,shutil,struct,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import bootstrap_hia_link_disjoint as disjoint
from virtio_blk_legacy_support import elf
import check_disk_init_boot_stack as stack
import linux_zone_watermark_v1_compare as compare
SRC=ROOT/"src/linux_zone_watermark_compact_v2.hepta"
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def text(b):return elf(b)["sections"][".text"]["data"]
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--compiler-dir",type=Path,required=True);p.add_argument("--upstream-dir",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args()
    o=a.output.resolve();assert o==a.output and not o.is_relative_to(ROOT);o.mkdir()
    r=dict(status="FAIL",full_linux_acceptance="HOLD",production_changed=False);cmds={};r["commands"]=cmds
    def run(n,args,**kw):
        q=subprocess.run(list(map(str,args)),cwd=ROOT,capture_output=True,timeout=180,**kw);(o/(n+".stdout")).write_bytes(q.stdout);(o/(n+".stderr")).write_bytes(q.stderr)
        cmds[n]=dict(exit=q.returncode,stdout=ident(q.stdout),stderr=ident(q.stderr));assert q.returncode==0,n;return q.stdout
    try:
        comp=a.compiler_dir.resolve(strict=True);qualification=disjoint.validate_compiler(comp);compiler=comp/"compiler-rebuilt-2"
        oldout=o/"fresh-v1";run("original-v1",[sys.executable,"-I","-S","-B",ROOT/"tests/linux_zone_watermark_v1_run.py","--compiler-dir",comp,"--upstream-dir",a.upstream_dir.resolve(strict=True),"--output",oldout])
        oldr=json.loads((oldout/"report.json").read_bytes());assert oldr["status"]=="PASS" and oldr["stack"]["raw_synchronous_bytes"]==8216 and len(oldr["mutants"])==8
        r["fresh_v1"]={k:oldr[k] for k in ("status","native","comparison","stack","mutants","original_c","original_source_files","upstream_lock")}
        source=SRC.read_bytes();r["v2_source"]=ident(source);r["compiler"]=ident(compiler.read_bytes());r["stack_harness"]=ident((ROOT/"tests/linux_zone_watermark_compact_v2_stack.c").read_bytes());r["runner"]=ident(Path(__file__).read_bytes())
        def build(n,raw):
            two=[run(n+"-compile-"+str(i),[compiler],input=raw,env={"PATH":""}) for i in range(2)]
            assert two[0]==two[1] and all(cmds[n+"-compile-"+str(i)]["stderr"]["bytes"]==0 for i in range(2))
            obj=o/(n+".o");obj.write_bytes(two[0]);assert not run(n+"-undefined",["nm","-u",obj]).strip() and not any(v["size"] for v in elf(two[0])["sections"].values() if v["type"] in (4,9))
            lib=o/(n+".so");run(n+"-link",["ld","-shared","-z","noexecstack","--no-undefined","-o",lib,obj]);assert text(two[0])==text(lib.read_bytes())
            f=compare.native(lib);e=elf(lib.read_bytes());t=e["sections"][".text"];base=C.cast(f,C.c_void_p).value-e["symbols"]["native_linux_zone_watermark_v1"]["value"];assert C.string_at(base+t["address"],t["size"])==t["data"]
            return obj,lib,f,dict(source=ident(raw),object=ident(two[0]),library=ident(lib.read_bytes()),text=ident(t["data"]))
        obj,lib,f,r["candidate"]=build("compact",source);assert r["candidate"]["text"]!=oldr["native"]["text"]
        old=compare.native(oldout/"native.so");cs=[compare.oracle(oldout/"no-cma.so"),compare.oracle(oldout/"cma.so")]
        count=0;c_count=[0,0];invalid=0;digest=hashlib.sha256()
        with (o/"corpus.bin").open("wb") as corpus:
            for raw in (*compare.directed(),*compare.random_rows()):
                b=C.create_string_buffer(b"\xa5"*16+raw+b"\x5a"*16);before=bytes(b);addr=C.addressof(b)+16
                expected=compare.model(raw);oldval=old(addr,len(raw));got=f(addr,len(raw));assert expected==oldval==got and bytes(b)==before
                if expected!=compare.MASK:
                    cfg=int.from_bytes(raw[8:16],"little");assert cs[cfg](addr)==got;c_count[cfg]+=1
                else:invalid+=1
                count+=1;digest.update(struct.pack("<Q",got));digest.update(raw);corpus.write(struct.pack("<QQ",len(raw),expected)+raw)
        r["four_arm"]=dict(actual_old_native=count,actual_compact_native=count,original_c=c_count,adapter_refused=invalid,readonly_guards=compare.check_guards(f),comparison_sha256=digest.hexdigest())
        assert count==oldr["comparison"]["native_cases"] and digest.hexdigest()==oldr["comparison"]["comparison_sha256"]
        mutants={
          "equal-watermark":(b"compare.gt(threshold__biased,threshold__bmin)",b"compare.ge(threshold__biased,threshold__bmin)"),
          "reserve-access":(b'start__rmask:u64 = const() {"value":568}',b'start__rmask:u64 = const() {"value":0}'),
          "wrong-quarter":(b"int.shr.checked(reduced__m1,reduced__two)",b"int.shr.checked(reduced__m1,reduced__one)"),
          "ignore-free-count":(b"bool.and(nrfree,permitted)",b"bool.and(permitted,permitted)"),
          "cma-permission":(b"bool.and(ccall,cenabled)",b"bool.and(cenabled,cenabled)"),
          "scan-earlier-order":(b"jump scan(a,eligible,ao)",b"jump scan(a,eligible,zz)"),
          "ignore-boost-eligibility":(b"bool.and(fallback__om,fallback__bw)",b"bool.and(fallback__om,fallback__om)"),
          "unsigned-free-comparison":(b"compare.gt(threshold__biased,threshold__bmin)",b"compare.gt(threshold__tha,threshold__thmin)")}
        r["compact_mutants"]={}
        for n,(prior,new) in mutants.items():
            assert source.count(prior)==1;raw=source.replace(prior,new);_,_,mf,binding=build(n,raw);assert binding["text"]!=r["candidate"]["text"]
            for req in compare.directed():
                want=compare.model(req)
                if want==compare.MASK:continue
                b=C.create_string_buffer(req);got=mf(b,len(req))
                if got!=want:
                    cfg=int.from_bytes(req[8:16],"little");assert old(b,len(req))==want and cs[cfg](b)==want
                    r["compact_mutants"][n]=dict(status="DETECTED",binding=binding,old_native=want,original_c=want,mutant=got,request=req.hex());break
            else:raise AssertionError(n)
        e=elf(obj.read_bytes());t=e["sections"][".text"];dc=stack.decode(t["data"],t["address"],shutil.which("objdump"));sy={n:z["value"] for n,z in e["symbols"].items()}
        an=stack.Analyzer(dc,[(t["address"],t["address"]+t["size"])],sy,-1,16384);b=an.function(sy["native_linux_zone_watermark_v1"]);assert b["return_sites"]
        limit=3*(b["bytes"]+8)+4096;assert limit<=16384 and b["bytes"]<oldr["stack"]["raw_synchronous_bytes"]
        r["stack"]=dict(raw_synchronous_bytes=b["bytes"],conservative_three_context_plus_4k=limit,capacity=16384,margin=16384-limit,chain=b["chain"],actual_kernel_callchain_qualified=False)
        exe=o/"stack-test";run("stack-test-compile",["gcc","-O2","-std=gnu11","-Wall","-Wextra","-Werror","-pthread",ROOT/"tests/linux_zone_watermark_compact_v2_stack.c","-o",exe,"-ldl"])
        # Explicitly prevent core dump artifacts from the expected guard faults.
        r["actual_protected_thread"]=json.loads(run("stack-test",["sh","-c",'ulimit -c 0; exec "$@"',"guard",exe,lib,o/"corpus.bin"]))
        assert r["actual_protected_thread"]==dict(status="PASS",actual_native_calls=count,actual_stack_bytes=16384,caller_reserve_bytes_verified=4096,actual_guard_faults=2,read_only_corpus=True)
        assert SRC.read_bytes()==source and disjoint.validate_compiler(comp)==qualification
        r["status"]="PASS"
    finally:(o/"report.json").write_text(json.dumps(r,indent=2,sort_keys=True)+"\n")
    print(r["status"],r["four_arm"],r["stack"],r["actual_protected_thread"])
if __name__=="__main__":main()
