#!/usr/bin/env python3
"""Fused readonly fallback route: old typed graph and original C five-arm."""
import argparse,ctypes as C,hashlib,json,shutil,statistics,struct,subprocess,sys,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import bootstrap_hia_link_disjoint as disjoint
from build_hia_linux_vfs_dispatch import admit_and_link
from hia_view_prelink24 import load_gate
from hia_link_scalar_support import gate_call
from hia_link_views_support import bundle,abi_records
from virtio_blk_legacy_support import elf
import check_disk_init_boot_stack as stack
import linux_migrate_fallback_route_v1_compare as compare
SRC=ROOT/"src/linux_migrate_fallback_route_fused_v2.hepta"
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def text(b):return elf(b)["sections"][".text"]["data"]
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("core-compiler","compiler-dir","upstream-dir","output"):p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args();o=a.output.resolve();assert o==a.output and not o.is_relative_to(ROOT);o.mkdir()
    r=dict(status="FAIL",full_linux_acceptance="HOLD",production_changed=False,scope="Fused metadata-only route, no actual effects");cmds={};r["commands"]=cmds
    def run(n,args,**kw):
        z=subprocess.run(list(map(str,args)),cwd=ROOT,capture_output=True,timeout=180,**kw);(o/(n+".stdout")).write_bytes(z.stdout);(o/(n+".stderr")).write_bytes(z.stderr)
        cmds[n]=dict(exit=z.returncode,stdout=ident(z.stdout),stderr=ident(z.stderr));assert z.returncode==0,n;return z.stdout
    try:
        core=a.core_compiler.resolve(strict=True);comp=a.compiler_dir.resolve(strict=True);dc=comp/"compiler-rebuilt-2";q=disjoint.validate_compiler(comp)
        baseline=o/"fresh-typed";run("fresh-typed",[sys.executable,"-I","-S","-B",ROOT/"tests/linux_migrate_fallback_route_v1_run.py","--core-compiler",core,"--compiler-dir",comp,"--upstream-dir",a.upstream_dir.resolve(strict=True),"--output",baseline])
        base=json.loads((baseline/"report.json").read_bytes());assert base["status"]=="PASS" and base["stack"]["raw_synchronous_bytes"]==5544
        r["old_typed"]={x:base[x] for x in ("status","typed_graph","comparison","gate_refusals","semantic_mutants","stack")}
        raw=SRC.read_bytes();r["source"]=ident(raw);r["harnesses"]={x.relative_to(ROOT).as_posix():ident(x.read_bytes()) for x in (Path(__file__).resolve(),ROOT/"tests/linux_migrate_fallback_route_fused_v2_stack.c",Path(compare.__file__))}
        def compile(n,src):
            two=[run(n+"-compile-"+str(i),[dc],input=src,env={"PATH":""}) for i in range(2)]
            assert two[0]==two[1] and all(cmds[n+"-compile-"+str(i)]["stderr"]["bytes"]==0 for i in range(2))
            obj=o/(n+".o");obj.write_bytes(two[0])
            assert not run(n+"-undefined",["nm","-u",obj]).strip() and not any(v["size"] for v in elf(two[0])["sections"].values() if v["type"] in (4,9))
            return obj
        def graph(n,obj):
            d=o/n;d.mkdir();sha=ident(obj.read_bytes())["sha256"];g=admit_and_link(core,d,[obj],exported="native_linux_migrate_fallback_route_v1",expected_object_sha256=[sha]);(d/"graph-private.json").write_text(json.dumps(g,indent=2))
            pre=g["prelink"];assert (pre["code"],pre["objects"],pre["records"],pre["relocations"],pre["object_capacity"])==(0,1,1,0,24);path=Path(g["linked"]["path"])
            assert text(obj.read_bytes())==text(path.read_bytes())
            return path,{k:pre[k] for k in ("code","objects","records","relocations","object_capacity","profile","admitted_object_sha256","immutable_link_inputs","complete_readonly_input_unchanged","input_sha256","output_sha256","workspace_sha256")}
        obj=compile("fused",raw);r["abi"]=abi_records(obj);assert len(r["abi"])==1 and r["abi"][0]["parameters"]==[6]
        lib,r["typed_graph"]=graph("positive",obj)
        # Original graph remains a distinct two-object provider caller.
        oldlib=baseline/"positive/linked/native_linux_migrate_fallback_route_v1.so";old=compare.native(oldlib);f=compare.native(lib)
        run("original-c-consumers",[sys.executable,"-I","-S","-B",ROOT/"tests/linux_migrate_fallback_route_v1_compare.py","--route",lib,"--provider",baseline/"fresh-provider/native.so","--dma32",baseline/"dma32.so","--no-dma32",baseline/"no-dma32.so","--output",o/"comparison.json"])
        r["comparison"]=json.loads((o/"comparison.json").read_bytes());assert r["comparison"]==base["comparison"]
        count=0
        with (o/"corpus.bin").open("wb") as corpus:
            for row in compare.cases():
                b=C.create_string_buffer(row);want=compare.model(row);assert old(b,len(row))==f(b,len(row))==want
                corpus.write(struct.pack("<QQ",len(row),want)+row);count+=1
        assert count==r["comparison"]["actual_native_route_calls"];r["actual_old_new_native_calls_per_arm"]=count
        ctrl=o/"gate-controls";ctrl.mkdir();_,gate,receipt=load_gate(ctrl,core)
        p=obj.read_bytes();mut=bytearray(p);i=elf(p)["sections"][".hia.abi"]["offset"];mut[i]^=1
        r["gate_refusals"]={}
        for n,parts,want in (("duplicate",[p,p],9),("corrupt-abi-magic",[bytes(mut)],5)):
            payload=bundle(parts);code,ans,work=gate_call(gate,payload);assert code==want and ans==b"\xa5"*256
            for suffix,x in (("bundle",payload),("answer",ans),("workspace",work)):(ctrl/(n+"."+suffix)).write_bytes(x)
            r["gate_refusals"][n]=dict(code=code,output_untouched=True,bundle=ident(payload),answer=ident(ans),workspace=ident(work))
        muts={"ignore-dma-config":(b"bool.and(start__nf,start__smaller)",b"bool.and(start__nofrag,start__smaller)"),
            "wrong-noclaim-threshold":(b"compare.lt(loop__ord,loop__threshold)",b"compare.le(loop__ord,loop__threshold)"),
            "wrong-first-migratetype":(b"select(start__reclaimable,start__z,start__two)",b"select(start__reclaimable,start__two,start__z)"),
            "wrong-second-migratetype":(b"select(start__movable,start__z,start__one)",b"select(start__movable,start__one,start__z)"),
            "wrong-empty":(b"compare.eq(row__nr,row__z2)",b"compare.ne(row__nr,row__z2)"),
            "wrong-found-priority":(b"select(eligible__fa,eligible__first,eligible__second)",b"select(eligible__fa,eligible__second,eligible__first)"),
            "wrong-visited-count":(b"int.add.wrap(loop__lc,loop__one)",b"int.add.wrap(loop__lc,loop__lc)"),
            "wrong-mask-domain":(b'm_word__m_word__m_word__maxm:u64 = const() {"value":63}',b'm_word__m_word__m_word__maxm:u64 = const() {"value":64}')}
        r["semantic_mutants"]={}
        for n,(needle,new) in muts.items():
            assert raw.count(needle)==1;badobj=compile(n,raw.replace(needle,new));bad,binding=graph("mutant-"+n,badobj);fn=compare.native(bad)
            for row in compare.cases():
                b=C.create_string_buffer(row);want=compare.model(row);got=fn(b,len(row))
                if got!=want:
                    assert old(b,len(row))==want;r["semantic_mutants"][n]=dict(status="DETECTED",typed_graph=binding,old=want,mutant=got,input=row.hex());break
            else:raise AssertionError(n)
        e=elf(lib.read_bytes());t=e["sections"][".text"];d=stack.decode(t["data"],t["address"],shutil.which("objdump"));sy={n:z["value"] for n,z in e["symbols"].items()};an=stack.Analyzer(d,[(t["address"],t["address"]+t["size"])],sy,-1,16384)
        b=an.function(sy["native_linux_migrate_fallback_route_v1"]);bound=3*(b["bytes"]+8)+4096;assert bound<=16384
        r["stack"]=dict(raw=b["bytes"],conservative=bound,capacity=16384,margin=16384-bound,actual_kernel_callchain_qualified=False)
        exe=o/"stack";run("stack-compile",["gcc","-O2","-std=gnu11","-Wall","-Wextra","-Werror","-pthread",ROOT/"tests/linux_migrate_fallback_route_fused_v2_stack.c","-o",exe,"-ldl"])
        r["actual_protected_thread"]=json.loads(run("stack-test",["sh","-c",'ulimit -c 0; exec "$@"',"guard",exe,lib,o/"corpus.bin"]))
        assert r["actual_protected_thread"]==dict(status="PASS",actual_native_calls=count,actual_stack_bytes=16384,caller_reserve_bytes_verified=4096,actual_guard_faults=2,read_only_corpus=True)
        groups={"all":[],"claim":[],"steal":[]}
        for row in compare.cases():
            b=C.create_string_buffer(row);pair=(b,len(row));groups["all"].append(pair)
            if len(row)==240:
                mode=int.from_bytes(row[:8],"little")
                if mode in (0,1):groups["claim" if not mode else "steal"].append(pair)
        r["host_wall_clock_ns"]={}
        for name,items in groups.items():
            timings={"typed":[],"fused":[]};funcs={"typed":old,"fused":f};checks={}
            for fn in funcs.values():
                for b,n in items:fn(b,n)
            for i in range(6):
                order=("typed","fused") if i%2==0 else ("fused","typed")
                for k in order:
                    fn=funcs[k];start=time.perf_counter_ns();x=0
                    for b,n in items:x^=fn(b,n)
                    timings[k].append(time.perf_counter_ns()-start)
                    if k in checks:assert checks[k]==x
                    else:checks[k]=x
            assert checks["typed"]==checks["fused"];r["host_wall_clock_ns"][name]=dict(cases=len(items),runs=timings,median={k:statistics.median(x) for k,x in timings.items()})
        assert SRC.read_bytes()==raw and disjoint.validate_compiler(comp)==q;r["status"]="PASS"
    finally:(o/"report.json").write_text(json.dumps(r,indent=2,sort_keys=True)+"\n")
    print(r["status"],r["comparison"],r["stack"],r["actual_protected_thread"],{k:x["median"] for k,x in r["host_wall_clock_ns"].items()})
if __name__=="__main__":main()
