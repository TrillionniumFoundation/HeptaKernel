#!/usr/bin/env python3
"""Stack-bounded packed PCP feedback versus original unchanged provider."""
import argparse,ctypes as C,hashlib,json,shutil,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import bootstrap_hia_link_disjoint as disjoint
from build_hia_linux_vfs_dispatch import admit_and_link
from hia_view_prelink24 import load_gate
from hia_link_scalar_support import gate_call
from hia_link_views_support import bundle,abi_records
from virtio_blk_legacy_support import elf
import check_disk_init_boot_stack as stack
import linux_nr_pcp_high_packed_v2_compare as compare
SRC=ROOT/"src/linux_nr_pcp_high_packed_v2.hepta"
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def text(b):return elf(b)["sections"][".text"]["data"]
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__)
    for x in ("core-compiler","compiler-dir","upstream-dir","output"):p.add_argument("--"+x,type=Path,required=True)
    a=p.parse_args();o=a.output.resolve();assert a.output==o and not o.is_relative_to(ROOT);o.mkdir()
    r=dict(status="FAIL",full_linux_acceptance="HOLD",production_changed=False,live_pcp_or_zone_access=False,distinct_packed_abi=True);cmds={};r["commands"]=cmds
    def run(n,args,**kw):
        z=subprocess.run(list(map(str,args)),cwd=ROOT,capture_output=True,timeout=240,**kw);(o/(n+".stdout")).write_bytes(z.stdout);(o/(n+".stderr")).write_bytes(z.stderr)
        cmds[n]=dict(exit=z.returncode,stdout=ident(z.stdout),stderr=ident(z.stderr));assert z.returncode==0,n;return z.stdout
    try:
        comp=a.compiler_dir.resolve(strict=True);q=disjoint.validate_compiler(comp);compiler=comp/"compiler-rebuilt-2";core=a.core_compiler.resolve(strict=True);raw=SRC.read_bytes();r["compiler"]=ident(compiler.read_bytes())
        fresh=o/"fresh-old";run("full-original-replay",[sys.executable,"-I","-S","-B",ROOT/"tests/linux_nr_pcp_high_proposal_v1_run.py","--core-compiler",core,"--compiler-dir",comp,"--upstream-dir",a.upstream_dir.resolve(strict=True),"--output",fresh])
        old=json.loads((fresh/"report.json").read_bytes());ref=json.loads((ROOT/"docs/evidence/native-linux-nr-pcp-high-proposal-v1.json").read_bytes())
        assert old["status"]=="PASS" and old["source_object"]==ref["source_object"] and old["comparison"]==ref["comparison"] and old["stack"]==ref["stack"]
        r["fresh_exact_old"]={k:old[k] for k in ("status","source_lock","source_object","comparison","stack","actual_protected_thread","original_source_files","exact_excerpts","typed_abi")}
        oldlib=fresh/"positive/linked/native_linux_nr_pcp_high_proposal_v1.so"
        def compile(n,src):
            two=[run(n+"-compiler-"+str(i),[compiler],input=src,env={"PATH":""}) for i in range(2)]
            assert two[0]==two[1] and all(cmds[n+"-compiler-"+str(i)]["stderr"]["bytes"]==0 for i in range(2))
            obj=o/(n+".o");obj.write_bytes(two[0]);assert not run(n+"-undefined",["nm","-u",obj]).strip();return obj
        def graph(n,obj):
            d=o/n;d.mkdir();g=admit_and_link(core,d,[obj],exported=compare.EX,expected_object_sha256=[ident(obj.read_bytes())["sha256"]]);(d/"graph-private.json").write_text(json.dumps(g,indent=2));pre=g["prelink"]
            assert (pre["code"],pre["objects"],pre["records"],pre["relocations"],pre["object_capacity"])==(0,1,1,0,24)
            path=Path(g["linked"]["path"]);assert text(path.read_bytes())==text(obj.read_bytes())
            return path,{k:pre[k] for k in ("code","objects","records","relocations","object_capacity","profile","admitted_object_sha256","immutable_link_inputs","complete_readonly_input_unchanged","input_sha256","output_sha256","workspace_sha256")}
        obj=compile("packed",raw);linked,r["typed_graph"]=graph("positive",obj);f=compare.native(linked);r["typed_abi"]=abi_records(obj);r["source_object"]=dict(source=ident(raw),object=ident(obj.read_bytes()),library=ident(linked.read_bytes()))
        e=elf(linked.read_bytes());t=e["sections"][".text"];base=C.cast(f,C.c_void_p).value-e["symbols"][compare.EX]["value"];assert C.string_at(base+t["address"],t["size"])==t["data"]
        args=[sys.executable,"-B",Path(compare.__file__),"--native",linked,"--old",oldlib,"--output",o/"comparison.json","--corpus",o/"corpus.bin"]
        for scale in range(7):args.extend(["--scale-"+str(scale),fresh/("scale-"+str(scale)+".so")])
        run("compare",args);r["comparison"]=json.loads((o/"comparison.json").read_bytes())
        ctrl=o/"gate-controls";ctrl.mkdir();_,gate,_=load_gate(ctrl,core);b=obj.read_bytes();mut=bytearray(b);mut[elf(b)["sections"][".hia.abi"]["offset"]]^=1;r["gate_refusals"]={}
        for n,parts,want in (("duplicate",[b,b],9),("corrupt-abi",[bytes(mut)],5)):
            payload=bundle(parts);code,ans,work=gate_call(gate,payload);assert code==want and ans==b"\xa5"*256
            for ext,z in (("bundle",payload),("answer",ans),("workspace",work)):(ctrl/(n+"."+ext)).write_bytes(z)
            r["gate_refusals"][n]=dict(code=code,output_untouched=True,bundle=ident(payload),answer=ident(ans),workspace=ident(work))
        muts={"ignore-reserved":(b"compare.eq(start__reserved,start__zero)",b"compare.ge(start__reserved,start__zero)"),"ignore-control-width":(b"compare.le(start__ctl,start__byte)",b"compare.ge(start__ctl,start__byte)"),"integer-bound":(b"compare.le(start__v3,start__maxint)",b"compare.lt(start__v3,start__maxint)"),"wrong-clamp":(b"compare.lt(evaluate__old,evaluate__min)",b"compare.gt(evaluate__old,evaluate__min)"),"free-shift-bound":(b"compare.le(fscaled,imax)",b"compare.lt(fscaled,imax)"),"reclaim-shift-bound":(b"compare.le(rscaled,imax)",b"compare.ge(rscaled,imax)"),"wrong-free-validity-priority":(b"select(free,fvalid,v2)",b"select(free,v2,fvalid)"),"wrong-below-validity":(b"select(below,trueval,gvalid)",b"select(below,gvalid,trueval)"),"wrong-short-sign":(b"compare.ge(evaluate__f,sign)",b"compare.lt(evaluate__f,sign)"),"wrong-free-max":(b"bool.and(pos,greater)",b"bool.or(pos,greater)"),"wrong-grow-threshold":(b"compare.ge(evaluate__count,h)",b"compare.gt(evaluate__count,h)"),"wrong-free-precedence":(b"select(free,z,t2)",b"select(free,t2,z)"),"wrong-zero-precedence":(b"select(empty,z,t3)",b"select(empty,t3,z)"),"wrong-fixed-precedence":(b"select(fixed,h,n0)",b"select(fixed,n0,h)"),"wrong-output":(b"select(m0,retv,newv)",b"select(m0,newv,retv)")}
        r["semantic_mutants"]={}
        for n,(oldtext,new) in muts.items():
            assert raw.count(oldtext)==1;bad=compile(n,raw.replace(oldtext,new));assert text(bad.read_bytes())!=text(obj.read_bytes());badlib,g=graph(n+"-graph",bad);fn=compare.native(badlib)
            for row in compare.cases():
                want=compare.model(row);got=fn(*row)
                if got!=want:
                    assert f(*row)==want;r["semantic_mutants"][n]=dict(status="DETECTED",typed_graph=g,mutant_object=ident(bad.read_bytes()),row=row,expected=want,observed=got);break
            else:raise AssertionError(n)
        e=elf(obj.read_bytes());t=e["sections"][".text"];sy={n:z["value"] for n,z in e["symbols"].items()};an=stack.Analyzer(stack.decode(t["data"],t["address"],shutil.which("objdump")),[(t["address"],t["address"]+t["size"])],sy,-1,16384);b=an.function(sy[compare.EX]);bound=3*(b["bytes"]+8)+4096;assert b["return_sites"] and bound<=16384;r["stack"]=dict(raw=b["bytes"],conservative=bound,capacity=16384,strict_gate="PASS",kernel_deployment_qualified=False)
        exe=o/"stack";run("stack-compile",["gcc","-O2","-std=gnu11","-Wall","-Wextra","-Werror","-pthread",ROOT/"tests/linux_nr_pcp_high_packed_v2_stack.c","-o",exe,"-ldl"])
        r["actual_protected_thread"]=json.loads(run("stack-test",["sh","-c",'ulimit -c 0; exec "$@"',"guard",exe,linked,o/"corpus.bin"]));assert r["actual_protected_thread"]==dict(status="PASS",actual_native_calls=r["comparison"]["actual_new_packed_calls"],actual_stack_bytes=16384,caller_reserve_bytes_verified=4096,actual_guard_faults=2,read_only_corpus=True)
        assert disjoint.validate_compiler(comp)==q and raw==SRC.read_bytes();r["harnesses"]={x.relative_to(ROOT).as_posix():ident(x.read_bytes()) for x in (Path(__file__).resolve(),Path(compare.__file__),ROOT/"tests/linux_nr_pcp_high_packed_v2_stack.c",SRC)};r["status"]="PASS"
    finally:(o/"report.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(r["status"],r["comparison"],r["stack"])
if __name__=="__main__":main()
