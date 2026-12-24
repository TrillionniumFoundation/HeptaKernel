#!/usr/bin/env python3
"""Original generic EWMA copied value arithmetic."""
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
import linux_ewma_copied_values_v1_compare as compare
SRC=ROOT/"src/linux_ewma_copied_values_v1.hepta";FIX=ROOT/"tests/fixtures/linux_ewma_copied_values_v1";LOCK=ROOT/"compatibility/native-linux-ewma-copied-values-v1-source-lock.json"
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def text(b):return elf(b)["sections"][".text"]["data"]
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__)
    for x in ("core-compiler","compiler-dir","upstream-dir","output"):p.add_argument("--"+x,type=Path,required=True)
    a=p.parse_args();o=a.output.resolve();assert a.output==o and not o.is_relative_to(ROOT);o.mkdir()
    r=dict(status="FAIL",full_linux_acceptance="HOLD",production_changed=False,live_ewma_state_or_config_access=False);cmds={};r["commands"]=cmds
    def run(n,args,**kw):
        z=subprocess.run(list(map(str,args)),cwd=ROOT,capture_output=True,timeout=180,**kw);(o/(n+".stdout")).write_bytes(z.stdout);(o/(n+".stderr")).write_bytes(z.stderr)
        cmds[n]=dict(exit=z.returncode,stdout=ident(z.stdout),stderr=ident(z.stderr));assert z.returncode==0,n;return z.stdout
    try:
        lock=json.loads(LOCK.read_bytes());up={}
        for path,row in lock["source_files"].items():
            x=a.upstream_dir/Path(path).name;b=x.read_bytes();assert ident(b)=={k:row[k] for k in ("bytes","sha256")}
            assert run("blob-"+x.name,["git","hash-object",x]).decode().strip()==row["git_blob"];up[x.name]=b
        for name,row in lock["exact_excerpts"].items():
            b=(FIX/name).read_bytes();assert ident(b)==row and any(b in v for v in up.values()),name
        r["source_lock"]=ident(LOCK.read_bytes());r["original_source_files"]=lock["source_files"];r["exact_excerpts"]=lock["exact_excerpts"]
        comp=a.compiler_dir.resolve(strict=True);q=disjoint.validate_compiler(comp);compiler=comp/"compiler-rebuilt-2";core=a.core_compiler.resolve(strict=True);raw=SRC.read_bytes();r["compiler"]=ident(compiler.read_bytes())
        def compile(n,src):
            two=[run(n+"-compiler-"+str(i),[compiler],input=src,env={"PATH":""}) for i in range(2)]
            assert two[0]==two[1] and all(cmds[n+"-compiler-"+str(i)]["stderr"]["bytes"]==0 for i in range(2));obj=o/(n+".o");obj.write_bytes(two[0]);assert not run(n+"-undefined",["nm","-u",obj]).strip();return obj
        def graph(n,obj):
            d=o/n;d.mkdir();g=admit_and_link(core,d,[obj],exported=compare.ADD,expected_object_sha256=[ident(obj.read_bytes())["sha256"]]);(d/"graph-private.json").write_text(json.dumps(g,indent=2));pre=g["prelink"];assert (pre["code"],pre["objects"],pre["records"],pre["relocations"],pre["object_capacity"])==(0,1,3,0,24)
            path=Path(g["linked"]["path"]);assert text(path.read_bytes())==text(obj.read_bytes())
            return path,{k:pre[k] for k in ("code","objects","records","relocations","object_capacity","profile","admitted_object_sha256","immutable_link_inputs","complete_readonly_input_unchanged","input_sha256","output_sha256","workspace_sha256")}
        obj=compile("native",raw);linked,r["typed_graph"]=graph("positive",obj);fs=compare.native(linked);r["typed_abi"]=abi_records(obj);r["source_object"]=dict(source=ident(raw),object=ident(obj.read_bytes()),library=ident(linked.read_bytes()))
        e=elf(linked.read_bytes());t=e["sections"][".text"];base=C.cast(fs[0],C.c_void_p).value-e["symbols"][compare.ADD]["value"];assert C.string_at(base+t["address"],t["size"])==t["data"]
        # Instantiate each original compile-time macro profile exactly once.
        generated=o/"profiles.inc";rows=[]
        for p in range(31):
            for w in range(64):
                n=f"p{p}w{w}";rows.append(f"DECLARE_EWMA({n},{p},(1UL<<{w}))")
                rows.append(f"static uint64_t f_{n}(uint64_t i,uint64_t v,unsigned mode) {{ struct ewma_{n} e; ewma_{n}_init(&e); e.internal=i; if(mode==0) {{ ewma_{n}_add(&e,v); return e.internal; }} return ewma_{n}_read(&e); }}")
        rows.append("static profile_fn const profiles[] = {"+",".join(f"f_p{p}w{w}" for p in range(31) for w in range(64))+"};")
        generated.write_text("\n".join(rows)+"\n");r["generated_profile_instantiations"]=dict(count=31*64,**ident(generated.read_bytes()))
        original=o/"original.so";flags=["-shared","-fPIC","-O2","-Wall","-Wextra","-Werror","-fsanitize=undefined","-fno-sanitize-recover=undefined"];run("original-compile",["gcc",*flags,"-I",o,FIX/"oracle.c","-o",original]);r["original_c"]=dict(flags=flags,library=ident(original.read_bytes()));cs=compare.oracle(original)
        r["original_bad_compile_controls"]={}
        for n in ("BAD_PRECISION","BAD_WEIGHT"):
            z=subprocess.run(["gcc","-fsyntax-only","-Wall","-Wextra","-Werror","-D"+n,str(FIX/"oracle.c")],capture_output=True,timeout=20);assert z.returncode!=0 and b"static assertion failed" in z.stderr
            (o/(n+".stderr")).write_bytes(z.stderr);r["original_bad_compile_controls"][n]=dict(exit=z.returncode,diagnostic="static assertion failed",stderr=ident(z.stderr))
        run("compare",[sys.executable,"-I","-S","-B",Path(compare.__file__),"--native",linked,"--original",original,"--output",o/"comparison.json","--corpus",o/"corpus.bin"]);r["comparison"]=json.loads((o/"comparison.json").read_bytes())
        ctrl=o/"gate-controls";ctrl.mkdir();_,gate,_=load_gate(ctrl,core);b=obj.read_bytes();mut=bytearray(b);mut[elf(b)["sections"][".hia.abi"]["offset"]]^=1;r["gate_refusals"]={}
        for n,parts,want in (("duplicate",[b,b],9),("corrupt-abi",[bytes(mut)],5)):
            payload=bundle(parts);code,ans,work=gate_call(gate,payload);assert code==want and ans==b"\xa5"*256
            for ext,z in (("bundle",payload),("answer",ans),("workspace",work)):(ctrl/(n+"."+ext)).write_bytes(z)
            r["gate_refusals"][n]=dict(code=code,output_untouched=True,bundle=ident(payload),answer=ident(ans),workspace=ident(work))
        muts={"wrong-first-branch":(b"compare.eq(i,z)",b"compare.ne(i,z)"),"wrong-add-scale":(b"int.shl.checked(v,p)",b"int.shr.checked(v,p)"),"wrong-weight":(b"int.shl.checked(i,w)",b"int.shl.checked(i,p)"),"wrong-decay":(b"int.sub.wrap(shifted,i)",b"int.add.wrap(shifted,i)"),"wrong-numerator":(b"int.add.wrap(decay,scaled)",b"int.sub.wrap(decay,scaled)"),"wrong-mix-shift":(b"int.shr.checked(numerator,w)",b"int.shr.checked(numerator,p)"),"wrong-read":(b"int.shr.checked(i,p)",b"int.shl.checked(i,p)"),"wrong-profile-status":(b"select(both,one,z)",b"select(both,z,one)")}
        r["semantic_mutants"]={}
        for n,(old,new) in muts.items():
            assert raw.count(old)==1;bad=compile(n,raw.replace(old,new));badlib,g=graph(n+"-graph",bad);fn=compare.native(badlib)
            for mode,row in compare.cases():
                valid,want=compare.value(mode,row);got=compare.invoke(fn,mode,row)
                if got!=want:
                    assert compare.invoke(fs,mode,row)==want
                    if valid and mode<2:assert cs(*row,mode)==want
                    r["semantic_mutants"][n]=dict(status="DETECTED",typed_graph=g,mutant_object=ident(bad.read_bytes()),mode=mode,row=row,expected=want,observed=got);break
            else:raise AssertionError(n)
        e=elf(obj.read_bytes());t=e["sections"][".text"];sy={n:z["value"] for n,z in e["symbols"].items()};an=stack.Analyzer(stack.decode(t["data"],t["address"],shutil.which("objdump")),[(t["address"],t["address"]+t["size"])],sy,-1,16384);r["stack"]={}
        for name in (compare.ADD,compare.READ,compare.VALID):
            b=an.function(sy[name]);bound=3*(b["bytes"]+8)+4096;assert b["return_sites"] and bound<=16384;r["stack"][name]=dict(raw=b["bytes"],conservative=bound,capacity=16384,strict_gate="PASS",kernel_deployment_qualified=False)
        exe=o/"stack";run("stack-compile",["gcc","-O2","-std=gnu11","-Wall","-Wextra","-Werror","-pthread",ROOT/"tests/linux_ewma_copied_values_v1_stack.c","-o",exe,"-ldl"])
        r["actual_protected_thread"]=json.loads(run("stack-test",["sh","-c",'ulimit -c 0; exec "$@"',"guard",exe,linked,o/"corpus.bin"]));assert r["actual_protected_thread"]==dict(status="PASS",actual_native_calls=r["comparison"]["actual_native_calls"],actual_stack_bytes=16384,caller_reserve_bytes_verified=4096,actual_guard_faults=2,read_only_corpus=True)
        assert disjoint.validate_compiler(comp)==q and raw==SRC.read_bytes();r["harnesses"]={x.relative_to(ROOT).as_posix():ident(x.read_bytes()) for x in (Path(__file__).resolve(),Path(compare.__file__),FIX/"oracle.c",ROOT/"tests/linux_ewma_copied_values_v1_stack.c",SRC)};r["status"]="PASS"
    finally:(o/"report.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(r["status"],r["comparison"],r["stack"])
if __name__=="__main__":main()
