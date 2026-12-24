#!/usr/bin/env python3
"""Original actual ILP32 mask macro comparison."""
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
import linux_mask_interval_ilp32_values_v1_compare as compare
SRC=ROOT/"src/linux_mask_interval_values_v1.hepta";FIX=ROOT/"tests/fixtures/linux_mask_interval_ilp32_values_v1";LOCK=ROOT/"compatibility/native-linux-mask-interval-ilp32-values-v1-source-lock.json"
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def text(b):return elf(b)["sections"][".text"]["data"]
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__)
    for x in ("core-compiler","compiler-dir","upstream-dir","qemu-i386","output"):p.add_argument("--"+x,type=Path,required=True)
    a=p.parse_args();o=a.output.resolve();assert a.output==o and not o.is_relative_to(ROOT);o.mkdir()
    r=dict(status="FAIL",full_linux_acceptance="HOLD",production_changed=False,live_bitmap_or_device_state_access=False);cmds={};r["commands"]=cmds
    def run(n,args,**kw):
        z=subprocess.run(list(map(str,args)),cwd=ROOT,capture_output=True,timeout=180,**kw);(o/(n+".stdout")).write_bytes(z.stdout);(o/(n+".stderr")).write_bytes(z.stderr)
        cmds[n]=dict(exit=z.returncode,stdout=ident(z.stdout),stderr=ident(z.stderr));assert z.returncode==0,n;return z.stdout
    try:
        lock=json.loads(LOCK.read_bytes());r["source_lock"]=ident(LOCK.read_bytes());pbind=lock["existing_provider"]
        old=lock["prior_source_lock"];p=ROOT/old["path"];assert ident(p.read_bytes())=={k:old[k] for k in ("bytes","sha256")}
        origin=json.loads(p.read_bytes());up={}
        for path,row in origin["source_files"].items():
            u=a.upstream_dir/row["local_name"];b=u.read_bytes();assert ident(b)=={k:row[k] for k in ("bytes","sha256")} and run("original-"+u.name+"-blob",["git","hash-object",u]).decode().strip()==row["git_blob"];up[path]=b
        for path,row in lock["original_excerpts"].items():
            b=(ROOT/path).read_bytes();assert ident(b)==row==origin["exact_excerpts"][Path(path).name] and any(b in x for x in up.values())
        assert ident(SRC.read_bytes())==pbind["source"] and run("provider-source-blob",["git","hash-object",SRC]).decode().strip()==pbind["git_blob"]
        qemu=a.qemu_i386.resolve(strict=True);assert ident(qemu.read_bytes())["sha256"]==lock["i386_qemu_sha256"];r["i386_qemu_binary"]=ident(qemu.read_bytes())
        r["existing_provider_source"]=pbind;r["prior_source_lock"]=old;r["original_excerpts"]=lock["original_excerpts"]
        comp=a.compiler_dir.resolve(strict=True);q=disjoint.validate_compiler(comp);compiler=comp/"compiler-rebuilt-2";core=a.core_compiler.resolve(strict=True);raw=SRC.read_bytes();r["compiler"]=ident(compiler.read_bytes())
        def compile(n,src):
            two=[run(n+"-compiler-"+str(i),[compiler],input=src,env={"PATH":""}) for i in range(2)]
            assert two[0]==two[1] and all(cmds[n+"-compiler-"+str(i)]["stderr"]["bytes"]==0 for i in range(2));obj=o/(n+".o");obj.write_bytes(two[0]);assert not run(n+"-undefined",["nm","-u",obj]).strip();return obj
        def graph(n,obj):
            d=o/n;d.mkdir();g=admit_and_link(core,d,[obj],exported=compare.NAME,expected_object_sha256=[ident(obj.read_bytes())["sha256"]]);(d/"graph-private.json").write_text(json.dumps(g,indent=2));pre=g["prelink"];assert (pre["code"],pre["objects"],pre["records"],pre["relocations"],pre["object_capacity"])==(0,1,1,0,24)
            path=Path(g["linked"]["path"]);assert text(path.read_bytes())==text(obj.read_bytes())
            return path,{k:pre[k] for k in ("code","objects","records","relocations","object_capacity","profile","admitted_object_sha256","immutable_link_inputs","complete_readonly_input_unchanged","input_sha256","output_sha256","workspace_sha256")}
        obj=compile("native",raw);assert ident(obj.read_bytes())==pbind["object"];linked,r["typed_graph"]=graph("positive",obj);fs=compare.native(linked);r["typed_abi"]=abi_records(obj);r["source_object"]=dict(source=ident(raw),object=ident(obj.read_bytes()),library=ident(linked.read_bytes()))
        e=elf(linked.read_bytes());t=e["sections"][".text"];base=C.cast(fs,C.c_void_p).value-e["symbols"][compare.NAME]["value"];assert C.string_at(base+t["address"],t["size"])==t["data"]
        rows=o/"rows.inc";run("compare",[sys.executable,"-I","-S","-B",Path(compare.__file__),"--native",linked,"--rows",rows,"--output",o/"comparison.json","--corpus",o/"corpus.bin"]);r["comparison"]=json.loads((o/"comparison.json").read_bytes());r["i386_rows_source"]=ident(rows.read_bytes())
        r["real_i386_c"]={}
        for n,opt,bad in (("o0","-O0",False),("o2","-O2",False),("wrong","-O2",True)):
            exe=o/(n+".elf");flags=["-m32","-ffreestanding","-fno-builtin","-fno-stack-protector","-fno-pie","-nostdlib","-static","-Wl,-e,_start",opt,"-Wall","-Wextra","-Werror",*(["-DWRONG_EXPECT"] if bad else [])]
            run(n+"-compile",["gcc",*flags,"-I",o,FIX/"oracle.c","-o",exe]);hdr=run(n+"-elf",["readelf","-Wh",exe]);assert b"ELF32" in hdr and b"Intel 80386" in hdr
            z=subprocess.run([str(qemu),str(exe)],capture_output=True,timeout=30);assert z.returncode==(1 if bad else 0) and not z.stdout and not z.stderr
            r["real_i386_c"][n]=dict(elf=ident(exe.read_bytes()),header=ident(hdr),flags=flags,exit=z.returncode,expected_wrong=bad,calls=0 if bad else r["comparison"]["actual_original_calls_per_successful_i386_build"])
        r["original_compile_controls"]=[]
        controls=(("bad-ul32","GENMASK(32,0)",False),("bad-u64","GENMASK_U64(64,0)",False),("bad-bit32","BIT_U32(32)",False),("bad-order","GENMASK_U32(1,2)",False),("valid-ul32","GENMASK(31,0)",True),("valid-ull64","GENMASK_ULL(63,0)",True))
        for name,expr,good in controls:
            objfile=o/(name+".o");z=subprocess.run(["gcc","-m32","-ffreestanding","-O2","-Wall","-Wextra","-Werror","-DCONTROL="+expr,"-c",str(FIX/"oracle.c"),"-o",str(objfile)],capture_output=True,timeout=10);assert (z.returncode==0)==good and objfile.exists()==good
            if not good:assert b"static assertion failed" in z.stderr or b"shift count" in z.stderr
            (o/(name+".stderr")).write_bytes(z.stderr);r["original_compile_controls"].append(dict(expression=expr,expected_success=good,exit=z.returncode,stderr=ident(z.stderr)))
        ctrl=o/"gate-controls";ctrl.mkdir();_,gate,_=load_gate(ctrl,core);b=obj.read_bytes();mut=bytearray(b);mut[elf(b)["sections"][".hia.abi"]["offset"]]^=1;r["gate_refusals"]={}
        for n,parts,want in (("duplicate",[b,b],9),("corrupt-abi",[bytes(mut)],5)):
            payload=bundle(parts);code,ans,work=gate_call(gate,payload);assert code==want and ans==b"\xa5"*256
            for ext,z in (("bundle",payload),("answer",ans),("workspace",work)):(ctrl/(n+"."+ext)).write_bytes(z)
            r["gate_refusals"][n]=dict(code=code,output_untouched=True,bundle=ident(payload),answer=ident(ans),workspace=ident(work))
        muts=[("wrong-width32",b'thirtytwo:u64 = const() {"value":32}',b'thirtytwo:u64 = const() {"value":64}'),("wrong-high-bound",b'compare.lt(high,width)',b'compare.le(high,width)')]
        r["semantic_mutants"]={}
        for n,old,new in muts:
            assert raw.count(old)==1;bad=compile(n,raw.replace(old,new));badlib,g=graph(n+"-graph",bad);fn=compare.native(badlib)
            for row in compare.cases():
                want=compare.model(*row);got=fn(*row)
                if got!=want:
                    assert fs(*row)==want
                    r["semantic_mutants"][n]=dict(status="DETECTED",typed_graph=g,mutant_object=ident(bad.read_bytes()),row=row,expected=want,observed=got);break
            else:raise AssertionError(n)
        e=elf(obj.read_bytes());t=e["sections"][".text"];sy={n:z["value"] for n,z in e["symbols"].items()};an=stack.Analyzer(stack.decode(t["data"],t["address"],shutil.which("objdump")),[(t["address"],t["address"]+t["size"])],sy,-1,16384);r["stack"]={}
        for name in (compare.NAME,):
            b=an.function(sy[name]);bound=3*(b["bytes"]+8)+4096;assert b["return_sites"] and bound<=16384;r["stack"][name]=dict(raw=b["bytes"],conservative=bound,capacity=16384,strict_gate="PASS",kernel_deployment_qualified=False)
        exe=o/"stack";run("stack-compile",["gcc","-O2","-std=gnu11","-Wall","-Wextra","-Werror","-pthread",ROOT/"tests/linux_mask_interval_values_v1_stack.c","-o",exe,"-ldl"])
        r["actual_protected_thread"]=json.loads(run("stack-test",["sh","-c",'ulimit -c 0; exec "$@"',"guard",exe,linked,o/"corpus.bin"]));assert r["actual_protected_thread"]==dict(status="PASS",actual_native_calls=r["comparison"]["actual_native_calls"],actual_stack_bytes=16384,caller_reserve_bytes_verified=4096,actual_guard_faults=2,read_only_corpus=True)
        assert disjoint.validate_compiler(comp)==q and raw==SRC.read_bytes();r["harnesses"]={x.relative_to(ROOT).as_posix():ident(x.read_bytes()) for x in (Path(__file__).resolve(),Path(compare.__file__),FIX/"oracle.c",ROOT/"tests/linux_mask_interval_values_v1_stack.c",SRC)};r["status"]="PASS"
    finally:(o/"report.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(r["status"],r["comparison"],r["stack"])
if __name__=="__main__":main()
