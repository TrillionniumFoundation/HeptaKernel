#!/usr/bin/env python3
"""Original copied 128-bit interval arithmetic."""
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
import linux_mask_interval128_values_v1_compare as compare
SRC=ROOT/"src/linux_mask_interval128_values_v1.hepta";PROVIDER=ROOT/"src/linux_mask_interval_values_v1.hepta";FIX=ROOT/"tests/fixtures/linux_mask_interval128_values_v1";LOCK=ROOT/"compatibility/native-linux-mask-interval128-values-v1-source-lock.json"
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def text(b):return elf(b)["sections"][".text"]["data"]
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__)
    for x in ("core-compiler","compiler-dir","upstream-dir","output"):p.add_argument("--"+x,type=Path,required=True)
    a=p.parse_args();o=a.output.resolve();assert a.output==o and not o.is_relative_to(ROOT);o.mkdir()
    r=dict(status="FAIL",full_linux_acceptance="HOLD",production_changed=False,live_field_or_device_access=False);cmds={};r["commands"]=cmds
    def run(n,args,**kw):
        z=subprocess.run(list(map(str,args)),cwd=ROOT,capture_output=True,timeout=180,**kw);(o/(n+".stdout")).write_bytes(z.stdout);(o/(n+".stderr")).write_bytes(z.stderr)
        cmds[n]=dict(exit=z.returncode,stdout=ident(z.stdout),stderr=ident(z.stderr));assert z.returncode==0,n;return z.stdout
    try:
        lock=json.loads(LOCK.read_bytes());r["source_lock"]=ident(LOCK.read_bytes())
        old=lock["prior_source_lock"];p=ROOT/old["path"];assert ident(p.read_bytes())=={k:old[k] for k in ("bytes","sha256")}
        origin=json.loads(p.read_bytes());up={}
        for path,row in origin["source_files"].items():
            u=a.upstream_dir/row["local_name"];b=u.read_bytes();assert ident(b)=={k:row[k] for k in ("bytes","sha256")} and run("original-"+u.name+"-blob",["git","hash-object",u]).decode().strip()==row["git_blob"];up[path]=b
        for path,row in lock["original_excerpts"].items():
            b=(ROOT/path).read_bytes();assert ident(b)==row==origin["exact_excerpts"][Path(path).name] and any(b in x for x in up.values())
        pbind=lock["existing_provider"];pb=PROVIDER.read_bytes();assert ident(pb)==pbind["source"] and run("provider-blob",["git","hash-object",PROVIDER]).decode().strip()==pbind["git_blob"]
        r["existing_provider_source"]=pbind;r["prior_source_lock"]=old;r["original_excerpts"]=lock["original_excerpts"]
        comp=a.compiler_dir.resolve(strict=True);q=disjoint.validate_compiler(comp);compiler=comp/"compiler-rebuilt-2";core=a.core_compiler.resolve(strict=True);raw=SRC.read_bytes();r["compiler"]=ident(compiler.read_bytes())
        def compile(n,src):
            two=[run(n+"-compiler-"+str(i),[compiler],input=src,env={"PATH":""}) for i in range(2)]
            assert two[0]==two[1] and all(cmds[n+"-compiler-"+str(i)]["stderr"]["bytes"]==0 for i in range(2));obj=o/(n+".o");obj.write_bytes(two[0]);return obj
        def graph(n,objs):
            d=o/n;d.mkdir();g=admit_and_link(core,d,objs,exported=compare.NAME,expected_object_sha256=[ident(x.read_bytes())["sha256"] for x in objs]);(d/"graph-private.json").write_text(json.dumps(g,indent=2));pre=g["prelink"]
            assert (pre["code"],pre["objects"],pre["records"],pre["relocations"],pre["object_capacity"])==(0,2,3,1,24)
            return Path(g["linked"]["path"]),{k:pre[k] for k in ("code","objects","records","relocations","object_capacity","profile","admitted_object_sha256","immutable_link_inputs","complete_readonly_input_unchanged","input_sha256","output_sha256","workspace_sha256")}
        provider=compile("provider",pb);assert ident(provider.read_bytes())==pbind["object"];caller=compile("route",raw);linked,r["typed_graph"]=graph("positive",[provider,caller]);fs=compare.native(linked);r["typed_abi"]=[abi_records(provider),abi_records(caller)];r["source_objects"]={n:dict(source=ident(s),object=ident(p.read_bytes())) for n,s,p in (("provider",pb,provider),("caller",raw,caller))}
        e=elf(linked.read_bytes());t=e["sections"][".text"];base=C.cast(fs,C.c_void_p).value-e["symbols"][compare.NAME]["value"];assert C.string_at(base+t["address"],t["size"])==t["data"]
        r["original_c"]={}
        cmd=[sys.executable,"-I","-S","-B",Path(compare.__file__),"--native",linked,"--output",o/"comparison.json","--corpus",o/"corpus.bin"]
        for name,opt in (("o0","-O0"),("o2","-O2")):
            original=o/(name+".so");flags=["-shared","-fPIC",opt,"-Wall","-Wextra","-Werror","-fsanitize=undefined","-fno-sanitize-recover=undefined"]
            run(name+"-original-compile",["gcc",*flags,FIX/"oracle.c","-o",original]);r["original_c"][name]=dict(flags=flags,library=ident(original.read_bytes()));cmd.extend(["--original-"+name,original])
        run("compare",cmd);r["comparison"]=json.loads((o/"comparison.json").read_bytes())
        r["original_compile_controls"]=[]
        controls=(("bad-order","GENMASK_U128(3,4)",False),("bad-high","GENMASK_U128(128,0)",False),("bad-low","GENMASK_U128(127,-1)",False),("valid-full","GENMASK_U128(127,0)",True),("valid-cross","GENMASK_U128(64,63)",True),("valid-high","GENMASK_U128(127,127)",True))
        for name,expr,good in controls:
            objfile=o/(name+".o");z=subprocess.run(["gcc","-O2","-Wall","-Wextra","-Werror","-DCONTROL="+expr,"-c",str(FIX/"oracle.c"),"-o",str(objfile)],capture_output=True,timeout=10);assert (z.returncode==0)==good and objfile.exists()==good
            if not good:assert b"static assertion failed" in z.stderr or b"shift count" in z.stderr
            (o/(name+".stderr")).write_bytes(z.stderr);r["original_compile_controls"].append(dict(expression=expr,expected_success=good,exit=z.returncode,stderr=ident(z.stderr)))
        ctrl=o/"gate-controls";ctrl.mkdir();_,gate,_=load_gate(ctrl,core);pr=provider.read_bytes();cr=caller.read_bytes();mut=bytearray(cr);mut[elf(cr)["sections"][".hia.abi"]["offset"]]^=1;r["gate_refusals"]={}
        for n,parts,want in (("missing-provider",[cr],10),("duplicate",[pr,pr,cr],9),("corrupt-abi",[pr,bytes(mut)],5)):
            payload=bundle(parts);code,ans,work=gate_call(gate,payload);assert code==want and ans==b"\xa5"*256
            for ext,z in (("bundle",payload),("answer",ans),("workspace",work)):(ctrl/(n+"."+ext)).write_bytes(z)
            r["gate_refusals"][n]=dict(code=code,output_untouched=True,bundle=ident(payload),answer=ident(ans),workspace=ident(work))
        muts={"wrong-width":(b'width:u64 = const() {"value":128}',b'width:u64 = const() {"value":127}'),"wrong-mode":(b"compare.eq(m,zero)",b"compare.ne(m,zero)"),"wrong-cap":(b'cap:u64 = const() {"value":63}',b'cap:u64 = const() {"value":62}'),"wrong-floor":(b'floor:u64 = const() {"value":0}',b'floor:u64 = const() {"value":1}'),"wrong-high-adjust":(b"int.sub.wrap(bh,boundary)",b"int.sub.wrap(bh,bh)")}
        r["semantic_mutants"]={};cs=compare.oracle(o/"o2.so")
        def detect(n,fn,g,obj):
            for row in compare.cases():
                want=compare.model(*row);got=fn(*row)
                if got!=want:
                    assert fs(*row)==want
                    if row[0]<2 and row[2]<=row[1]<128:assert cs(*row)==want
                    r["semantic_mutants"][n]=dict(status="DETECTED",typed_graph=g,mutant_object=ident(obj.read_bytes()),row=row,expected=want,observed=got);return
            raise AssertionError(n)
        for n,(old,new) in muts.items():
            assert raw.count(old)==1;bad=compile(n,raw.replace(old,new));badlib,g=graph(n+"-graph",[provider,bad]);detect(n,compare.native(badlib),g,bad)
        old=b"bit.and(msb,lsb)";new=b"bit.or(msb,lsb)";assert pb.count(old)==1
        bad=compile("wrong-interval-provider",pb.replace(old,new));badlib,g=graph("wrong-provider-graph",[bad,caller]);detect("accepted-wrong-interval-provider",compare.native(badlib),g,bad)
        e=elf(linked.read_bytes());t=e["sections"][".text"];sy={n:z["value"] for n,z in e["symbols"].items()};ins=stack.decode(t["data"],t["address"],shutil.which("objdump"))
        an=stack.Analyzer(ins,[(t["address"],t["address"]+t["size"])],sy,-1,16384);r["stack"]={}
        for name in (compare.NAME,):
            b=an.function(sy[name]);bound=3*(b["bytes"]+8)+4096;assert b["return_sites"] and bound<=16384;r["stack"][name]=dict(raw=b["bytes"],conservative=bound,capacity=16384,strict_gate="PASS",kernel_deployment_qualified=False)
        exe=o/"stack";run("stack-compile",["gcc","-O2","-std=gnu11","-Wall","-Wextra","-Werror","-pthread",ROOT/"tests/linux_mask_interval128_values_v1_stack.c","-o",exe,"-ldl"])
        r["actual_protected_thread"]=json.loads(run("stack-test",["sh","-c",'ulimit -c 0; exec "$@"',"guard",exe,linked,o/"corpus.bin"]));assert r["actual_protected_thread"]==dict(status="PASS",actual_native_calls=r["comparison"]["actual_native_calls"],actual_stack_bytes=16384,caller_reserve_bytes_verified=4096,actual_guard_faults=2,read_only_corpus=True)
        assert disjoint.validate_compiler(comp)==q and raw==SRC.read_bytes() and pb==PROVIDER.read_bytes();r["harnesses"]={x.relative_to(ROOT).as_posix():ident(x.read_bytes()) for x in (Path(__file__).resolve(),Path(compare.__file__),FIX/"oracle.c",ROOT/"tests/linux_mask_interval128_values_v1_stack.c",SRC,PROVIDER)};r["status"]="PASS"
    finally:(o/"report.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(r["status"],r["comparison"],r["stack"])
if __name__=="__main__":main()
