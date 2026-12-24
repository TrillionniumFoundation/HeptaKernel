#!/usr/bin/env python3
"""Original FIELD_MAX constant numeric masks."""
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
import linux_field_max_constant_values_v1_compare as compare
SRC=ROOT/"src/linux_field_shape_values_v1.hepta";PROVIDER=ROOT/"src/linux_math64_div_scalar_v1.hepta";FIX=ROOT/"tests/fixtures/linux_field_max_constant_values_v1";LOCK=ROOT/"compatibility/native-linux-field-max-constant-values-v1-source-lock.json"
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
        lock=json.loads(LOCK.read_bytes());r["source_lock"]=ident(LOCK.read_bytes());r["existing_provider_sources"]=lock["existing_providers"];up={}
        for path,row in lock["source_files"].items():
            u=a.upstream_dir/row["local_name"];b=u.read_bytes();assert ident(b)=={k:row[k] for k in ("bytes","sha256")} and run("original-"+u.name+"-blob",["git","hash-object",u]).decode().strip()==row["git_blob"];up[path]=b
        for name,row in lock["exact_excerpts"].items():
            b=(FIX/name).read_bytes();assert ident(b)==row and any(b in x for x in up.values())
        r["original_source_files"]=lock["source_files"];r["exact_excerpts"]=lock["exact_excerpts"]
        comp=a.compiler_dir.resolve(strict=True);q=disjoint.validate_compiler(comp);compiler=comp/"compiler-rebuilt-2";core=a.core_compiler.resolve(strict=True);raw=SRC.read_bytes();r["compiler"]=ident(compiler.read_bytes())
        def compile(n,src):
            two=[run(n+"-compiler-"+str(i),[compiler],input=src,env={"PATH":""}) for i in range(2)]
            assert two[0]==two[1] and all(cmds[n+"-compiler-"+str(i)]["stderr"]["bytes"]==0 for i in range(2));obj=o/(n+".o");obj.write_bytes(two[0]);return obj
        def graph(n,objs):
            d=o/n;d.mkdir();g=admit_and_link(core,d,objs,exported=compare.NAME,expected_object_sha256=[ident(x.read_bytes())["sha256"] for x in objs]);(d/"graph-private.json").write_text(json.dumps(g,indent=2));pre=g["prelink"]
            assert (pre["code"],pre["objects"],pre["records"],pre["relocations"],pre["object_capacity"])==(0,2,8,1,24)
            return Path(g["linked"]["path"]),{k:pre[k] for k in ("code","objects","records","relocations","object_capacity","profile","admitted_object_sha256","immutable_link_inputs","complete_readonly_input_unchanged","input_sha256","output_sha256","workspace_sha256")}
        providers=[];pbytes={}
        for name,pbind in lock["existing_providers"].items():
            path=ROOT/pbind["path"];pb=path.read_bytes();assert ident(pb)==pbind["source"] and run("provider-"+name+"-blob",["git","hash-object",path]).decode().strip()==pbind["git_blob"]
            obj=compile(name,pb);assert ident(obj.read_bytes())==pbind["object"];providers.append(obj);pbytes[name]=pb
        assert raw==pbytes["shape"];linked,r["typed_graph"]=graph("positive",providers);fs=compare.native(linked);r["typed_abi"]=[abi_records(p) for p in providers];r["source_objects"]={name:dict(source=ident(pbytes[name]),object=ident(obj.read_bytes())) for name,obj in zip(lock["existing_providers"],providers)}
        e=elf(linked.read_bytes());t=e["sections"][".text"];base=C.cast(fs,C.c_void_p).value-e["symbols"][compare.NAME]["value"];assert C.string_at(base+t["address"],t["size"])==t["data"]
        literal=o/"literal_cases.inc";lines=["uint64_t original(uint64_t idx){switch(idx){"]
        for i,(w,h,l) in enumerate(compare.intervals()):
            f=sum(2**j for j in range(l,h+1));expr=f"FIELD_MAX((uint{w}_t)0x{f:x}ULL)"
            lines.append(f'case {i}: _Static_assert(__builtin_types_compatible_p(typeof({expr}),uint{w}_t),"original result type");return {expr};')
        lines += ["}abort();}"];literal.write_text("\n".join(lines)+"\n")
        original=o/"original.so";flags=["-shared","-fPIC","-O2","-Wall","-Wextra","-Werror","-fsanitize=undefined","-fno-sanitize-recover=undefined","-I",str(o)]
        run("original-compile",["gcc",*flags,FIX/"oracle.c","-o",original]);r["original_c"]=dict(flags=flags[:-1]+["<generated-literal-directory>"],library=ident(original.read_bytes()),literal_source=ident(literal.read_bytes()))
        run("compare",[sys.executable,"-I","-S","-B",Path(compare.__file__),"--native",linked,"--original",original,"--output",o/"comparison.json","--corpus",o/"corpus.bin"]);r["comparison"]=json.loads((o/"comparison.json").read_bytes())
        r["original_compile_refusals"]=[]
        for name,expr,diagnostic in (("zero","FIELD_MAX(0ULL)","mask is zero"),("noncontiguous","FIELD_MAX(5ULL)","BUILD_BUG_ON failed"),("nonconstant","FIELD_MAX(variable)","mask is not constant")):
            objfile=o/(name+".o");z=subprocess.run(["gcc","-O2","-Wall","-Wextra","-Werror","-DCONTROL="+expr,"-c",str(FIX/"oracle.c"),"-o",str(objfile)],capture_output=True,timeout=10);assert z.returncode!=0 and diagnostic.encode() in z.stderr and not objfile.exists()
            (o/(name+".stderr")).write_bytes(z.stderr);r["original_compile_refusals"].append(dict(expression=expr,exit=z.returncode,diagnostic=diagnostic,stderr=ident(z.stderr)))
        ctrl=o/"gate-controls";ctrl.mkdir();_,gate,_=load_gate(ctrl,core);parts=[p.read_bytes() for p in providers];mut=bytearray(parts[1]);mut[elf(parts[1])["sections"][".hia.abi"]["offset"]]^=1;r["gate_refusals"]={}
        for n,pt,want in (("missing-provider",[parts[1]],10),("duplicate",[parts[0],parts[0],parts[1]],9),("corrupt-abi",[parts[0],bytes(mut)],5)):
            payload=bundle(pt);code,ans,work=gate_call(gate,payload);assert code==want and ans==b"\xa5"*256
            for ext,z in (("bundle",payload),("answer",ans),("workspace",work)):(ctrl/(n+"."+ext)).write_bytes(z)
            r["gate_refusals"][n]=dict(code=code,output_untouched=True,bundle=ident(payload),answer=ident(ans),workspace=ident(work))
        r["semantic_mutants"]={};cs=compare.oracle(original)
        def detect(n,fn,g,obj):
            for idx,f,want in compare.cases():
                got=fn(2,f)
                if got!=want:
                    assert fs(2,f)==want and (idx is None or cs(idx)==want)
                    r["semantic_mutants"][n]=dict(status="DETECTED",typed_graph=g,mutant_object=ident(obj.read_bytes()),mask=f,expected=want,observed=got);return
            raise AssertionError(n)
        old=b"call(nf,nl)";new=b"call(nl,nf)";assert raw.count(old)==1
        bad=compile("wrong-shape",raw.replace(old,new));badlib,g=graph("wrong-shape-graph",[providers[0],bad]);detect("wrong-shape",compare.native(badlib),g,bad)
        pb=pbytes["div"];old=b'  q:u64 = int.div.checked(n,d)\n  ret(q)';new=b'  q:u64 = int.add.wrap(n,d)\n  ret(q)';assert pb.count(old)==1
        bad=compile("wrong-div",pb.replace(old,new));badlib,g=graph("wrong-div-graph",[bad,providers[1]]);detect("wrong-div",compare.native(badlib),g,bad)
        e=elf(linked.read_bytes());t=e["sections"][".text"];sy={n:z["value"] for n,z in e["symbols"].items()};ins=stack.decode(t["data"],t["address"],shutil.which("objdump"))
        def safe(x):return x.operation=="div" and (x.raw,x.operands)==(bytes.fromhex("48f7f1"),"rcx")
        ext=[x for x in ins.values() if x.operation=="div"];assert ext and all(safe(x) for x in ext)
        assert not safe(stack.Instruction(0,bytes.fromhex("48f7f4"),"div","rsp")) and not safe(stack.Instruction(0,bytes.fromhex("48f731"),"div","QWORD PTR [rcx]"))
        r["stack_decoder_extension"]=dict(encoding="48f7f1",operands="rcx",actual_occurrences=len(ext),negative_memory_sp_refused=True,shared_analyzer_unchanged=True)
        stack.ORDINARY=stack.ORDINARY|{"div"}
        an=stack.Analyzer(ins,[(t["address"],t["address"]+t["size"])],sy,-1,16384);r["stack"]={}
        for name in (compare.NAME,):
            b=an.function(sy[name]);bound=3*(b["bytes"]+8)+4096;assert b["return_sites"];r["stack"][name]=dict(raw=b["bytes"],conservative=bound,capacity=16384,strict_gate="PASS" if bound<=16384 else "HOLD",kernel_deployment_qualified=False)
        exe=o/"stack";run("stack-compile",["gcc","-O2","-std=gnu11","-Wall","-Wextra","-Werror","-pthread",ROOT/"tests/linux_field_shape_values_v1_stack.c","-o",exe,"-ldl"])
        r["actual_protected_thread"]=json.loads(run("stack-test",["sh","-c",'ulimit -c 0; exec "$@"',"guard",exe,linked,o/"corpus.bin"]));assert r["actual_protected_thread"]==dict(status="PASS",actual_native_calls=r["comparison"]["actual_native_calls"],actual_stack_bytes=16384,caller_reserve_bytes_verified=4096,actual_guard_faults=2,read_only_corpus=True)
        assert disjoint.validate_compiler(comp)==q and raw==SRC.read_bytes()
        for name,pbind in lock["existing_providers"].items():assert (ROOT/pbind["path"]).read_bytes()==pbytes[name]
        r["harnesses"]={x.relative_to(ROOT).as_posix():ident(x.read_bytes()) for x in (Path(__file__).resolve(),Path(compare.__file__),FIX/"oracle.c",ROOT/"tests/linux_field_shape_values_v1_stack.c",SRC)};r["status"]="PASS" if all(x["strict_gate"]=="PASS" for x in r["stack"].values()) else "PASS_BEHAVIOR_STACK_HOLD"
    finally:(o/"report.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(r["status"],r["comparison"],r["stack"])
if __name__=="__main__":main()
