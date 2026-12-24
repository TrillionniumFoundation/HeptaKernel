#!/usr/bin/env python3
"""Original copied scalar mask composition."""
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
import linux_mask_shape_composed_values_v1_compare as compare
SRC=ROOT/"src/linux_mask_shape_composed_values_v1.hepta";PROVIDER=ROOT/"src/linux_math64_div_scalar_v1.hepta";FIX=ROOT/"tests/fixtures/linux_mask_shape_composed_values_v1";LOCK=ROOT/"compatibility/native-linux-mask-shape-composed-values-v1-source-lock.json"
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
        r["existing_provider_sources"]=lock["existing_providers"];r["prior_original_source_locks"]=lock["prior_source_locks"]
        for p,row in lock["original_excerpts"].items():assert ident((ROOT/p).read_bytes())==row
        for p,row in lock["prior_source_locks"].items():
            blob=(ROOT/p).read_bytes();assert ident(blob)==row
            d=json.loads(blob);up={}
            for path,x in d["source_files"].items():
                q=a.upstream_dir/x.get("local_name",Path(path).name);b=q.read_bytes()
                assert ident(b)=={k:x[k] for k in ("bytes","sha256")} and run("upstream-"+q.name,["git","hash-object",q]).decode().strip()==x["git_blob"];up[q.name]=b
            for name,x in d["exact_excerpts"].items():assert any(ident((ROOT/k).read_bytes())==x and (ROOT/k).read_bytes() in b for k in lock["original_excerpts"] if Path(k).name==name for b in up.values()),name
        comp=a.compiler_dir.resolve(strict=True);q=disjoint.validate_compiler(comp);compiler=comp/"compiler-rebuilt-2";core=a.core_compiler.resolve(strict=True);raw=SRC.read_bytes();r["compiler"]=ident(compiler.read_bytes())
        def compile(n,src):
            two=[run(n+"-compiler-"+str(i),[compiler],input=src,env={"PATH":""}) for i in range(2)]
            assert two[0]==two[1] and all(cmds[n+"-compiler-"+str(i)]["stderr"]["bytes"]==0 for i in range(2));obj=o/(n+".o");obj.write_bytes(two[0]);return obj
        def graph(n,objs):
            d=o/n;d.mkdir();g=admit_and_link(core,d,objs,exported=compare.NAME,expected_object_sha256=[ident(x.read_bytes())["sha256"] for x in objs]);(d/"graph-private.json").write_text(json.dumps(g,indent=2));pre=g["prelink"]
            assert (pre["code"],pre["objects"],pre["records"],pre["relocations"],pre["object_capacity"])==(0,4,12,3,24)
            return Path(g["linked"]["path"]),{k:pre[k] for k in ("code","objects","records","relocations","object_capacity","profile","admitted_object_sha256","immutable_link_inputs","complete_readonly_input_unchanged","input_sha256","output_sha256","workspace_sha256")}
        providers=[];pbytes={}
        for name,pbind in lock["existing_providers"].items():
            path=ROOT/pbind["path"];pb=path.read_bytes();assert ident(pb)==pbind["source"] and run("provider-"+name+"-blob",["git","hash-object",path]).decode().strip()==pbind["git_blob"]
            obj=compile(name,pb);assert ident(obj.read_bytes())==pbind["object"];providers.append(obj);pbytes[name]=pb
        caller=compile("route",raw);linked,r["typed_graph"]=graph("positive",providers+[caller]);fs=compare.native(linked);r["typed_abi"]=[abi_records(p) for p in providers+[caller]];r["source_objects"]={name:dict(source=ident(pbytes[name]),object=ident(obj.read_bytes())) for name,obj in zip(lock["existing_providers"],providers)};r["source_objects"]["caller"]=dict(source=ident(raw),object=ident(caller.read_bytes()))
        e=elf(linked.read_bytes());t=e["sections"][".text"];base=C.cast(fs,C.c_void_p).value-e["symbols"][compare.NAME]["value"];assert C.string_at(base+t["address"],t["size"])==t["data"]
        literal=o/"literal_cases.inc";lines=["uint64_t original(uint64_t mode, uint64_t index){switch(index){"]
        for idx,(w,h,l) in enumerate(compare.intervals()):
            expr=f"GENMASK_U{w}({h},{l})";lines.append(f"case {idx}:if(mode==0)return {expr};if(mode==1)return field_multiplier({expr});if(mode==2)return field_max({expr});break;")
        lines += ["}abort();}"];literal.write_text("\n".join(lines)+"\n")
        original=o/"original.so";flags=["-shared","-fPIC","-O2","-Wall","-Wextra","-Werror","-fsanitize=undefined","-fno-sanitize-recover=undefined","-I",str(o)]
        run("original-compile",["gcc",*flags,FIX/"oracle.c","-o",original]);r["original_c"]=dict(flags=flags[:-1]+["<generated-literal-directory>"],library=ident(original.read_bytes()),literal_source=ident(literal.read_bytes()))
        run("compare",[sys.executable,"-I","-S","-B",Path(compare.__file__),"--native",linked,"--original",original,"--output",o/"comparison.json","--corpus",o/"corpus.bin"]);r["comparison"]=json.loads((o/"comparison.json").read_bytes());cs=compare.oracle(original)
        ctrl=o/"gate-controls";ctrl.mkdir();_,gate,_=load_gate(ctrl,core);parts=[p.read_bytes() for p in providers];cr=caller.read_bytes();mut=bytearray(cr);mut[elf(cr)["sections"][".hia.abi"]["offset"]]^=1;r["gate_refusals"]={}
        for n,pt,want in (("missing-provider",parts[1:]+[cr],10),("duplicate",parts+[parts[0],cr],9),("corrupt-abi",parts+[bytes(mut)],5)):
            payload=bundle(pt);code,ans,work=gate_call(gate,payload);assert code==want and ans==b"\xa5"*256
            for ext,z in (("bundle",payload),("answer",ans),("workspace",work)):(ctrl/(n+"."+ext)).write_bytes(z)
            r["gate_refusals"][n]=dict(code=code,output_untouched=True,bundle=ident(payload),answer=ident(ans),workspace=ident(work))
        muts={"wrong-mode":(b"bool.or(islow,ismax)",b"bool.and(islow,ismax)"),"wrong-endpoints":(b"call(w,h,l)",b"call(w,l,h)"),"wrong-shape-mode":(b"call(nm,nb)",b"call(nb,nm)")}
        r["semantic_mutants"]={};legal={row:i for i,row in enumerate(compare.intervals())}
        def detect(n,fn,g,obj):
            for row in compare.cases():
                want=compare.model(*row);got=fn(*row)
                if got!=want:
                    assert fs(*row)==want
                    if want:assert cs(row[0],legal[row[1:]])==want
                    r["semantic_mutants"][n]=dict(status="DETECTED",typed_graph=g,mutant_object=ident(obj.read_bytes()),row=row,expected=want,observed=got);return
            raise AssertionError(n)
        for n,(old,new) in muts.items():
            assert raw.count(old)==1;bad=compile(n,raw.replace(old,new));badlib,g=graph(n+"-graph",providers+[bad]);detect(n,compare.native(badlib),g,bad)
        for name,old,new in (("interval",b"bit.and(msb,lsb)",b"bit.or(msb,lsb)"),("shape",b"call(nf,nl)",b"call(nl,nf)")):
            pb=pbytes[name];assert pb.count(old)==1;bad=compile("wrong-"+name,pb.replace(old,new));ps=providers[:];ps[list(lock["existing_providers"]).index(name)]=bad;badlib,g=graph("wrong-"+name+"-graph",ps+[caller]);detect("accepted-wrong-"+name,compare.native(badlib),g,bad)
        e=elf(linked.read_bytes());t=e["sections"][".text"];sy={n:z["value"] for n,z in e["symbols"].items()};ins=stack.decode(t["data"],t["address"],shutil.which("objdump"))
        # The fixed unsigned div provider uses register-only DIV rcx.
        # Extend this invocation only after checking every actual encoding.
        def safe(x):return x.operation=="div" and (x.raw,x.operands)==(bytes.fromhex("48f7f1"),"rcx")
        ext=[x for x in ins.values() if x.operation=="div"];assert ext and all(safe(x) for x in ext)
        assert not safe(stack.Instruction(0,bytes.fromhex("48f7f4"),"div","rsp"))
        assert not safe(stack.Instruction(0,bytes.fromhex("48f731"),"div","QWORD PTR [rcx]"))
        r["stack_decoder_extension"]=dict(encoding="48f7f1",operands="rcx",actual_occurrences=len(ext),negative_memory_sp_refused=True,shared_analyzer_unchanged=True)
        stack.ORDINARY=stack.ORDINARY|{"div"}
        an=stack.Analyzer(ins,[(t["address"],t["address"]+t["size"])],sy,-1,16384);r["stack"]={}
        for name in (compare.NAME,):
            b=an.function(sy[name]);bound=3*(b["bytes"]+8)+4096;assert b["return_sites"];r["stack"][name]=dict(raw=b["bytes"],conservative=bound,capacity=16384,strict_gate="PASS" if bound<=16384 else "HOLD",kernel_deployment_qualified=False)
        exe=o/"stack";run("stack-compile",["gcc","-O2","-std=gnu11","-Wall","-Wextra","-Werror","-pthread",ROOT/"tests/linux_mask_shape_composed_values_v1_stack.c","-o",exe,"-ldl"])
        r["actual_protected_thread"]=json.loads(run("stack-test",["sh","-c",'ulimit -c 0; exec "$@"',"guard",exe,linked,o/"corpus.bin"]));assert r["actual_protected_thread"]==dict(status="PASS",actual_native_calls=r["comparison"]["actual_native_calls"],actual_stack_bytes=16384,caller_reserve_bytes_verified=4096,actual_guard_faults=2,read_only_corpus=True)
        assert disjoint.validate_compiler(comp)==q and raw==SRC.read_bytes()
        for name,pbind in lock["existing_providers"].items():assert (ROOT/pbind["path"]).read_bytes()==pbytes[name]
        r["harnesses"]={x.relative_to(ROOT).as_posix():ident(x.read_bytes()) for x in (Path(__file__).resolve(),Path(compare.__file__),FIX/"oracle.c",ROOT/"tests/linux_mask_shape_composed_values_v1_stack.c",SRC)};r["status"]="PASS" if all(x["strict_gate"]=="PASS" for x in r["stack"].values()) else "PASS_BEHAVIOR_STACK_HOLD"
    finally:(o/"report.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(r["status"],r["comparison"],r["stack"])
if __name__=="__main__":main()
