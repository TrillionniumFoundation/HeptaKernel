#!/usr/bin/env python3
"""Original bounded copied closest tuple arithmetic."""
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
import linux_closest_tuple_values_v1_compare as compare
SRC=ROOT/"src/linux_closest_tuple_values_v1.hepta";FIX=ROOT/"tests/fixtures/linux_closest_tuple_values_v1";LOCK=ROOT/"compatibility/native-linux-closest-tuple-values-v1-source-lock.json"
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def text(b):return elf(b)["sections"][".text"]["data"]
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__)
    for x in ("core-compiler","compiler-dir","upstream-dir","output"):p.add_argument("--"+x,type=Path,required=True)
    a=p.parse_args();o=a.output.resolve();assert a.output==o and not o.is_relative_to(ROOT);o.mkdir()
    r=dict(status="FAIL",full_linux_acceptance="HOLD",production_changed=False,live_device_or_tuple_source_access=False);cmds={};r["commands"]=cmds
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
        bindings=lock["providers"];providers=[(ROOT/x["path"],x) for x in bindings]
        for path,row in providers:
            blob=path.read_bytes();assert ident(blob)=={k:row[k] for k in ("bytes","sha256")} and run("source-"+path.stem,["git","hash-object",path]).decode().strip()==row["git_blob"]
        r["source_lock"]=ident(LOCK.read_bytes());r["original_source_files"]=lock["source_files"];r["exact_excerpts"]=lock["exact_excerpts"];r["existing_provider_sources"]=bindings
        comp=a.compiler_dir.resolve(strict=True);q=disjoint.validate_compiler(comp);compiler=comp/"compiler-rebuilt-2";core=a.core_compiler.resolve(strict=True);raw=SRC.read_bytes();r["compiler"]=ident(compiler.read_bytes())
        def compile(n,src):
            two=[run(n+"-compiler-"+str(i),[compiler],input=src,env={"PATH":""}) for i in range(2)]
            assert two[0]==two[1] and all(cmds[n+"-compiler-"+str(i)]["stderr"]["bytes"]==0 for i in range(2));obj=o/(n+".o");obj.write_bytes(two[0]);return obj
        def graph(n,objs):
            d=o/n;d.mkdir();g=admit_and_link(core,d,objs,exported=compare.NAMES[0],expected_object_sha256=[ident(x.read_bytes())["sha256"] for x in objs]);(d/"graph-private.json").write_text(json.dumps(g,indent=2));pre=g["prelink"]
            assert (pre["code"],pre["objects"],pre["records"],pre["relocations"],pre["object_capacity"])==(0,4,30,expected_relocations,24)
            return Path(g["linked"]["path"]),{k:pre[k] for k in ("code","objects","records","relocations","object_capacity","profile","admitted_object_sha256","immutable_link_inputs","complete_readonly_input_unchanged","input_sha256","output_sha256","workspace_sha256")}
        objects=[]
        for path,row in providers:
            obj=compile(path.stem,path.read_bytes());assert ident(obj.read_bytes())["sha256"]==row["object_sha256"];objects.append(obj)
        caller=compile("route",raw);allobjs=objects+[caller]
        reloc_counts={p.name:run("relocs-"+p.stem,["readelf","-rW",p]).count(b"R_X86_64_PLT32") for p in allobjs}
        expected_relocations=sum(reloc_counts.values());r["actual_plt32_relocations"]=reloc_counts
        linked,r["typed_graph"]=graph("positive",allobjs);fs=compare.native(linked)
        r["typed_abi"]=[abi_records(p) for p in allobjs];r["source_objects"]={p.stem:dict(source=ident(path.read_bytes()),object=ident(p.read_bytes())) for (path,_),p in zip(providers,objects)};r["source_objects"]["caller"]=dict(source=ident(raw),object=ident(caller.read_bytes()))
        e=elf(linked.read_bytes());t=e["sections"][".text"];base=C.cast(fs[0],C.c_void_p).value-e["symbols"][compare.NAMES[0]]["value"];assert C.string_at(base+t["address"],t["size"])==t["data"]
        original=o/"original.so";flags=["-shared","-fPIC","-O2","-Wall","-Wextra","-Werror","-fsanitize=undefined","-fno-sanitize-recover=undefined"];run("original-compile",["gcc",*flags,FIX/"oracle.c","-o",original]);r["original_c"]=dict(flags=flags,library=ident(original.read_bytes()));cs=compare.oracle(original)
        ub=o/"original-ub";run("original-ub-compile",["gcc","-O2","-Wall","-Wextra","-Werror","-fsanitize=undefined","-fno-sanitize-recover=undefined","-DUB_CONTROL",FIX/"oracle.c","-o",ub]);r["original_ub_controls"]=[]
        for idx,(x,lo,hi) in enumerate(((0,2**63-2,2**63-1),(-2**63,-2**63,1),(-2**63,1,2))):
            for desc in (0,1):
                a,b=(hi,lo) if desc else (lo,hi);z=subprocess.run([str(ub),str(desc),str(x),str(a),str(b)],capture_output=True,timeout=10);assert z.returncode!=0 and b"signed integer overflow" in z.stderr
                (o/f"ub-{idx}-{desc}.stderr").write_bytes(z.stderr);r["original_ub_controls"].append(dict(desc=desc,x=x,values=[a,b],exit=z.returncode,diagnostic="signed integer overflow",stderr=ident(z.stderr)))
        run("compare",[sys.executable,"-I","-S","-B",Path(compare.__file__),"--native",linked,"--original",original,"--output",o/"comparison.json","--corpus",o/"corpus.bin"]);r["comparison"]=json.loads((o/"comparison.json").read_bytes())
        ctrl=o/"gate-controls";ctrl.mkdir();_,gate,_=load_gate(ctrl,core);parts=[p.read_bytes() for p in objects];cr=caller.read_bytes();mut=bytearray(cr);mut[elf(cr)["sections"][".hia.abi"]["offset"]]^=1;r["gate_refusals"]={}
        for n,ps,want in (("missing-division",parts[1:]+[cr],10),("missing-wide-product",parts[:2]+[cr],10),("duplicate",parts+[cr,cr],9),("corrupt-abi",parts+[bytes(mut)],5)):
            payload=bundle(ps);code,ans,work=gate_call(gate,payload);assert code==want and ans==b"\xa5"*256
            for ext,z in (("bundle",payload),("answer",ans),("workspace",work)):(ctrl/(n+"."+ext)).write_bytes(z)
            r["gate_refusals"][n]=dict(code=code,output_untouched=True,bundle=ident(payload),answer=ident(ans),workspace=ident(work))
        muts=[("wrong-ascending-order",compare.NAMES[1],b"compare.le(a0,a1)",b"compare.gt(a0,a1)"),("wrong-descending-order",compare.NAMES[5],b"compare.le(a1,a0)",b"compare.gt(a1,a0)"),("wrong-midpoint-reached","closest_pair",b"compare.le(mx,mid)",b"compare.lt(mx,mid)"),("wrong-tie","closest_pair",b"compare.lt(right,left)",b"compare.le(right,left)"),("wrong-sum-check","closest_pair",b"branch ov refuse() midpoint(x,lo,hi)",b"branch ov midpoint(x,lo,hi) refuse()"),("wrong-left","closest_pair",b"int.sub.wrap(cx,cl)",b"int.add.wrap(cx,cl)"),("wrong-right","closest_pair",b"int.sub.wrap(ch,cx)",b"int.add.wrap(ch,cx)"),("wrong-diff-check","closest_pair",b"branch any refuse() decide(dx,dl,dh)",b"branch any decide(dx,dl,dh) refuse()")]
        r["semantic_mutants"]={}
        def detect(n,fn,g,obj):
            for mode,x,vals in compare.cases():
                kind,want=compare.model(mode,x,vals);got=compare.invoke(fn,mode,x,vals)
                if got!=want:
                    assert compare.invoke(fs,mode,x,vals)==want
                    if kind=="defined":assert cs(int(mode>=4),mode%4+1,x,*vals)==want
                    r["semantic_mutants"][n]=dict(status="DETECTED",typed_graph=g,mutant_object=ident(obj.read_bytes()),mode=mode,x=x,values=vals,expected=want,observed=got);return
            raise AssertionError(n)
        for n,func,old,new in muts:
            a=raw.index(b"fn "+func.encode()+b"(");z=raw.index(b"\nend\n",a)+5;region=raw[a:z];assert region.count(old)==1
            bad=compile(n,raw[:a]+region.replace(old,new)+raw[z:]);badlib,g=graph(n+"-graph",objects+[bad]);detect(n,compare.native(badlib),g,bad)
        pb=providers[1][0].read_bytes();a=pb.index(b"fn native_linux_check_add_i64_flag_v1(");z=pb.index(b"\nend\n",a)+5;region=pb[a:z];old=b"compare.lt(ps,pa)";new=b"compare.gt(ps,pa)";assert region.count(old)==1
        bad=compile("wrong-add-provider",pb[:a]+region.replace(old,new)+pb[z:]);badlib,g=graph("wrong-provider-graph",[objects[0],bad,objects[2],caller]);detect("accepted-wrong-add-provider",compare.native(badlib),g,bad)
        e=elf(linked.read_bytes());t=e["sections"][".text"];sy={n:z["value"] for n,z in e["symbols"].items()};ins=stack.decode(t["data"],t["address"],shutil.which("objdump"))
        # Exact actual AL flag materialization and signed register division.
        # SETL/SETLE only write al; CQO/IDIV rcx only write rax/rdx.
        enc={"setl":(bytes.fromhex("0f9cc0"),"al"),"setle":(bytes.fromhex("0f9ec0"),"al"),"cqo":(bytes.fromhex("4899"),""),"idiv":(bytes.fromhex("48f7f9"),"rcx")}
        def safe(x):return x.operation in enc and (x.raw,x.operands)==enc[x.operation]
        ext=[x for x in ins.values() if x.operation in enc];assert ext and all(safe(x) for x in ext)
        assert not safe(stack.Instruction(0,bytes.fromhex("400f9cc4"),"setl","spl"))
        assert not safe(stack.Instruction(0,bytes.fromhex("0f9e01"),"setle","BYTE PTR [rcx]"))
        assert not safe(stack.Instruction(0,bytes.fromhex("48f739"),"idiv","QWORD PTR [rcx]"))
        r["stack_decoder_extension"]=dict(encodings={k:dict(hex=b.hex(),operands=a) for k,(b,a) in enc.items()},actual_occurrences=len(ext),negative_memory_sp_refused=True,shared_analyzer_unchanged=True)
        stack.ORDINARY=stack.ORDINARY|set(enc)
        an=stack.Analyzer(ins,[(t["address"],t["address"]+t["size"])],sy,-1,16384);r["stack"]={}
        for name in compare.NAMES:
            b=an.function(sy[name]);bound=3*(b["bytes"]+8)+4096;assert b["return_sites"] and bound<=16384;r["stack"][name]=dict(raw=b["bytes"],conservative=bound,capacity=16384,strict_gate="PASS",kernel_deployment_qualified=False)
        exe=o/"stack";run("stack-compile",["gcc","-O2","-std=gnu11","-Wall","-Wextra","-Werror","-pthread",ROOT/"tests/linux_closest_tuple_values_v1_stack.c","-o",exe,"-ldl"])
        r["actual_protected_thread"]=json.loads(run("stack-test",["sh","-c",'ulimit -c 0; exec "$@"',"guard",exe,linked,o/"corpus.bin"]));assert r["actual_protected_thread"]==dict(status="PASS",actual_native_calls=r["comparison"]["actual_native_calls"],actual_stack_bytes=16384,caller_reserve_bytes_verified=4096,actual_guard_faults=2,read_only_corpus=True)
        assert disjoint.validate_compiler(comp)==q and raw==SRC.read_bytes() ;r["harnesses"]={x.relative_to(ROOT).as_posix():ident(x.read_bytes()) for x in (Path(__file__).resolve(),Path(compare.__file__),FIX/"oracle.c",ROOT/"tests/linux_closest_tuple_values_v1_stack.c",SRC,*[p for p,_ in providers])};r["status"]="PASS"
    finally:(o/"report.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(r["status"],r["comparison"],r["stack"])
if __name__=="__main__":main()
