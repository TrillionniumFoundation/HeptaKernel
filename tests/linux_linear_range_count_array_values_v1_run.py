#!/usr/bin/env python3
"""Original abstract copied count array integer aggregation."""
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
import linux_linear_range_count_array_values_v1_compare as compare
SRC=ROOT/"src/linux_linear_range_count_array_values_v1.hepta";PROVIDER=ROOT/"src/linux_div_u64_scalar_v1.hepta";FIX=ROOT/"tests/fixtures/linux_linear_range_count_array_values_v1";LOCK=ROOT/"compatibility/native-linux-linear-range-count-array-values-v1-source-lock.json"
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def text(b):return elf(b)["sections"][".text"]["data"]
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__)
    for x in ("core-compiler","compiler-dir","upstream-dir","output"):p.add_argument("--"+x,type=Path,required=True)
    a=p.parse_args();o=a.output.resolve();assert a.output==o and not o.is_relative_to(ROOT);o.mkdir()
    r=dict(status="FAIL",full_linux_acceptance="HOLD",production_changed=False,live_bitmap_or_device_access=False);cmds={};r["commands"]=cmds
    def run(n,args,**kw):
        z=subprocess.run(list(map(str,args)),cwd=ROOT,capture_output=True,timeout=180,**kw);(o/(n+".stdout")).write_bytes(z.stdout);(o/(n+".stderr")).write_bytes(z.stderr)
        cmds[n]=dict(exit=z.returncode,stdout=ident(z.stdout),stderr=ident(z.stderr));assert z.returncode==0,n;return z.stdout
    try:
        lock=json.loads(LOCK.read_bytes());up={}
        for path,row in lock["source_files"].items():
            x=a.upstream_dir/row.get("local_name",Path(path).name);b=x.read_bytes();assert ident(b)=={k:row[k] for k in ("bytes","sha256")}
            assert run("blob-"+x.name,["git","hash-object",x]).decode().strip()==row["git_blob"];up[x.name]=b
        for name,row in lock["exact_excerpts"].items():
            b=(FIX/name).read_bytes();assert ident(b)==row and any(b in v for v in up.values()),name
        pb=PROVIDER.read_bytes();pbind=lock["div_dependency"];assert ident(pb)=={k:pbind[k] for k in ("bytes","sha256")} and run("provider-source-blob",["git","hash-object",PROVIDER]).decode().strip()==pbind["git_blob"]
        prefix=ROOT/lock["count_provider"]["path"];fb=prefix.read_bytes();fbind=lock["count_provider"];assert ident(fb)=={k:fbind[k] for k in ("bytes","sha256")} and run("prefix-source-blob",["git","hash-object",prefix]).decode().strip()==fbind["git_blob"]
        r["source_lock"]=ident(LOCK.read_bytes());r["original_source_files"]=lock["source_files"];r["exact_excerpts"]=lock["exact_excerpts"];r["existing_provider_source"]=pbind;r["prefix_provider_source"]=fbind
        comp=a.compiler_dir.resolve(strict=True);q=disjoint.validate_compiler(comp);compiler=comp/"compiler-rebuilt-2";core=a.core_compiler.resolve(strict=True);raw=SRC.read_bytes();r["compiler"]=ident(compiler.read_bytes())
        def compile(n,src):
            two=[run(n+"-compiler-"+str(i),[compiler],input=src,env={"PATH":""}) for i in range(2)]
            assert two[0]==two[1] and all(cmds[n+"-compiler-"+str(i)]["stderr"]["bytes"]==0 for i in range(2));obj=o/(n+".o");obj.write_bytes(two[0]);return obj
        def graph(n,objs):
            d=o/n;d.mkdir();g=admit_and_link(core,d,objs,exported=compare.NAME,expected_object_sha256=[ident(x.read_bytes())["sha256"] for x in objs]);(d/"graph-private.json").write_text(json.dumps(g,indent=2));pre=g["prelink"]
            assert (pre["code"],pre["objects"],pre["records"],pre["relocations"],pre["object_capacity"])==(0,3,11,5,24)
            return Path(g["linked"]["path"]),{k:pre[k] for k in ("code","objects","records","relocations","object_capacity","profile","admitted_object_sha256","immutable_link_inputs","complete_readonly_input_unchanged","input_sha256","output_sha256","workspace_sha256")}
        provider=compile("provider",pb);assert ident(provider.read_bytes())["sha256"]==pbind["object_sha256"]
        fobj=compile("prefix",fb);assert ident(fobj.read_bytes())["sha256"]==fbind["object_sha256"]
        caller=compile("route",raw);linked,r["typed_graph"]=graph("positive",[provider,fobj,caller]);fs=compare.native(linked)
        r["typed_abi"]=[abi_records(provider),abi_records(fobj),abi_records(caller)];r["source_objects"]={n:dict(source=ident(s),object=ident(p.read_bytes())) for n,s,p in (("provider",pb,provider),("prefix",fb,fobj),("caller",raw,caller))}
        e=elf(linked.read_bytes());t=e["sections"][".text"];base=C.cast(fs,C.c_void_p).value-e["symbols"][compare.NAME]["value"];assert C.string_at(base+t["address"],t["size"])==t["data"]
        original=o/"original.so";flags=["-shared","-fPIC","-O2","-Wall","-Wextra","-Werror","-fsanitize=undefined","-fno-sanitize-recover=undefined"];run("original-compile",["gcc",*flags,FIX/"oracle.c","-o",original]);r["original_c"]=dict(flags=flags,library=ident(original.read_bytes()));cs=compare.oracle(original)
        ub=o/"original-ub";run("original-ub-compile",["gcc","-O2","-Wall","-Wextra","-Werror","-fsanitize=undefined","-fno-sanitize-recover=undefined","-DUB_CONTROL",FIX/"oracle.c","-o",ub]);r["original_ub_controls"]=[]
        for idx,row in enumerate(((0,0x7ffffffe,0,0),(0,0x7fffffff,0,0xfffffffe))):
            z=subprocess.run([str(ub),*map(str,row)],capture_output=True,timeout=10);assert z.returncode!=0 and b"signed integer overflow" in z.stderr
            (o/f"ub-{idx}.stderr").write_bytes(z.stderr);r["original_ub_controls"].append(dict(row=row,exit=z.returncode,diagnostic="signed integer overflow",stderr=ident(z.stderr)))
        run("compare",[sys.executable,"-I","-S","-B",Path(compare.__file__),"--native",linked,"--original",original,"--output",o/"comparison.json","--corpus",o/"corpus.bin"]);r["comparison"]=json.loads((o/"comparison.json").read_bytes())
        ctrl=o/"gate-controls";ctrl.mkdir();_,gate,_=load_gate(ctrl,core);pr=provider.read_bytes();fr=fobj.read_bytes();cr=caller.read_bytes();mut=bytearray(cr);mut[elf(cr)["sections"][".hia.abi"]["offset"]]^=1;r["gate_refusals"]={}
        for n,parts,want in (("missing-division",[fr,cr],10),("missing-count-provider",[pr,cr],10),("duplicate",[pr,fr,fr,cr],9),("corrupt-abi",[pr,fr,bytes(mut)],5)):
            payload=bundle(parts);code,ans,work=gate_call(gate,payload);assert code==want and ans==b"\xa5"*256
            for ext,z in (("bundle",payload),("answer",ans),("workspace",work)):(ctrl/(n+"."+ext)).write_bytes(z)
            r["gate_refusals"][n]=dict(code=code,output_untouched=True,bundle=ident(payload),answer=ident(ans),workspace=ident(work))
        muts={"wrong-count-limit":(b"compare.le(n,two)",b"compare.lt(n,two)"),"wrong-empty":(b"compare.eq(cn,z)",b"compare.ne(cn,z)"),"wrong-first-zero":(b"bool.or(firstzero,single)",b"bool.and(firstzero,single)"),"wrong-second-zero":(b"branch secondzero zero() sum(sa,b)",b"branch secondzero sum(sa,b) zero()"),"wrong-signed-sum":(b"int.add.wrap(xw,yw)",b"int.sub.wrap(xw,yw)"),"wrong-signed-low":(b"compare.ge(total,lo)",b"compare.gt(total,lo)"),"wrong-signed-high":(b"compare.le(total,hi)",b"compare.lt(total,hi)"),"wrong-refusal":(b'no:u64 = const() {"value":18446744073709551615}',b'no:u64 = const() {"value":0}')}
        r["semantic_mutants"]={}
        def detect(n,fn,g,obj):
            for row in compare.cases():
                kind,want=compare.model(row);got=fn(*row)
                if got!=want:
                    assert fs(*row)==want and (kind!="defined" or cs(*row)==want)
                    r["semantic_mutants"][n]=dict(status="DETECTED",typed_graph=g,mutant_object=ident(obj.read_bytes()),row=row,expected=want,observed=got);return
            raise AssertionError(n)
        for n,(old,new) in muts.items():
            assert raw.count(old)==1;bad=compile(n,raw.replace(old,new));badlib,g=graph(n+"-graph",[provider,fobj,bad]);detect(n,compare.native(badlib),g,bad)
        a=fb.index(b"fn native_linux_linear_range_count_v1(");z=fb.index(b"\nend\n",a)+5;region=fb[a:z];old=b"int.add.wrap(diff,one32)";new=b"int.sub.wrap(diff,one32)";assert region.count(old)==1
        bad=compile("wrong-count-provider",fb[:a]+region.replace(old,new)+fb[z:]);badlib,g=graph("wrong-count-graph",[provider,bad,caller]);detect("accepted-wrong-count-provider",compare.native(badlib),g,bad)
        e=elf(linked.read_bytes());t=e["sections"][".text"];sy={n:z["value"] for n,z in e["symbols"].items()};ins=stack.decode(t["data"],t["address"],shutil.which("objdump"))
        # Exact register-only signed widening/comparison forms.
        enc={"movsxd":(bytes.fromhex("4863c0"),"rax,eax"),"setge":(bytes.fromhex("0f9dc0"),"al"),"setle":(bytes.fromhex("0f9ec0"),"al")}
        def safe(x):return x.operation in enc and (x.raw,x.operands)==enc[x.operation]
        ext=[x for x in ins.values() if x.operation in enc];assert ext and all(safe(x) for x in ext)
        assert not safe(stack.Instruction(0,bytes.fromhex("4863e0"),"movsxd","rsp,eax"))
        assert not safe(stack.Instruction(0,bytes.fromhex("0f9e01"),"setle","BYTE PTR [rcx]"))
        assert not safe(stack.Instruction(0,bytes.fromhex("400f9dc4"),"setge","spl"))
        r["stack_decoder_extension"]=dict(encodings={k:dict(hex=b.hex(),operands=a) for k,(b,a) in enc.items()},actual_occurrences=len(ext),negative_memory_sp_refused=True,shared_analyzer_unchanged=True)
        stack.ORDINARY=stack.ORDINARY|set(enc)
        an=stack.Analyzer(ins,[(t["address"],t["address"]+t["size"])],sy,-1,16384);r["stack"]={}
        for name in (compare.NAME,):
            b=an.function(sy[name]);bound=3*(b["bytes"]+8)+4096;assert b["return_sites"];r["stack"][name]=dict(raw=b["bytes"],conservative=bound,capacity=16384,strict_gate="PASS" if bound<=16384 else "HOLD",kernel_deployment_qualified=False)
        exe=o/"stack";run("stack-compile",["gcc","-O2","-std=gnu11","-Wall","-Wextra","-Werror","-pthread",ROOT/"tests/linux_linear_range_count_array_values_v1_stack.c","-o",exe,"-ldl"])
        r["actual_protected_thread"]=json.loads(run("stack-test",["sh","-c",'ulimit -c 0; exec "$@"',"guard",exe,linked,o/"corpus.bin"]));assert r["actual_protected_thread"]==dict(status="PASS",actual_native_calls=r["comparison"]["actual_native_calls"],actual_stack_bytes=16384,caller_reserve_bytes_verified=4096,actual_guard_faults=2,read_only_corpus=True)
        assert disjoint.validate_compiler(comp)==q and raw==SRC.read_bytes() and pb==PROVIDER.read_bytes() and fb==prefix.read_bytes();r["harnesses"]={x.relative_to(ROOT).as_posix():ident(x.read_bytes()) for x in (Path(__file__).resolve(),Path(compare.__file__),FIX/"oracle.c",ROOT/"tests/linux_linear_range_count_array_values_v1_stack.c",SRC,PROVIDER,prefix)};r["status"]="PASS" if all(x["strict_gate"]=="PASS" for x in r["stack"].values()) else "PASS_BEHAVIOR_STACK_HOLD"
    finally:(o/"report.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(r["status"],r["comparison"],r["stack"])
if __name__=="__main__":main()
