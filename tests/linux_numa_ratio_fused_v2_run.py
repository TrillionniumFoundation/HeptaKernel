#!/usr/bin/env python3
"""Fused pure NUMA ratio, exact prior receipt."""
import argparse,ctypes as C,hashlib,json,mmap,shutil,struct,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import bootstrap_hia_link_disjoint as disjoint
from build_hia_linux_vfs_dispatch import admit_and_link
from hia_view_prelink24 import load_gate
from hia_link_scalar_support import gate_call
from hia_link_views_support import bundle,abi_records
from virtio_blk_legacy_support import elf
import check_disk_init_boot_stack as stack
import linux_numa_ratio_fused_v2_compare as compare
import linux_numa_ratio_proposal_v1_compare as old
SRC=ROOT/"src/linux_numa_ratio_fused_v2.hepta"
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def text(b):return elf(b)["sections"][".text"]["data"]
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__)
    for x in ("core-compiler","compiler-dir","baseline-dir","output"):p.add_argument("--"+x,type=Path,required=True)
    a=p.parse_args();o=a.output.resolve();assert a.output==o and not o.is_relative_to(ROOT);o.mkdir()
    r=dict(status="FAIL",full_linux_acceptance="HOLD",production_changed=False,live_numa_node_or_configuration_access=False);cmds={};r["commands"]=cmds
    def run(n,args,**kw):
        z=subprocess.run(list(map(str,args)),cwd=ROOT,capture_output=True,timeout=240,**kw);(o/(n+".stdout")).write_bytes(z.stdout);(o/(n+".stderr")).write_bytes(z.stderr)
        cmds[n]=dict(exit=z.returncode,stdout=ident(z.stdout),stderr=ident(z.stderr));assert z.returncode==0,n;return z.stdout
    try:
        comp=a.compiler_dir.resolve(strict=True);q=disjoint.validate_compiler(comp);compiler=comp/"compiler-rebuilt-2";core=a.core_compiler.resolve(strict=True);raw=SRC.read_bytes();r["compiler"]=ident(compiler.read_bytes())
        baseline=a.baseline_dir.resolve(strict=True);prior=json.loads((baseline/"report.json").read_bytes());reference=json.loads((ROOT/"docs/evidence/native-linux-numa-ratio-proposal-v1.json").read_bytes())
        for k in ("status","source_objects","comparison","stack","original_c","inherited","typed_graph","actual_protected_threads"):assert prior[k]==reference[k],k
        assert prior["status"]=="PASS"
        oldlib=baseline/"positive/linked/native_linux_numa_ratio_proposal_route_v1.so"
        # Check linked byte identity by original prelink's actual immutable
        # objects and complete machine library captured in local receipt.
        for types in (2,3,5,6):
            assert ident((baseline/("zone-"+str(types)+".so")).read_bytes())==prior["original_c"][str(types)]["library"]
        assert ident((baseline/"provider.o").read_bytes())==prior["source_objects"]["provider"]["object"] and ident((baseline/"route.o").read_bytes())==prior["source_objects"]["caller"]["object"]
        # Independently re-admit the exact previous native objects and
        # compare the complete loaded link to the retained original .so.
        d=o/"prior-relinked";d.mkdir();objects=[baseline/"provider.o",baseline/"route.o"];g=admit_and_link(core,d,objects,exported=old.EX,expected_object_sha256=[ident(x.read_bytes())["sha256"] for x in objects]);assert (g["prelink"]["code"],g["prelink"]["objects"],g["prelink"]["records"],g["prelink"]["relocations"])==(0,2,3,1)
        assert Path(g["linked"]["path"]).read_bytes()==oldlib.read_bytes()
        r["exact_prior_receipt_reused"]={k:prior[k] for k in ("status","source_objects","comparison","stack","typed_graph","original_source_files","exact_excerpts","original_c","actual_protected_threads")}
        r["actual_prior_relinked_library"]=ident(oldlib.read_bytes())
        r["fresh_prior_provider_bootstrap_repeated"]=False
        def compile(n,src):
            two=[run(n+"-compiler-"+str(i),[compiler],input=src,env={"PATH":""}) for i in range(2)]
            assert two[0]==two[1] and all(cmds[n+"-compiler-"+str(i)]["stderr"]["bytes"]==0 for i in range(2));obj=o/(n+".o");obj.write_bytes(two[0]);assert not run(n+"-undefined",["nm","-u",obj]).strip();return obj
        def graph(n,obj):
            d=o/n;d.mkdir();g=admit_and_link(core,d,[obj],exported=compare.EX,expected_object_sha256=[ident(obj.read_bytes())["sha256"]]);(d/"graph-private.json").write_text(json.dumps(g,indent=2));pre=g["prelink"];assert (pre["code"],pre["objects"],pre["records"],pre["relocations"],pre["object_capacity"])==(0,1,1,0,24)
            path=Path(g["linked"]["path"]);assert text(path.read_bytes())==text(obj.read_bytes())
            return path,{k:pre[k] for k in ("code","objects","records","relocations","object_capacity","profile","admitted_object_sha256","immutable_link_inputs","complete_readonly_input_unchanged","input_sha256","output_sha256","workspace_sha256")}
        obj=compile("fused",raw);linked,r["typed_graph"]=graph("positive",obj);f=compare.native(linked);r["typed_abi"]=abi_records(obj);r["source_object"]=dict(source=ident(raw),object=ident(obj.read_bytes()),library=ident(linked.read_bytes()))
        e=elf(linked.read_bytes());t=e["sections"][".text"];base=C.cast(f,C.c_void_p).value-e["symbols"][compare.EX]["value"];assert C.string_at(base+t["address"],t["size"])==t["data"]
        args=[sys.executable,"-B",Path(compare.__file__),"--old",oldlib,"--native",linked,"--output",o/"comparison.json","--corpus",o/"corpus.bin"]
        for types in (2,3,5,6):args.extend(["--zone-"+str(types),baseline/("zone-"+str(types)+".so")])
        run("compare",args);r["comparison"]=json.loads((o/"comparison.json").read_bytes());assert r["comparison"]["sha256"]==prior["comparison"]["sha256"]
        page=mmap.PAGESIZE;assert page==4096;guard=0
        libc=C.CDLL(None,use_errno=True);libc.mprotect.argtypes=[C.c_void_p,C.c_size_t,C.c_int];libc.mprotect.restype=C.c_int
        mapping=mmap.mmap(-1,3*page,prot=mmap.PROT_READ|mmap.PROT_WRITE);addr=C.addressof(C.c_char.from_buffer(mapping));assert libc.mprotect(addr,page,0)==0 and libc.mprotect(addr+2*page,page,0)==0
        for place in (addr+page,addr+2*page-144):
            for mode in range(3):
                row=old.pack(mode,6,1,100,50,[(1,2,3,4,5,6),(old.MASK,4,3,2,1,0)]);assert len(row)==144
                assert libc.mprotect(addr+page,page,mmap.PROT_READ|mmap.PROT_WRITE)==0;C.memmove(place,row,len(row));assert libc.mprotect(addr+page,page,mmap.PROT_READ)==0
                assert f(place,len(row))==old.model(row)[1] and C.string_at(place,len(row))==row;guard+=1
        for place in (addr,addr+2*page):
            for size in (0,1,63,817):assert f(place,size)==old.MASK;guard+=1
        assert libc.mprotect(addr,3*page,mmap.PROT_READ|mmap.PROT_WRITE)==0;mapping.close();r["actual_guarded_calls"]=guard
        ctrl=o/"gate-controls";ctrl.mkdir();_,gate,_=load_gate(ctrl,core);b=obj.read_bytes();mut=bytearray(b);mut[elf(b)["sections"][".hia.abi"]["offset"]]^=1;r["gate_refusals"]={}
        for n,parts,want in (("duplicate",[b,b],9),("corrupt-abi",[bytes(mut)],5)):
            payload=bundle(parts);code,ans,work=gate_call(gate,payload);assert code==want and ans==b"\xa5"*256
            for ext,z in (("bundle",payload),("answer",ans),("workspace",work)):(ctrl/(n+"."+ext)).write_bytes(z)
            r["gate_refusals"][n]=dict(code=code,output_untouched=True,bundle=ident(payload),answer=ident(ans),workspace=ident(work))
        muts={"wrong-ratio-select":(b"select(choose__slabmode,choose__slab,choose__unmapped)",b"select(choose__slabmode,choose__unmapped,choose__slab)"),"wrong-target":(b"int.mul.wrap(choose__target,choose__types)",b"int.mul.wrap(choose__z,choose__types)"),"wrong-product":(b"int.mul.wrap(add__managed,add__ratio)",b"int.add.wrap(add__managed,add__ratio)"),"wrong-reciprocal":(b'add__div_low:u64 = const() {"value":4123168604}',b'add__div_low:u64 = const() {"value":1}'),"wrong-correction":(b"compare.ge(add__div_r,add__div_divisor)",b"compare.gt(add__div_r,add__div_divisor)"),"wrong-sum":(b"int.add.wrap(add__sum,add__div_result)",b"int.sub.wrap(add__sum,add__div_result)"),"wrong-status":(b"compare.eq(choose__mode,choose__two)",b"compare.ne(choose__mode,choose__two)"),"wrong-ratio-domain":(b'header__hundred:u64 = const() {"value":100}',b'header__hundred:u64 = const() {"value":99}'),"wrong-high-product":(b"int.add.wrap(add__div_p3,add__div_th)",b"int.sub.wrap(add__div_p3,add__div_th)")}
        r["semantic_mutants"]={}
        for n,(oldtext,new) in muts.items():
            assert raw.count(oldtext)==1;bad=compile(n,raw.replace(oldtext,new));assert text(bad.read_bytes())!=text(obj.read_bytes());badlib,g=graph(n+"-graph",bad);fn=compare.native(badlib)
            for row in old.cases():
                buf=C.create_string_buffer(row);_,want=old.model(row);got=fn(buf,len(row))
                if got!=want:
                    assert f(buf,len(row))==want;r["semantic_mutants"][n]=dict(status="DETECTED",typed_graph=g,mutant_object=ident(bad.read_bytes()),input=ident(row),expected=want,observed=got);break
            else:raise AssertionError(n)
        e=elf(obj.read_bytes());t=e["sections"][".text"];sy={n:z["value"] for n,z in e["symbols"].items()};an=stack.Analyzer(stack.decode(t["data"],t["address"],shutil.which("objdump")),[(t["address"],t["address"]+t["size"])],sy,-1,16384);b=an.function(sy[compare.EX]);bound=3*(b["bytes"]+8)+4096;assert b["return_sites"] and bound<=16384;r["stack"]=dict(raw=b["bytes"],conservative=bound,capacity=16384,strict_gate="PASS" if bound<=16384 else "HOLD",kernel_deployment_qualified=False)
        exe=o/"stack";run("stack-compile",["gcc","-O2","-std=gnu11","-Wall","-Wextra","-Werror","-pthread",ROOT/"tests/linux_numa_ratio_fused_v2_stack.c","-o",exe,"-ldl"])
        r["actual_protected_thread"]=json.loads(run("stack-test",["sh","-c",'ulimit -c 0; exec "$@"',"guard",exe,linked,o/"corpus.bin"]));assert r["actual_protected_thread"]==dict(status="PASS",actual_native_calls=r["comparison"]["actual_calls_per_native_arm"],actual_stack_bytes=16384,caller_reserve_bytes_verified=4096,actual_guard_faults=2,read_only_corpus=True)
        assert disjoint.validate_compiler(comp)==q and raw==SRC.read_bytes();r["harnesses"]={x.relative_to(ROOT).as_posix():ident(x.read_bytes()) for x in (Path(__file__).resolve(),Path(compare.__file__),ROOT/"tests/linux_numa_ratio_fused_v2_stack.c",SRC)};r["status"]="PASS"
    finally:(o/"report.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(r["status"],r["comparison"],r["stack"])
if __name__=="__main__":main()
