#!/usr/bin/env python3
"""Fused pure numeric free-plan route, using exact prior verified receipt."""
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
import linux_pcp_free_plan_fused_v2_compare as compare
import linux_pcp_free_plan_route_v1_compare as old
SRC=ROOT/"src/linux_pcp_free_plan_fused_v2.hepta"
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def text(b):return elf(b)["sections"][".text"]["data"]
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__)
    for x in ("core-compiler","compiler-dir","baseline-dir","output"):p.add_argument("--"+x,type=Path,required=True)
    a=p.parse_args();o=a.output.resolve();assert a.output==o and not o.is_relative_to(ROOT);o.mkdir()
    r=dict(status="FAIL",full_linux_acceptance="HOLD",production_changed=False,actual_page_processing=False,live_pcp_or_zone_access=False);cmds={};r["commands"]=cmds
    def run(n,args,**kw):
        z=subprocess.run(list(map(str,args)),cwd=ROOT,capture_output=True,timeout=240,**kw);(o/(n+".stdout")).write_bytes(z.stdout);(o/(n+".stderr")).write_bytes(z.stderr)
        cmds[n]=dict(exit=z.returncode,stdout=ident(z.stdout),stderr=ident(z.stderr));assert z.returncode==0,n;return z.stdout
    try:
        comp=a.compiler_dir.resolve(strict=True);q=disjoint.validate_compiler(comp);compiler=comp/"compiler-rebuilt-2";core=a.core_compiler.resolve(strict=True);raw=SRC.read_bytes();r["compiler"]=ident(compiler.read_bytes())
        baseline=a.baseline_dir.resolve(strict=True);prior=json.loads((baseline/"report.json").read_bytes());reference=json.loads((ROOT/"docs/evidence/native-linux-pcp-free-plan-route-v1.json").read_bytes())
        for k in ("status","source_object","comparison","stack","original_c","inherited","typed_graph","actual_protected_thread"):assert prior[k]==reference[k],k
        assert prior["status"]=="PASS"
        oldlib=baseline/"positive/linked/native_linux_pcp_free_plan_route_v1.so";assert ident(oldlib.read_bytes())==prior["source_object"]["library"]
        for scale in range(7):
            name="scale-"+str(scale);assert ident((baseline/(name+".so")).read_bytes())==prior["original_c"][name]["library"]
        r["exact_prior_receipt_reused"]={k:prior[k] for k in ("status","source_object","comparison","stack","typed_graph","original_source_files","exact_excerpts","original_c","actual_protected_thread")}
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
        for scale in range(7):args.extend(["--scale-"+str(scale),baseline/("scale-"+str(scale)+".so")])
        run("compare",args);r["comparison"]=json.loads((o/"comparison.json").read_bytes());assert r["comparison"]["sha256"]==prior["comparison"]["sha256"]
        page=mmap.PAGESIZE;assert page==4096;guard=0
        libc=C.CDLL(None,use_errno=True);libc.mprotect.argtypes=[C.c_void_p,C.c_size_t,C.c_int];libc.mprotect.restype=C.c_int
        mapping=mmap.mmap(-1,3*page,prot=mmap.PROT_READ|mmap.PROT_WRITE);addr=C.addressof(C.c_char.from_buffer(mapping));assert libc.mprotect(addr,page,0)==0 and libc.mprotect(addr+2*page,page,0)==0
        for place in (addr+page,addr+2*page-88):
            for nolock,mode in ((0,0),(0,1),(0,2),(0,3),(1,0),(1,1),(1,2),(1,3)):
                row=old.high.pack(0,50,10,100,20,65535,75,0,1,0,5)
                assert libc.mprotect(addr+page,page,mmap.PROT_READ|mmap.PROT_WRITE)==0;C.memmove(place,row,len(row));assert libc.mprotect(addr+page,page,mmap.PROT_READ)==0
                assert f(place,len(row),nolock,mode)==old.model(row,nolock,mode)[1] and C.string_at(place,len(row))==row;guard+=1
        place=addr+2*page-8;assert libc.mprotect(addr+page,page,mmap.PROT_READ|mmap.PROT_WRITE)==0;C.memmove(place,b"\x00"*8,8);assert libc.mprotect(addr+page,page,mmap.PROT_READ)==0
        for mode in range(4):assert f(place,88,1,mode)==(1 if mode==3 else 0);guard+=1
        for place in (addr,addr+2*page):
            for size in (0,1,87,89,4096):assert f(place,size,0,0)==old.MASK;guard+=1
        assert libc.mprotect(addr,3*page,mmap.PROT_READ|mmap.PROT_WRITE)==0;mapping.close();r["actual_guarded_calls"]=guard;r["actual_inaccessible_skipped_suffix_calls"]=4
        ctrl=o/"gate-controls";ctrl.mkdir();_,gate,_=load_gate(ctrl,core);b=obj.read_bytes();mut=bytearray(b);mut[elf(b)["sections"][".hia.abi"]["offset"]]^=1;r["gate_refusals"]={}
        for n,parts,want in (("duplicate",[b,b],9),("corrupt-abi",[bytes(mut)],5)):
            payload=bundle(parts);code,ans,work=gate_call(gate,payload);assert code==want and ans==b"\xa5"*256
            for ext,z in (("bundle",payload),("answer",ans),("workspace",work)):(ctrl/(n+"."+ext)).write_bytes(z)
            r["gate_refusals"][n]=dict(code=code,output_untouched=True,bundle=ident(payload),answer=ident(ans),workspace=ident(work))
        muts={"wrong-nolock":(b"compare.ne(choose__nolock,choose__z)",b"compare.eq(choose__nolock,choose__z)"),"wrong-request-mode":(b"compare.eq(request_mode__v,request_mode__z)",b"compare.ne(request_mode__v,request_mode__z)"),"wrong-free-priority":(b"select(free,z,t2)",b"select(free,t2,z)"),"wrong-empty-priority":(b"select(empty,z,t3)",b"select(empty,t3,z)"),"wrong-threshold":(b"compare.lt(count,threshold)",b"compare.le(count,threshold)"),"wrong-cross-stage-validity":(b"bool.or(skip,free_valid)",b"bool.and(skip,free_valid)"),"wrong-clamp-priority":(b"normal_positive:u64 = select(ucmp,upper,normal_low)",b"upper_or_free:u64 = select(ucmp,upper,freecount)\n  normal_positive:u64 = select(lcmp,batch,upper_or_free)"),"wrong-short-sign":(b"compare.ge(freecount,sign)",b"compare.lt(freecount,sign)"),"wrong-grow-overflow":(b"compare.le(psum,imax)",b"compare.ge(psum,imax)"),"wrong-below-ret":(b"compare.ge(count,lo)",b"compare.lt(count,lo)"),"wrong-free-amount":(b"compare.le(count,fscaled)",b"compare.ge(count,fscaled)"),"wrong-output":(b"select(m0,action,a_or_other)",b"select(m0,a_or_other,action)")}
        r["semantic_mutants"]={}
        for n,(oldtext,new) in muts.items():
            assert raw.count(oldtext)==1;bad=compile(n,raw.replace(oldtext,new));assert text(bad.read_bytes())!=text(obj.read_bytes());badlib,g=graph(n+"-graph",bad);fn=compare.native(badlib)
            for row,nolock,mode in old.cases():
                buf=C.create_string_buffer(row);_,want,_=old.model(row,nolock,mode);got=fn(buf,len(row),nolock,mode)
                if got!=want:
                    assert f(buf,len(row),nolock,mode)==want;r["semantic_mutants"][n]=dict(status="DETECTED",typed_graph=g,mutant_object=ident(bad.read_bytes()),input=ident(row),nolock=nolock,mode=mode,expected=want,observed=got);break
            else:raise AssertionError(n)
        e=elf(obj.read_bytes());t=e["sections"][".text"];sy={n:z["value"] for n,z in e["symbols"].items()};an=stack.Analyzer(stack.decode(t["data"],t["address"],shutil.which("objdump")),[(t["address"],t["address"]+t["size"])],sy,-1,16384);b=an.function(sy[compare.EX]);bound=3*(b["bytes"]+8)+4096;assert b["return_sites"];r["stack"]=dict(raw=b["bytes"],conservative=bound,capacity=16384,strict_gate="PASS" if bound<=16384 else "HOLD",kernel_deployment_qualified=False)
        exe=o/"stack";run("stack-compile",["gcc","-O2","-std=gnu11","-Wall","-Wextra","-Werror","-pthread",ROOT/"tests/linux_pcp_free_plan_fused_v2_stack.c","-o",exe,"-ldl"])
        r["actual_protected_thread"]=json.loads(run("stack-test",["sh","-c",'ulimit -c 0; exec "$@"',"guard",exe,linked,o/"corpus.bin"]));assert r["actual_protected_thread"]==dict(status="PASS",actual_native_calls=r["comparison"]["actual_calls_per_native_arm"],actual_stack_bytes=16384,caller_reserve_bytes_verified=4096,actual_guard_faults=2,read_only_corpus=True)
        assert disjoint.validate_compiler(comp)==q and raw==SRC.read_bytes();r["harnesses"]={x.relative_to(ROOT).as_posix():ident(x.read_bytes()) for x in (Path(__file__).resolve(),Path(compare.__file__),ROOT/"tests/linux_pcp_free_plan_fused_v2_stack.c",SRC)};r["status"]="PASS"
    finally:(o/"report.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(r["status"],r["comparison"],r["stack"])
if __name__=="__main__":main()
