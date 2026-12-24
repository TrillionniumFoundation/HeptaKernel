#!/usr/bin/env python3
"""Exact copied original free-decision numeric tail to native typed providers."""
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
import linux_pcp_free_plan_route_v1_compare as compare
SRC=ROOT/"src/linux_pcp_free_plan_route_v1.hepta";FIX=ROOT/"tests/fixtures/linux_pcp_free_plan_route_v1";LOCK=ROOT/"compatibility/native-linux-pcp-free-plan-route-v1-source-lock.json"
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__)
    for x in ("core-compiler","compiler-dir","upstream-dir","output"):p.add_argument("--"+x,type=Path,required=True)
    a=p.parse_args();o=a.output.resolve();assert a.output==o and not o.is_relative_to(ROOT);o.mkdir()
    r=dict(status="FAIL",full_linux_acceptance="HOLD",production_changed=False,live_pcp_or_zone_access=False,actual_page_processing=False);cmds={};r["commands"]=cmds
    def run(n,args,**kw):
        q=subprocess.run(list(map(str,args)),cwd=ROOT,capture_output=True,timeout=240,**kw);(o/(n+".stdout")).write_bytes(q.stdout);(o/(n+".stderr")).write_bytes(q.stderr)
        cmds[n]=dict(exit=q.returncode,stdout=ident(q.stdout),stderr=ident(q.stderr));assert q.returncode==0,n;return q.stdout
    try:
        lock=json.loads(LOCK.read_bytes());up={}
        for path,row in lock["source_files"].items():
            x=a.upstream_dir/Path(path).name;b=x.read_bytes();assert ident(b)=={k:row[k] for k in ("bytes","sha256")}
            assert run("blob-"+x.name,["git","hash-object",x]).decode().strip()==row["git_blob"];up[x.name]=b
        for name,row in lock["exact_excerpts"].items():
            b=(FIX/name).read_bytes();assert ident(b)==row and any(b in v for v in up.values()),name
        r["source_lock"]=ident(LOCK.read_bytes());r["original_source_files"]=lock["source_files"];r["exact_excerpts"]=lock["exact_excerpts"];r["inherited"]={}
        comp=a.compiler_dir.resolve(strict=True);q=disjoint.validate_compiler(comp);compiler=comp/"compiler-rebuilt-2";core=a.core_compiler.resolve(strict=True);raw=SRC.read_bytes();r["compiler"]=ident(compiler.read_bytes())
        providers={}
        for tag,stem in (("high","nr-pcp-high-proposal-v1"),("free","nr-pcp-free-v1")):
            lp=ROOT/("compatibility/native-linux-"+stem+"-source-lock.json");old=json.loads(lp.read_bytes());fix=ROOT/("tests/fixtures/linux_"+stem.replace("-","_"));assert ident(lp.read_bytes())==lock["inherited_"+tag+"_lock"] and old["source_files"]==lock["source_files"]
            for name,row in old["exact_excerpts"].items():
                b=(fix/name).read_bytes();assert ident(b)==row and any(b in v for v in up.values()),name
            d=o/("fresh-"+tag);run("fresh-"+tag,[sys.executable,"-I","-S","-B",ROOT/("tests/linux_"+stem.replace("-","_")+"_run.py"),"--core-compiler",core,"--compiler-dir",comp,"--upstream-dir",a.upstream_dir.resolve(strict=True),"--output",d])
            report=json.loads((d/"report.json").read_bytes());reference=json.loads((ROOT/("docs/evidence/native-linux-"+stem+".json")).read_bytes())
            assert report["status"]=="PASS" and report["source_object"]==reference["source_object"] and report["comparison"]==reference["comparison"] and report["stack"]==reference["stack"]
            providers[tag]=d/"native.o";r["inherited"][tag]=dict(exact_excerpts=old["exact_excerpts"],fresh_provider={k:report[k] for k in ("status","source_object","comparison","stack","actual_protected_thread","typed_abi")})
        def compile(n,src):
            two=[run(n+"-compiler-"+str(i),[compiler],input=src,env={"PATH":""}) for i in range(2)]
            assert two[0]==two[1] and all(cmds[n+"-compiler-"+str(i)]["stderr"]["bytes"]==0 for i in range(2))
            obj=o/(n+".o");obj.write_bytes(two[0]);return obj
        def graph(n,objs):
            d=o/n;d.mkdir();g=admit_and_link(core,d,objs,exported=compare.EX,expected_object_sha256=[ident(x.read_bytes())["sha256"] for x in objs]);(d/"graph-private.json").write_text(json.dumps(g,indent=2));pre=g["prelink"]
            assert (pre["code"],pre["objects"],pre["records"],pre["relocations"],pre["object_capacity"])==(0,3,5,2,24)
            return Path(g["linked"]["path"]),{k:pre[k] for k in ("code","objects","records","relocations","object_capacity","profile","admitted_object_sha256","immutable_link_inputs","complete_readonly_input_unchanged","input_sha256","output_sha256","workspace_sha256")}
        caller=compile("route",raw);hp,fp=providers["high"],providers["free"];linked,r["typed_graph"]=graph("positive",[hp,fp,caller]);f=compare.native(linked)
        r["typed_abi"]=[abi_records(x) for x in (hp,fp,caller)];r["source_object"]=dict(source=ident(raw),object=ident(caller.read_bytes()),library=ident(linked.read_bytes()))
        e=elf(linked.read_bytes());t=e["sections"][".text"];base=C.cast(f,C.c_void_p).value-e["symbols"][compare.EX]["value"];assert C.string_at(base+t["address"],t["size"])==t["data"]
        r["original_c"]={}
        for scale in range(7):
            n="scale-"+str(scale);so=o/(n+".so");flags=["-shared","-fPIC","-O2","-Wall","-Wextra","-Werror","-fsanitize=undefined","-fno-sanitize-recover=undefined","-DCONFIG_PCP_BATCH_SCALE_MAX="+str(scale)];run(n+"-compile",["gcc",*flags,FIX/"oracle.c","-o",so]);r["original_c"][n]=dict(flags=flags,library=ident(so.read_bytes()))
        args=[sys.executable,"-B",Path(compare.__file__),"--native",linked,"--output",o/"comparison.json","--corpus",o/"corpus.bin"]
        for scale in range(7):args.extend(["--scale-"+str(scale),o/("scale-"+str(scale)+".so")])
        run("compare",args);r["comparison"]=json.loads((o/"comparison.json").read_bytes())
        guard=0;page=mmap.PAGESIZE;assert page==4096
        libc=C.CDLL(None,use_errno=True);libc.mprotect.argtypes=[C.c_void_p,C.c_size_t,C.c_int];libc.mprotect.restype=C.c_int
        mapping=mmap.mmap(-1,3*page,prot=mmap.PROT_READ|mmap.PROT_WRITE);addr=C.addressof(C.c_char.from_buffer(mapping));assert libc.mprotect(addr,page,0)==0 and libc.mprotect(addr+2*page,page,0)==0
        for place in (addr+page,addr+2*page-88):
            for nolock,mode in ((0,0),(0,1),(0,2),(0,3),(1,0),(1,1),(1,2),(1,3)):
                row=compare.high.pack(0,50,10,100,20,65535,75,0,1,0,5)
                assert libc.mprotect(addr+page,page,mmap.PROT_READ|mmap.PROT_WRITE)==0;C.memmove(place,row,len(row));assert libc.mprotect(addr+page,page,mmap.PROT_READ)==0
                assert f(place,len(row),nolock,mode)==compare.model(row,nolock,mode)[1] and C.string_at(place,len(row))==row;guard+=1
        # Actual short-circuit: only mandatory mode word readable; all
        # skipped high/free fields in the guard page must remain unread.
        place=addr+2*page-8;assert libc.mprotect(addr+page,page,mmap.PROT_READ|mmap.PROT_WRITE)==0;C.memmove(place,b"\x00"*8,8);assert libc.mprotect(addr+page,page,mmap.PROT_READ)==0
        for mode in range(4):assert f(place,88,1,mode)==(1 if mode==3 else 0);guard+=1
        for place in (addr,addr+2*page):
            for size in (0,1,87,89,4096):assert f(place,size,0,0)==compare.MASK;guard+=1
        assert libc.mprotect(addr,3*page,mmap.PROT_READ|mmap.PROT_WRITE)==0;mapping.close();r["actual_guarded_calls"]=guard;r["actual_inaccessible_skipped_suffix_calls"]=4
        ctrl=o/"gate-controls";ctrl.mkdir();_,gate,_=load_gate(ctrl,core);hb=hp.read_bytes();fb=fp.read_bytes();cb=caller.read_bytes();mut=bytearray(cb);mut[elf(cb)["sections"][".hia.abi"]["offset"]]^=1;r["gate_refusals"]={}
        for n,parts,want in (("missing-high",[fb,cb],10),("missing-free",[hb,cb],10),("duplicate",[hb,hb,fb,cb],9),("corrupt-abi",[hb,fb,bytes(mut)],5)):
            payload=bundle(parts);code,ans,work=gate_call(gate,payload);assert code==want and ans==b"\xa5"*256,(n,code)
            for ext,z in (("bundle",payload),("answer",ans),("workspace",work)):(ctrl/(n+"."+ext)).write_bytes(z)
            r["gate_refusals"][n]=dict(code=code,output_untouched=True,bundle=ident(payload),answer=ident(ans),workspace=ident(work))
        muts={"ignore-nolock":(b"compare.ne(choose__nolock,choose__z)",b"compare.eq(choose__nolock,choose__z)"),"wrong-threshold":(b"compare.lt(count_check__count,count_check__high)",b"compare.le(count_check__count,count_check__high)"),"wrong-high-error":(b"compare.le(evaluate__high,evaluate__maxint)",b"compare.ge(evaluate__high,evaluate__maxint)"),"wrong-free-error":(b"compare.le(plan__amount,plan__maxint)",b"compare.ge(plan__amount,plan__maxint)"),"wrong-drain-action":(b'plan__two:u64 = const() {"value":2}',b'plan__two:u64 = const() {"value":1}'),"wrong-output":(b"select(output__m1,output__amount,output__h)",b"select(output__m1,output__h,output__amount)"),"wrong-request-mode":(b"compare.eq(request_mode__v,request_mode__z)",b"compare.ne(request_mode__v,request_mode__z)"),"wrong-freecount":(b'plan__o40:usize = const() {"value":40}',b'plan__o40:usize = const() {"value":32}')}
        r["semantic_mutants"]={}
        def detect(n,g,fn,obj):
            for row,nolock,mode in compare.cases():
                buf=C.create_string_buffer(row);_,want,_=compare.model(row,nolock,mode);got=fn(buf,len(row),nolock,mode)
                if got!=want:
                    assert f(buf,len(row),nolock,mode)==want;r["semantic_mutants"][n]=dict(status="DETECTED",typed_graph=g,mutant_object=ident(obj.read_bytes()),input=ident(row),nolock=nolock,mode=mode,expected=want,observed=got);return
            raise AssertionError(n)
        for n,(oldtext,new) in muts.items():
            assert raw.count(oldtext)==1;bad=compile(n,raw.replace(oldtext,new));badlib,g=graph(n+"-graph",[hp,fp,bad]);detect(n,g,compare.native(badlib),bad)
        for tag,mutant in (("high","free-precedence"),("free","wrong-clamp-precedence")):
            bad=o/("fresh-"+tag)/(mutant+".o");parts=[bad,fp,caller] if tag=="high" else [hp,bad,caller];n="accepted-wrong-"+tag;badlib,g=graph(n,parts);detect(n,g,compare.native(badlib),bad)
        e=elf(linked.read_bytes());t=e["sections"][".text"];sy={n:z["value"] for n,z in e["symbols"].items()};an=stack.Analyzer(stack.decode(t["data"],t["address"],shutil.which("objdump")),[(t["address"],t["address"]+t["size"])],sy,-1,16384);b=an.function(sy[compare.EX]);bound=3*(b["bytes"]+8)+4096;assert b["return_sites"];r["stack"]=dict(raw=b["bytes"],conservative=bound,capacity=16384,strict_gate="PASS" if bound<=16384 else "HOLD",kernel_deployment_qualified=False)
        exe=o/"stack";run("stack-compile",["gcc","-O2","-std=gnu11","-Wall","-Wextra","-Werror","-pthread",ROOT/"tests/linux_pcp_free_plan_route_v1_stack.c","-o",exe,"-ldl"])
        r["actual_protected_thread"]=json.loads(run("stack-test",["sh","-c",'ulimit -c 0; exec "$@"',"guard",exe,linked,o/"corpus.bin"]));assert r["actual_protected_thread"]==dict(status="PASS",actual_native_calls=r["comparison"]["actual_native_calls"],actual_stack_bytes=16384,caller_reserve_bytes_verified=4096,actual_guard_faults=2,read_only_corpus=True)
        assert disjoint.validate_compiler(comp)==q and raw==SRC.read_bytes();r["harnesses"]={x.relative_to(ROOT).as_posix():ident(x.read_bytes()) for x in (Path(__file__).resolve(),Path(compare.__file__),FIX/"oracle.c",ROOT/"tests/linux_pcp_free_plan_route_v1_stack.c",SRC)};r["status"]="PASS"
    finally:(o/"report.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(r["status"],r["comparison"],r["stack"])
if __name__=="__main__":main()
