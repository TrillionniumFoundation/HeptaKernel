#!/usr/bin/env python3
"""Real copied original whole-zone iteration to exact native typed scalar."""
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
import linux_zone_wmark_setup_route_v1_compare as compare
SRC=ROOT/"src/linux_zone_wmark_setup_route_v1.hepta";FIX=ROOT/"tests/fixtures/linux_zone_wmark_setup_route_v1";LOCK=ROOT/"compatibility/native-linux-zone-wmark-setup-route-v1-source-lock.json"
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__)
    for x in ("core-compiler","compiler-dir","upstream-dir","output"):p.add_argument("--"+x,type=Path,required=True)
    a=p.parse_args();o=a.output.resolve();assert a.output==o and not o.is_relative_to(ROOT);o.mkdir()
    r=dict(status="FAIL",full_linux_acceptance="HOLD",production_changed=False,live_zone_or_cpu_access=False,live_lock_trace_or_publish=False);cmds={};r["commands"]=cmds
    def run(n,args,**kw):
        q=subprocess.run(list(map(str,args)),cwd=ROOT,capture_output=True,timeout=180,**kw);(o/(n+".stdout")).write_bytes(q.stdout);(o/(n+".stderr")).write_bytes(q.stderr)
        cmds[n]=dict(exit=q.returncode,stdout=ident(q.stdout),stderr=ident(q.stderr));assert q.returncode==0,n;return q.stdout
    try:
        lock=json.loads(LOCK.read_bytes());up={}
        for path,row in lock["source_files"].items():
            x=a.upstream_dir/Path(path).name;b=x.read_bytes();assert ident(b)=={k:row[k] for k in ("bytes","sha256")}
            assert run("blob-"+x.name,["git","hash-object",x]).decode().strip()==row["git_blob"];up[x.name]=b
        for name,row in lock["exact_excerpts"].items():
            b=(FIX/name).read_bytes();assert ident(b)==row and any(b in v for v in up.values()),name
        oldlock=ROOT/"compatibility/native-linux-zone-wmark-setup-proposal-v1-source-lock.json";old=json.loads(oldlock.read_bytes());oldfix=ROOT/"tests/fixtures/linux_zone_wmark_setup_proposal_v1"
        assert ident(oldlock.read_bytes())==lock["inherited_lock"] and all(lock["source_files"][k]==v for k,v in old["source_files"].items())
        for name,row in old["exact_excerpts"].items():
            b=(oldfix/name).read_bytes();assert ident(b)==row and any(b in v for v in up.values()),name
        r["source_lock"]=ident(LOCK.read_bytes());r["original_source_files"]=lock["source_files"];r["exact_excerpts"]=lock["exact_excerpts"];r["inherited_exact_excerpts"]=old["exact_excerpts"]
        comp=a.compiler_dir.resolve(strict=True);q=disjoint.validate_compiler(comp);compiler=comp/"compiler-rebuilt-2";core=a.core_compiler.resolve(strict=True);raw=SRC.read_bytes();r["compiler"]=ident(compiler.read_bytes())
        fresh=o/"fresh-provider";run("full-original-provider-replay",[sys.executable,"-I","-S","-B",ROOT/"tests/linux_zone_wmark_setup_proposal_v1_run.py","--core-compiler",core,"--compiler-dir",comp,"--upstream-dir",a.upstream_dir.resolve(strict=True),"--output",fresh])
        original=json.loads((fresh/"report.json").read_bytes());reference=json.loads((ROOT/"docs/evidence/native-linux-zone-wmark-setup-proposal-v1.json").read_bytes())
        assert original["status"]=="PASS" and original["source_object"]==reference["source_object"] and original["comparison"]==reference["comparison"] and original["stack"]==reference["stack"]
        r["fresh_exact_provider"]={k:original[k] for k in ("status","source_object","comparison","stack","actual_protected_thread","typed_abi")};provider=fresh/"native.o"
        def compile(n,src):
            two=[run(n+"-compiler-"+str(i),[compiler],input=src,env={"PATH":""}) for i in range(2)]
            assert two[0]==two[1] and all(cmds[n+"-compiler-"+str(i)]["stderr"]["bytes"]==0 for i in range(2))
            obj=o/(n+".o");obj.write_bytes(two[0]);return obj
        def graph(n,objs):
            d=o/n;d.mkdir();g=admit_and_link(core,d,objs,exported=compare.EX,expected_object_sha256=[ident(x.read_bytes())["sha256"] for x in objs]);(d/"graph-private.json").write_text(json.dumps(g,indent=2));pre=g["prelink"]
            assert (pre["code"],pre["objects"],pre["records"],pre["relocations"],pre["object_capacity"])==(0,2,3,1,24)
            return Path(g["linked"]["path"]),{k:pre[k] for k in ("code","objects","records","relocations","object_capacity","profile","admitted_object_sha256","immutable_link_inputs","complete_readonly_input_unchanged","input_sha256","output_sha256","workspace_sha256")}
        caller=compile("route",raw);linked,r["typed_graph"]=graph("positive",[provider,caller]);f=compare.native(linked)
        r["typed_abi"]=[abi_records(provider),abi_records(caller)];r["source_object"]=dict(source=ident(raw),object=ident(caller.read_bytes()),library=ident(linked.read_bytes()))
        e=elf(linked.read_bytes());t=e["sections"][".text"];base=C.cast(f,C.c_void_p).value-e["symbols"][compare.EX]["value"];assert C.string_at(base+t["address"],t["size"])==t["data"]
        r["original_c"]={}
        for types in (2,3,5,6):
            extra=(["-DCONFIG_ZONE_DMA","-DCONFIG_ZONE_DMA32","-DCONFIG_ZONE_DEVICE"] if types>=5 else [])+(["-DCONFIG_HIGHMEM"] if types in (3,6) else [])
            so=o/("zone-"+str(types)+".so");flags=["-shared","-fPIC","-O2","-Wall","-Wextra","-Werror","-Wno-unused-parameter",*extra];run("zone-"+str(types)+"-compile",["gcc",*flags,FIX/"oracle.c","-o",so]);r["original_c"][str(types)]=dict(flags=flags,library=ident(so.read_bytes()))
        args=[sys.executable,"-B",Path(compare.__file__),"--native",linked,"--output",o/"comparison.json","--corpus",o/"corpus.bin"]
        for types in (2,3,5,6):args.extend(["--zone-"+str(types),o/("zone-"+str(types)+".so")])
        run("compare",args);r["comparison"]=json.loads((o/"comparison.json").read_bytes())
        guard=0;page=mmap.PAGESIZE;assert page==4096
        libc=C.CDLL(None,use_errno=True);libc.mprotect.argtypes=[C.c_void_p,C.c_size_t,C.c_int];libc.mprotect.restype=C.c_int
        mapping=mmap.mmap(-1,3*page,prot=mmap.PROT_READ|mmap.PROT_WRITE);addr=C.addressof(C.c_char.from_buffer(mapping));assert libc.mprotect(addr,page,0)==0 and libc.mprotect(addr+2*page,page,0)==0
        for place in (addr+page,addr+2*page-152):
            for mode in range(6):
                row=compare.pack(mode,6,1,4,1024,10,[(1,2,3,4,5,6),(compare.MASK,4,3,2,1,0)]);assert len(row)==152
                assert libc.mprotect(addr+page,page,mmap.PROT_READ|mmap.PROT_WRITE)==0;C.memmove(place,row,len(row));assert libc.mprotect(addr+page,page,mmap.PROT_READ)==0
                assert f(place,len(row))==compare.model(row) and C.string_at(place,len(row))==row;guard+=1
        for place in (addr,addr+2*page):
            for size in (0,1,71,825):assert f(place,size)==compare.MASK;guard+=1
        assert libc.mprotect(addr,3*page,mmap.PROT_READ|mmap.PROT_WRITE)==0;mapping.close();r["actual_guarded_calls"]=guard
        ctrl=o/"gate-controls";ctrl.mkdir();_,gate,_=load_gate(ctrl,core);pb=provider.read_bytes();cb=caller.read_bytes();mut=bytearray(cb);mut[elf(cb)["sections"][".hia.abi"]["offset"]]^=1;r["gate_refusals"]={}
        for n,parts,want in (("missing-provider",[cb],10),("duplicate",[pb,pb,cb],9),("corrupt-abi",[pb,bytes(mut)],5)):
            payload=bundle(parts);code,ans,work=gate_call(gate,payload);assert code==want and ans==b"\xa5"*256,(n,code)
            for ext,z in (("bundle",payload),("answer",ans),("workspace",work)):(ctrl/(n+"."+ext)).write_bytes(z)
            r["gate_refusals"][n]=dict(code=code,output_untouched=True,bundle=ident(payload),answer=ident(ans),workspace=ident(work))
        muts={"wrong-exclusion":(b"bool.or(filter__hm,filter__mv)",b"bool.and(filter__hm,filter__mv)"),"wrong-target-special":(b"bool.or(calculate__hm,calculate__mv)",b"bool.and(calculate__hm,calculate__mv)"),"wrong-sum":(b"int.add.wrap(add__sum,add__managed)",b"int.sub.wrap(add__sum,add__managed)"),"wrong-movable-index":(b"select(plan__large,plan__two,plan__one)",b"select(plan__large,plan__one,plan__two)"),"wrong-highmem-index":(b"select(plan__t6,plan__three,plan__one)",b"select(plan__t6,plan__one,plan__one)"),"wrong-zone-wrap":(b"select(advance__end,advance__z,advance__nextzone)",b"select(advance__end,advance__nextzone,advance__nextzone)"),"wrong-zero-denominator":(b"compare.ne(plan__total,plan__z)",b"compare.eq(plan__total,plan__z)"),"wrong-target-node":(b"int.mul.wrap(calculate__target,calculate__types)",b"int.mul.wrap(calculate__z,calculate__types)")}
        r["semantic_mutants"]={}
        for n,(oldtext,new) in muts.items():
            assert raw.count(oldtext)==1;bad=compile(n,raw.replace(oldtext,new));badlib,g=graph(n+"-graph",[provider,bad]);fn=compare.native(badlib)
            for row in compare.cases():
                buf=C.create_string_buffer(row);want=compare.model(row);got=fn(buf,len(row))
                if got!=want:
                    assert f(buf,len(row))==want;r["semantic_mutants"][n]=dict(status="DETECTED",typed_graph=g,mutant_object=ident(bad.read_bytes()),input=ident(row),expected=want,observed=got);break
            else:raise AssertionError(n)
        bad=fresh/"wrong-special.o";badlib,g=graph("wrong-provider-semantic",[bad,caller]);fn=compare.native(badlib)
        for row in compare.cases():
            buf=C.create_string_buffer(row);want=compare.model(row);got=fn(buf,len(row))
            if got!=want:
                assert f(buf,len(row))==want;r["semantic_mutants"]["accepted-wrong-provider"]=dict(status="DETECTED",typed_graph=g,mutant_object=ident(bad.read_bytes()),input=ident(row),expected=want,observed=got);break
        else:raise AssertionError("accepted wrong provider")
        e=elf(linked.read_bytes());t=e["sections"][".text"];sy={n:z["value"] for n,z in e["symbols"].items()};an=stack.Analyzer(stack.decode(t["data"],t["address"],shutil.which("objdump")),[(t["address"],t["address"]+t["size"])],sy,-1,16384);b=an.function(sy[compare.EX]);bound=3*(b["bytes"]+8)+4096;assert b["return_sites"];r["stack"]=dict(raw=b["bytes"],conservative=bound,capacity=16384,strict_gate="PASS" if bound<=16384 else "HOLD",kernel_deployment_qualified=False)
        exe=o/"stack";run("stack-compile",["gcc","-O2","-std=gnu11","-Wall","-Wextra","-Werror","-pthread",ROOT/"tests/linux_zone_wmark_setup_route_v1_stack.c","-o",exe,"-ldl"])
        r["actual_protected_thread"]=json.loads(run("stack-test",["sh","-c",'ulimit -c 0; exec "$@"',"guard",exe,linked,o/"corpus.bin"]));assert r["actual_protected_thread"]==dict(status="PASS",actual_native_calls=r["comparison"]["actual_native_calls"],actual_stack_bytes=16384,caller_reserve_bytes_verified=4096,actual_guard_faults=2,read_only_corpus=True)
        assert disjoint.validate_compiler(comp)==q and raw==SRC.read_bytes();r["harnesses"]={x.relative_to(ROOT).as_posix():ident(x.read_bytes()) for x in (Path(__file__).resolve(),Path(compare.__file__),FIX/"oracle.c",ROOT/"tests/linux_zone_wmark_setup_route_v1_stack.c",SRC)};r["status"]="PASS"
    finally:(o/"report.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(r["status"],r["comparison"],r["stack"])
if __name__=="__main__":main()
