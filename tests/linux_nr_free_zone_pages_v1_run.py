#!/usr/bin/env python3
"""Real original Linux zonelist aggregate, immutable typed HIA and edge proofs."""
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
import linux_nr_free_zone_pages_v1_compare as compare
SRC=ROOT/"src/linux_nr_free_zone_pages_v1.hepta";FIX=ROOT/"tests/fixtures/linux_nr_free_zone_pages_v1";LOCK=ROOT/"compatibility/native-linux-nr-free-zone-pages-v1-source-lock.json"
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def text(b):return elf(b)["sections"][".text"]["data"]
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__)
    for x in ("core-compiler","compiler-dir","upstream-dir","output"):p.add_argument("--"+x,type=Path,required=True)
    a=p.parse_args();o=a.output.resolve();assert a.output==o and not o.is_relative_to(ROOT);o.mkdir()
    r=dict(status="FAIL",full_linux_acceptance="HOLD",production_changed=False,live_zone_or_cpu_access=False);cmds={};r["commands"]=cmds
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
        r["source_lock"]=ident(LOCK.read_bytes());r["original_source_files"]=lock["source_files"];r["exact_excerpts"]=lock["exact_excerpts"]
        comp=a.compiler_dir.resolve(strict=True);q=disjoint.validate_compiler(comp);compiler=comp/"compiler-rebuilt-2";core=a.core_compiler.resolve(strict=True);raw=SRC.read_bytes();r["compiler"]=ident(compiler.read_bytes())
        def compile(n,src):
            two=[run(n+"-compiler-"+str(i),[compiler],input=src,env={"PATH":""}) for i in range(2)]
            assert two[0]==two[1] and all(cmds[n+"-compiler-"+str(i)]["stderr"]["bytes"]==0 for i in range(2))
            obj=o/(n+".o");obj.write_bytes(two[0]);assert not run(n+"-undefined",["nm","-u",obj]).strip();return obj
        def graph(n,obj):
            d=o/n;d.mkdir();g=admit_and_link(core,d,[obj],exported=compare.EX,expected_object_sha256=[ident(obj.read_bytes())["sha256"]]);(d/"graph-private.json").write_text(json.dumps(g,indent=2));pre=g["prelink"]
            assert (pre["code"],pre["objects"],pre["records"],pre["relocations"],pre["object_capacity"])==(0,1,1,0,24)
            path=Path(g["linked"]["path"]);assert text(path.read_bytes())==text(obj.read_bytes())
            return path,{k:pre[k] for k in ("code","objects","records","relocations","object_capacity","profile","admitted_object_sha256","immutable_link_inputs","complete_readonly_input_unchanged","input_sha256","output_sha256","workspace_sha256")}
        obj=compile("native",raw);linked,r["typed_graph"]=graph("positive",obj);f=compare.native(linked);r["typed_abi"]=abi_records(obj);r["source_object"]=dict(source=ident(raw),object=ident(obj.read_bytes()),library=ident(linked.read_bytes()))
        e=elf(linked.read_bytes());t=e["sections"][".text"];base=C.cast(f,C.c_void_p).value-e["symbols"][compare.EX]["value"];assert C.string_at(base+t["address"],t["size"])==t["data"]
        r["original_c"]={}
        for n,extra in (("min",[]),("max",["-DCONFIG_ZONE_DMA","-DCONFIG_ZONE_DMA32","-DCONFIG_ZONE_DEVICE"])):
            so=o/(n+".so");flags=["-shared","-fPIC","-O2","-Wall","-Wextra","-Werror","-Wno-unused-parameter","-Wno-sign-compare",*extra];run(n+"-compile",["gcc",*flags,FIX/"oracle.c","-o",so]);r["original_c"][n]=dict(flags=flags,library=ident(so.read_bytes()))
        run("compare",[sys.executable,"-I","-S","-B",Path(compare.__file__),"--native",linked,"--min",o/"min.so","--max",o/"max.so","--output",o/"comparison.json","--corpus",o/"corpus.bin"]);r["comparison"]=json.loads((o/"comparison.json").read_bytes())
        guard=0;page=mmap.PAGESIZE;assert page==4096
        libc=C.CDLL(None,use_errno=True);libc.mprotect.argtypes=[C.c_void_p,C.c_size_t,C.c_int];libc.mprotect.restype=C.c_int
        mapping=mmap.mmap(-1,3*page,prot=mmap.PROT_READ|mmap.PROT_WRITE);addr=C.addressof(C.c_char.from_buffer(mapping));assert libc.mprotect(addr,page,0)==0 and libc.mprotect(addr+2*page,page,0)==0
        for place in (addr+page,addr+2*page-112):
            for mode in (0,1):
                rawrow=compare.pack(mode,5,4,[(1,4,100,compare.MASK,1),compare.END]);assert libc.mprotect(addr+page,page,mmap.PROT_READ|mmap.PROT_WRITE)==0;C.memmove(place,rawrow,len(rawrow));assert libc.mprotect(addr+page,page,mmap.PROT_READ)==0
                assert f(place,len(rawrow))==compare.model(rawrow)[1] and C.string_at(place,len(rawrow))==rawrow;guard+=1
        # Probe no reads after the original terminator: advertised bounded
        # tail is inaccessible. No valid kernel pointer assumption is added.
        place=addr+2*page-72
        for mode in (0,1):
            prefix=struct.pack("<4Q",mode,5,4,2)+struct.pack("<5Q",*compare.END)
            assert libc.mprotect(addr+page,page,mmap.PROT_READ|mmap.PROT_WRITE)==0;C.memmove(place,prefix,len(prefix));assert libc.mprotect(addr+page,page,mmap.PROT_READ)==0
            assert f(place,112)==(1 if mode else 0);guard+=1
        for place in (addr,addr+2*page):
            for size in (0,31,71,5193):assert f(place,size)==compare.MASK;guard+=1
        assert libc.mprotect(addr,3*page,mmap.PROT_READ|mmap.PROT_WRITE)==0;mapping.close();r["actual_guarded_calls"]=guard;r["actual_inaccessible_tail_after_terminator"]=2
        ctrl=o/"gate-controls";ctrl.mkdir();_,gate,_=load_gate(ctrl,core);b=obj.read_bytes();mut=bytearray(b);mut[elf(b)["sections"][".hia.abi"]["offset"]]^=1;r["gate_refusals"]={}
        for n,parts,want in (("duplicate",[b,b],9),("corrupt-abi",[bytes(mut)],5)):
            payload=bundle(parts);code,ans,work=gate_call(gate,payload);assert code==want and ans==b"\xa5"*256
            for ext,z in (("bundle",payload),("answer",ans),("workspace",work)):(ctrl/(n+"."+ext)).write_bytes(z)
            r["gate_refusals"][n]=dict(code=code,output_untouched=True,bundle=ident(payload),answer=ident(ans),workspace=ident(work))
        muts={"offset-filter":(b"compare.le(filter__idx,filter__off)",b"compare.lt(filter__idx,filter__off)"),"wrong-boost":(b"int.add.wrap(add__high,add__boost)",b"int.sub.wrap(add__high,add__boost)"),"wrong-positive":(b"compare.gt(add__managed,add__wmark)",b"compare.lt(add__managed,add__wmark)"),"wrong-sum":(b"int.add.wrap(add__sum,add__part)",b"int.sub.wrap(add__sum,add__part)"),"wrong-index-domain":(b"compare.lt(record__idx,record__types)",b"compare.le(record__idx,record__types)"),"bad-terminator":(b"compare.eq(terminator__idx,terminator__zero)",b"compare.ge(terminator__idx,terminator__zero)"),"too-small-cap":(b'header__cap:u64 = const() {"value":129}',b'header__cap:u64 = const() {"value":128}'),"wrong-status":(b"select(done__value,done__sum,done__one)",b"select(done__value,done__one,done__sum)"),"missing-terminator":(b"branch scan__more record(scan__r,scan__mode,scan__types,scan__off,scan__count,scan__index,scan__sum) invalid()",b"branch scan__more record(scan__r,scan__mode,scan__types,scan__off,scan__count,scan__index,scan__sum) done(scan__mode,scan__sum)")}
        r["semantic_mutants"]={}
        for n,(old,new) in muts.items():
            assert raw.count(old)==1;bad=compile(n,raw.replace(old,new));assert text(bad.read_bytes())!=text(obj.read_bytes());badlib,g=graph(n+"-graph",bad);fn=compare.native(badlib)
            for row in compare.cases():
                buf=C.create_string_buffer(row);_,want=compare.model(row);got=fn(buf,len(row))
                if got!=want:
                    assert f(buf,len(row))==want;r["semantic_mutants"][n]=dict(status="DETECTED",typed_graph=g,mutant_object=ident(bad.read_bytes()),input=ident(row),expected=want,observed=got);break
            else:raise AssertionError(n)
        e=elf(obj.read_bytes());t=e["sections"][".text"];sy={n:z["value"] for n,z in e["symbols"].items()};an=stack.Analyzer(stack.decode(t["data"],t["address"],shutil.which("objdump")),[(t["address"],t["address"]+t["size"])],sy,-1,16384);b=an.function(sy[compare.EX]);bound=3*(b["bytes"]+8)+4096;assert b["return_sites"];r["stack"]=dict(raw=b["bytes"],conservative=bound,capacity=16384,strict_gate="PASS" if bound<=16384 else "HOLD",kernel_deployment_qualified=False)
        exe=o/"stack";run("stack-compile",["gcc","-O2","-std=gnu11","-Wall","-Wextra","-Werror","-pthread",ROOT/"tests/linux_nr_free_zone_pages_v1_stack.c","-o",exe,"-ldl"])
        r["actual_protected_thread"]=json.loads(run("stack-test",["sh","-c",'ulimit -c 0; exec "$@"',"guard",exe,linked,o/"corpus.bin"]));assert r["actual_protected_thread"]==dict(status="PASS",actual_native_calls=r["comparison"]["actual_native_calls"],actual_stack_bytes=16384,caller_reserve_bytes_verified=4096,actual_guard_faults=2,read_only_corpus=True)
        assert disjoint.validate_compiler(comp)==q and raw==SRC.read_bytes();r["harnesses"]={x.relative_to(ROOT).as_posix():ident(x.read_bytes()) for x in (Path(__file__).resolve(),Path(compare.__file__),FIX/"oracle.c",ROOT/"tests/linux_nr_free_zone_pages_v1_stack.c",SRC)};r["status"]="PASS"
    finally:(o/"report.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(r["status"],r["comparison"],r["stack"])
if __name__=="__main__":main()
