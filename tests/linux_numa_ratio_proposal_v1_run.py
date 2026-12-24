#!/usr/bin/env python3
"""Original NUMA copied ratio provider and actual typed node proposal."""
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
import linux_numa_ratio_proposal_v1_compare as compare
SRC=ROOT/"src/linux_numa_ratio_proposal_route_v1.hepta";PROVIDER=ROOT/"src/linux_numa_ratio_contribution_v1.hepta";FIX=ROOT/"tests/fixtures/linux_numa_ratio_proposal_v1";LOCK=ROOT/"compatibility/native-linux-numa-ratio-proposal-v1-source-lock.json"
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def text(b):return elf(b)["sections"][".text"]["data"]
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__)
    for x in ("core-compiler","compiler-dir","upstream-dir","output"):p.add_argument("--"+x,type=Path,required=True)
    a=p.parse_args();o=a.output.resolve();assert a.output==o and not o.is_relative_to(ROOT);o.mkdir()
    r=dict(status="FAIL",full_linux_acceptance="HOLD",production_changed=False,live_numa_node_or_configuration_access=False);cmds={};r["commands"]=cmds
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
        for name,row in lock["inherited_iterator_excerpts"].items():
            b=(ROOT/"tests/fixtures/linux_zone_wmark_setup_route_v1"/name).read_bytes();assert ident(b)==row and any(b in v for v in up.values()),name
        b=(ROOT/"tests/fixtures/linux_zone_wmark_setup_proposal_v1/managed.inc").read_bytes();assert ident(b)==lock["inherited_managed"] and any(b in v for v in up.values())
        r["source_lock"]=ident(LOCK.read_bytes());r["original_source_files"]=lock["source_files"];r["exact_excerpts"]=lock["exact_excerpts"];r["inherited"]=dict(iterator=lock["inherited_iterator_excerpts"],managed=lock["inherited_managed"])
        comp=a.compiler_dir.resolve(strict=True);q=disjoint.validate_compiler(comp);compiler=comp/"compiler-rebuilt-2";core=a.core_compiler.resolve(strict=True);raw=SRC.read_bytes();pb=PROVIDER.read_bytes();r["compiler"]=ident(compiler.read_bytes())
        def compile(n,src):
            two=[run(n+"-compiler-"+str(i),[compiler],input=src,env={"PATH":""}) for i in range(2)]
            assert two[0]==two[1] and all(cmds[n+"-compiler-"+str(i)]["stderr"]["bytes"]==0 for i in range(2));obj=o/(n+".o");obj.write_bytes(two[0]);return obj
        def graph(n,objs):
            d=o/n;d.mkdir();g=admit_and_link(core,d,objs,exported=compare.EX,expected_object_sha256=[ident(x.read_bytes())["sha256"] for x in objs]);(d/"graph-private.json").write_text(json.dumps(g,indent=2));pre=g["prelink"]
            assert (pre["code"],pre["objects"],pre["records"],pre["relocations"],pre["object_capacity"])==(0,2,3,1,24)
            return Path(g["linked"]["path"]),{k:pre[k] for k in ("code","objects","records","relocations","object_capacity","profile","admitted_object_sha256","immutable_link_inputs","complete_readonly_input_unchanged","input_sha256","output_sha256","workspace_sha256")}
        provider=compile("provider",pb);caller=compile("route",raw);linked,r["typed_graph"]=graph("positive",[provider,caller]);f=compare.native(linked);r["typed_abi"]=[abi_records(provider),abi_records(caller)];r["source_objects"]={n:dict(source=ident(s),object=ident(p.read_bytes())) for n,s,p in (("provider",pb,provider),("caller",raw,caller))}
        e=elf(linked.read_bytes());t=e["sections"][".text"];base=C.cast(f,C.c_void_p).value-e["symbols"][compare.EX]["value"];assert C.string_at(base+t["address"],t["size"])==t["data"]
        separate=o/"provider.so";run("provider-link",["ld","-shared","-z","noexecstack","--no-undefined","-o",separate,provider]);assert text(separate.read_bytes())==text(provider.read_bytes());r["provider_library"]=ident(separate.read_bytes())
        r["original_c"]={}
        for types in (2,3,5,6):
            extra=(["-DCONFIG_ZONE_DMA","-DCONFIG_ZONE_DMA32","-DCONFIG_ZONE_DEVICE"] if types>=5 else [])+(["-DCONFIG_HIGHMEM"] if types in (3,6) else [])
            so=o/("zone-"+str(types)+".so");flags=["-shared","-fPIC","-O2","-Wall","-Wextra","-Werror","-Wno-unused-parameter","-fsanitize=undefined","-fno-sanitize-recover=undefined","-DCONFIG_NUMA",*extra];run("zone-"+str(types)+"-compile",["gcc",*flags,FIX/"oracle.c","-o",so]);r["original_c"][str(types)]=dict(flags=flags,library=ident(so.read_bytes()))
        args=[sys.executable,"-I","-S","-B",Path(compare.__file__),"--native",linked,"--provider",separate,"--output",o/"comparison.json","--corpus",o/"corpus.bin","--scalar-corpus",o/"scalar-corpus.bin"]
        for types in (2,3,5,6):args.extend(["--zone-"+str(types),o/("zone-"+str(types)+".so")])
        run("compare",args);r["comparison"]=json.loads((o/"comparison.json").read_bytes())
        page=mmap.PAGESIZE;assert page==4096;guard=0
        libc=C.CDLL(None,use_errno=True);libc.mprotect.argtypes=[C.c_void_p,C.c_size_t,C.c_int];libc.mprotect.restype=C.c_int
        mapping=mmap.mmap(-1,3*page,prot=mmap.PROT_READ|mmap.PROT_WRITE);addr=C.addressof(C.c_char.from_buffer(mapping));assert libc.mprotect(addr,page,0)==0 and libc.mprotect(addr+2*page,page,0)==0
        for place in (addr+page,addr+2*page-144):
            for mode in range(3):
                row=compare.pack(mode,6,1,100,50,[(1,2,3,4,5,6),(compare.MASK,4,3,2,1,0)]);assert len(row)==144
                assert libc.mprotect(addr+page,page,mmap.PROT_READ|mmap.PROT_WRITE)==0;C.memmove(place,row,len(row));assert libc.mprotect(addr+page,page,mmap.PROT_READ)==0
                assert f(place,len(row))==compare.model(row)[1] and C.string_at(place,len(row))==row;guard+=1
        for place in (addr,addr+2*page):
            for size in (0,1,63,817):assert f(place,size)==compare.MASK;guard+=1
        assert libc.mprotect(addr,3*page,mmap.PROT_READ|mmap.PROT_WRITE)==0;mapping.close();r["actual_guarded_calls"]=guard
        ctrl=o/"gate-controls";ctrl.mkdir();_,gate,_=load_gate(ctrl,core);pr=provider.read_bytes();cr=caller.read_bytes();mut=bytearray(cr);mut[elf(cr)["sections"][".hia.abi"]["offset"]]^=1;r["gate_refusals"]={}
        for n,parts,want in (("missing-provider",[cr],10),("duplicate",[pr,pr,cr],9),("corrupt-abi",[pr,bytes(mut)],5)):
            payload=bundle(parts);code,ans,work=gate_call(gate,payload);assert code==want and ans==b"\xa5"*256
            for ext,z in (("bundle",payload),("answer",ans),("workspace",work)):(ctrl/(n+"."+ext)).write_bytes(z)
            r["gate_refusals"][n]=dict(code=code,output_untouched=True,bundle=ident(payload),answer=ident(ans),workspace=ident(work))
        pmuts={"wrong-ratio-bound":(b'maxratio:u64 = const() {"value":100}',b'maxratio:u64 = const() {"value":99}'),"wrong-product":(b"int.mul.wrap(cm,cr)",b"int.add.wrap(cm,cr)"),"wrong-reciprocal":(b'low:u64 = const() {"value":4123168604}',b'low:u64 = const() {"value":1}'),"wrong-correction":(b"compare.ge(r,divisor)",b"compare.gt(r,divisor)")}
        rmuts={"wrong-ratio-select":(b"select(choose__slabmode,choose__slab,choose__unmapped)",b"select(choose__slabmode,choose__unmapped,choose__slab)"),"wrong-target":(b"int.mul.wrap(choose__target,choose__types)",b"int.mul.wrap(choose__z,choose__types)"),"wrong-sum":(b"int.add.wrap(add__sum,add__part)",b"int.sub.wrap(add__sum,add__part)"),"wrong-status":(b"compare.eq(choose__mode,choose__two)",b"compare.ne(choose__mode,choose__two)"),"wrong-ratio-domain":(b'header__hundred:u64 = const() {"value":100}',b'header__hundred:u64 = const() {"value":99}')}
        r["semantic_mutants"]={}
        for tag,muts,src in (("provider",pmuts,pb),("caller",rmuts,raw)):
            for n,(old,new) in muts.items():
                assert src.count(old)==1;bad=compile(n,src.replace(old,new));lib,g=graph(n+"-graph",[bad,caller] if tag=="provider" else [provider,bad]);fn=compare.native(lib)
                for row in compare.cases():
                    buf=C.create_string_buffer(row);_,want=compare.model(row);got=fn(buf,len(row))
                    if got!=want:
                        assert f(buf,len(row))==want;r["semantic_mutants"][n]=dict(status="DETECTED",typed_graph=g,mutant_object=ident(bad.read_bytes()),input=ident(row),expected=want,observed=got);break
                else:raise AssertionError(n)
        r["stack"]={}
        for tag,lib,ex in (("scalar",provider,"native_linux_numa_ratio_contribution_v1"),("route",linked,compare.EX)):
            e=elf(lib.read_bytes());t=e["sections"][".text"];sy={n:z["value"] for n,z in e["symbols"].items()};an=stack.Analyzer(stack.decode(t["data"],t["address"],shutil.which("objdump")),[(t["address"],t["address"]+t["size"])],sy,-1,16384);b=an.function(sy[ex]);bound=3*(b["bytes"]+8)+4096;assert b["return_sites"];r["stack"][tag]=dict(raw=b["bytes"],conservative=bound,capacity=16384,strict_gate="PASS" if bound<=16384 else "HOLD",kernel_deployment_qualified=False)
        r["actual_protected_threads"]={}
        for tag,source,lib,corpus,count in (("route","linux_numa_ratio_proposal_v1_stack.c",linked,o/"corpus.bin",r["comparison"]["actual_route_calls"]),("scalar","linux_numa_ratio_contribution_v1_stack.c",separate,o/"scalar-corpus.bin",r["comparison"]["actual_scalar_calls"])):
            exe=o/("stack-"+tag);run("stack-compile-"+tag,["gcc","-O2","-std=gnu11","-Wall","-Wextra","-Werror","-pthread",ROOT/"tests"/source,"-o",exe,"-ldl"])
            result=json.loads(run("stack-"+tag,["sh","-c",'ulimit -c 0; exec "$@"',"guard",exe,lib,corpus]));assert result==dict(status="PASS",actual_native_calls=count,actual_stack_bytes=16384,caller_reserve_bytes_verified=4096,actual_guard_faults=2,read_only_corpus=True);r["actual_protected_threads"][tag]=result
        assert disjoint.validate_compiler(comp)==q and raw==SRC.read_bytes() and pb==PROVIDER.read_bytes();r["harnesses"]={x.relative_to(ROOT).as_posix():ident(x.read_bytes()) for x in (Path(__file__).resolve(),Path(compare.__file__),FIX/"oracle.c",ROOT/"tests/linux_numa_ratio_proposal_v1_stack.c",ROOT/"tests/linux_numa_ratio_contribution_v1_stack.c",SRC,PROVIDER)};r["status"]="PASS"
    finally:(o/"report.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(r["status"],r["comparison"],r["stack"])
if __name__=="__main__":main()
