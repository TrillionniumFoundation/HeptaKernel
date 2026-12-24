#!/usr/bin/env python3
"""Native PCP value configuration: original Linux C MMU/NOMMU, typed and direct."""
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
import linux_pcp_zone_config_v1_compare as compare
import linux_pcp_zone_config_v1_scalar as scalars
SRC=ROOT/"src/linux_pcp_zone_config_v1.hepta";ROUTE=ROOT/"src/linux_pcp_zone_config_route_v1.hepta";FIX=ROOT/"tests/fixtures/linux_pcp_zone_config_v1";LOCK=ROOT/"compatibility/native-linux-pcp-zone-config-v1-source-lock.json"
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def text(b):return elf(b)["sections"][".text"]["data"]
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__)
    for x in ("core-compiler","compiler-dir","upstream-dir","output"):p.add_argument("--"+x,type=Path,required=True)
    a=p.parse_args();o=a.output.resolve();assert a.output==o and not o.is_relative_to(ROOT);o.mkdir()
    r=dict(status="FAIL",full_linux_acceptance="HOLD",production_changed=False,live_pcp_or_cpu_topology_effects=False);cmds={};r["commands"]=cmds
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
        comp=a.compiler_dir.resolve(strict=True);q=disjoint.validate_compiler(comp);compiler=comp/"compiler-rebuilt-2";core=a.core_compiler.resolve(strict=True);raw=SRC.read_bytes();rr=ROUTE.read_bytes();r["compiler"]=ident(compiler.read_bytes())
        def compile(n,src):
            two=[run(n+"-compiler-"+str(i),[compiler],input=src,env={"PATH":""}) for i in range(2)]
            assert two[0]==two[1] and all(cmds[n+"-compiler-"+str(i)]["stderr"]["bytes"]==0 for i in range(2))
            obj=o/(n+".o");obj.write_bytes(two[0]);return obj
        def graph(n,objs):
            d=o/n;d.mkdir();g=admit_and_link(core,d,objs,exported=compare.EX,expected_object_sha256=[ident(x.read_bytes())["sha256"] for x in objs]);(d/"graph-private.json").write_text(json.dumps(g,indent=2));pre=g["prelink"]
            assert (pre["code"],pre["objects"],pre["records"],pre["relocations"],pre["object_capacity"])==(0,2,7,3,24)
            return Path(g["linked"]["path"]),{k:pre[k] for k in ("code","objects","records","relocations","object_capacity","profile","admitted_object_sha256","immutable_link_inputs","complete_readonly_input_unchanged","input_sha256","output_sha256","workspace_sha256")}
        provider=compile("provider",raw);caller=compile("caller",rr);linked,r["typed_graph"]=graph("positive",[provider,caller]);f=compare.native(linked)
        r["typed_abi"]=[abi_records(provider),abi_records(caller)];r["source_object_bindings"]=[dict(source=ident(s),object=ident(p.read_bytes())) for p,s in ((provider,raw),(caller,rr))]
        lib=o/"provider.so";run("standalone-link",["ld","-shared","-z","noexecstack","--no-undefined","-o",lib,provider]);assert text(lib.read_bytes())==text(provider.read_bytes())
        fs=scalars.native(lib);e=elf(lib.read_bytes());t=e["sections"][".text"];base=C.cast(fs[0],C.c_void_p).value-e["symbols"][scalars.NAMES[0]]["value"];assert C.string_at(base+t["address"],t["size"])==t["data"]
        r["original_c"]={}
        for n,extra in (("mmu",["-DCONFIG_MMU"]),("nommu",["-Wno-unused-function","-Wno-unused-parameter"])):
            so=o/(n+".so");flags=["-shared","-fPIC","-O2","-Wall","-Wextra","-Werror",*extra];run(n+"-compile",["gcc",*flags,FIX/"oracle.c","-o",so]);r["original_c"][n]=dict(flags=flags,library=ident(so.read_bytes()))
        run("route-compare",[sys.executable,"-I","-S","-B",Path(compare.__file__),"--native",linked,"--mmu",o/"mmu.so","--nommu",o/"nommu.so","--output",o/"comparison.json","--corpus",o/"corpus.bin"]);r["route_comparison"]=json.loads((o/"comparison.json").read_bytes())
        run("scalar-compare",[sys.executable,"-B",Path(scalars.__file__),"--native",lib,"--mmu",o/"mmu.so","--nommu",o/"nommu.so","--output",o/"scalar.json"]);r["scalar_comparison"]=json.loads((o/"scalar.json").read_bytes())
        guard=0
        page=mmap.PAGESIZE;assert page==4096
        libc=C.CDLL(None,use_errno=True);libc.mprotect.argtypes=[C.c_void_p,C.c_size_t,C.c_int];libc.mprotect.restype=C.c_int
        mapping=mmap.mmap(-1,3*page,prot=mmap.PROT_READ|mmap.PROT_WRITE);addr=C.addressof(C.c_char.from_buffer(mapping));assert libc.mprotect(addr,page,0)==0 and libc.mprotect(addr+2*page,page,0)==0
        for place in (addr+page,addr+2*page-72):
            for mode in range(4):
                row=(mode,1,262144,compare.MASK,1,1,1,2,0);b=struct.pack("<9Q",*row)
                assert libc.mprotect(addr+page,page,mmap.PROT_READ|mmap.PROT_WRITE)==0;C.memmove(place,b,72)
                assert libc.mprotect(addr+page,page,mmap.PROT_READ)==0;assert f(place,72)==compare.model(row) and C.string_at(place,72)==b;guard+=1
        for place in (addr,addr+2*page):
            for size in (0,1,64,71,73,80):assert f(place,size)==compare.MASK;guard+=1
        assert libc.mprotect(addr,3*page,mmap.PROT_READ|mmap.PROT_WRITE)==0;mapping.close();r["actual_readonly_guarded_calls"]=guard
        ctrl=o/"gate-controls";ctrl.mkdir();_,gate,_=load_gate(ctrl,core);pb=provider.read_bytes();cb=caller.read_bytes();mut=bytearray(cb);mut[elf(cb)["sections"][".hia.abi"]["offset"]]^=1;r["gate_refusals"]={}
        for n,parts,want in (("missing-provider",[cb],10),("duplicate",[pb,pb,cb],9),("corrupt-abi",[pb,bytes(mut)],5)):
            payload=bundle(parts);code,ans,work=gate_call(gate,payload);assert code==want and ans==b"\xa5"*256,(n,code)
            for ext,b in (("bundle",payload),("answer",ans),("workspace",work)):(ctrl/(n+"."+ext)).write_bytes(b)
            r["gate_refusals"][n]=dict(code=code,output_untouched=True,bundle=ident(payload),answer=ident(ans),workspace=ident(work))
        pmuts={"batch-cap":(b'cap:u64 = const() {"value":64}',b'cap:u64 = const() {"value":32}'),"batch-rounding":(b"int.add.wrap(rb,half)",b"int.add.wrap(rb,rb)"),"batch-nommu":(b"compare.eq(em,ez)",b"compare.ne(em,ez)"),"low-boost-wrap":(b"int.add.wrap(wl,wb)",b"int.sub.wrap(wl,wb)"),"fraction-choice":(b"compare.eq(cf,cz)",b"compare.ne(cf,cz)"),"wrong-cpu-split":(b"select(empty,so,n)",b"select(empty,so,so)"),"signed-narrowing":(b"bool.or(neg,low)",b"bool.and(neg,low)"),"minimum-batch-high":(b'int.mul.wrap(cb,four)',b'int.add.wrap(cb,four)')}
        rmuts={"automatic-max-fraction":(b"select(select_fraction__auto_max,select_fraction__f8,select_fraction__ff)",b"select(select_fraction__auto_max,select_fraction__ff,select_fraction__ff)"),"manual-high-mode":(b"bool.and(select_fraction__maxmode,select_fraction__auto)",b"bool.or(select_fraction__maxmode,select_fraction__auto)")}
        # Fraction-choice mutation reaches denominator 0 in private div64;
        # it is a bounded loop, not a divide instruction or real side effect.
        r["semantic_mutants"]={}
        for kind,muts in (("provider",pmuts),("caller",rmuts)):
            for n,(old,new) in muts.items():
                b=raw if kind=="provider" else rr;assert b.count(old)==1,(n,b.count(old));obj=compile(n,b.replace(old,new));parts=[obj,caller] if kind=="provider" else [provider,obj]
                bad,g=graph(n+"-graph",parts);fn=compare.native(bad)
                for row in compare.cases():
                    p=struct.pack("<9Q",*row);buf=C.create_string_buffer(p);want=compare.model(row);got=fn(buf,72)
                    if got!=want:
                        assert f(buf,72)==want;r["semantic_mutants"][n]=dict(status="DETECTED",typed_graph=g,row=row,expected=want,observed=got,mutant_object=ident(obj.read_bytes()));break
                else:raise AssertionError(n)
        def measure(path,names):
            e=elf(path.read_bytes());t=e["sections"][".text"];sy={n:z["value"] for n,z in e["symbols"].items()};an=stack.Analyzer(stack.decode(t["data"],t["address"],shutil.which("objdump")),[(t["address"],t["address"]+t["size"])],sy,-1,16384);out={}
            for n in names:
                b=an.function(sy[n]);bound=3*(b["bytes"]+8)+4096;assert b["return_sites"];out[n]=dict(raw=b["bytes"],conservative=bound,capacity=16384,strict_gate="PASS" if bound<=16384 else "HOLD",kernel_deployment_qualified=False)
            return out
        r["scalar_stack"]=measure(provider,scalars.NAMES);r["typed_stack"]=measure(linked,[compare.EX])
        exe=o/"stack";run("stack-compile",["gcc","-O2","-std=gnu11","-Wall","-Wextra","-Werror","-pthread",ROOT/"tests/linux_pcp_zone_config_v1_stack.c","-o",exe,"-ldl"])
        r["actual_protected_thread"]=json.loads(run("stack-test",["sh","-c",'ulimit -c 0; exec "$@"',"guard",exe,linked,o/"corpus.bin"]));assert r["actual_protected_thread"]==dict(status="PASS",actual_native_calls=r["route_comparison"]["actual_native_route_calls"],actual_stack_bytes=16384,caller_reserve_bytes_verified=4096,actual_guard_faults=2,read_only_corpus=True)
        assert disjoint.validate_compiler(comp)==q and raw==SRC.read_bytes() and rr==ROUTE.read_bytes()
        r["harnesses"]={x.relative_to(ROOT).as_posix():ident(x.read_bytes()) for x in (Path(__file__).resolve(),Path(compare.__file__),Path(scalars.__file__),FIX/"oracle.c",ROOT/"tests/linux_pcp_zone_config_v1_stack.c",SRC,ROUTE)};r["status"]="PASS"
    finally:(o/"report.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(r["status"],r["route_comparison"],r["scalar_comparison"],r["scalar_stack"],r["typed_stack"])
if __name__=="__main__":main()
