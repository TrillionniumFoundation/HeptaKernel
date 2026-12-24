#!/usr/bin/env python3
"""Real native gate24 and original first-candidate fallback route metadata."""
import argparse,ctypes as C,hashlib,json,shutil,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import bootstrap_hia_link_disjoint as disjoint
from build_hia_linux_vfs_dispatch import admit_and_link
from hia_view_prelink24 import load_gate
from hia_link_scalar_support import gate_call
from hia_link_views_support import bundle,abi_records
from virtio_blk_legacy_support import elf
import check_disk_init_boot_stack as stack
import linux_migrate_fallback_route_v1_compare as compare
FIX=ROOT/"tests/fixtures/linux_migrate_fallback_route_v1";SRC=ROOT/"src/linux_migrate_fallback_route_v1.hepta";PROVIDER=ROOT/"src/linux_migrate_fallback_v1.hepta";LOCK=ROOT/"compatibility/native-linux-migrate-fallback-route-v1-source-lock.json"
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def text(b):return elf(b)["sections"][".text"]["data"]
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("core-compiler","compiler-dir","upstream-dir","output"):p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args();o=a.output.resolve();assert o==a.output and not o.is_relative_to(ROOT);o.mkdir()
    r=dict(status="FAIL",full_linux_acceptance="HOLD",production_changed=False,scope="First metadata candidate only, stop before original page movement/effects");cmds={};r["commands"]=cmds
    def run(n,args,**kw):
        z=subprocess.run(list(map(str,args)),cwd=ROOT,capture_output=True,timeout=180,**kw);(o/(n+".stdout")).write_bytes(z.stdout);(o/(n+".stderr")).write_bytes(z.stderr)
        cmds[n]=dict(exit=z.returncode,stdout=ident(z.stdout),stderr=ident(z.stderr));assert z.returncode==0,n;return z.stdout
    try:
        core=a.core_compiler.resolve(strict=True);comp=a.compiler_dir.resolve(strict=True);dc=comp/"compiler-rebuilt-2";q=disjoint.validate_compiler(comp);up=a.upstream_dir.resolve(strict=True)
        baseline=o/"fresh-provider";run("fresh-provider",[sys.executable,"-I","-S","-B",ROOT/"tests/linux_migrate_fallback_v1_run.py","--compiler-dir",comp,"--upstream-dir",up,"--output",baseline]);base=json.loads((baseline/"report.json").read_bytes());assert base["status"]=="PASS"
        r["fresh_provider"]={x:base[x] for x in ("status","native","comparison","mutants","stack","actual_protected_thread","original_source_files","source_lock")}
        pa=(up/"page_alloc.c").read_text();ph=(up/"page_alloc.h").read_text();lock=json.loads(LOCK.read_bytes());assert lock["linux_commit"]=="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
        i=pa.index("static __always_inline struct page *\n__rmqueue_claim(");a0=pa.index("\tint min_order = order;",i);b0=pa.index("\t\tpage = get_page_from_free_area",a0)
        i=pa.index("static __always_inline struct page *\n__rmqueue_steal(");a1=pa.index("\tfor (current_order = order;",i);b1=pa.index("\t\tpage = get_page_from_free_area",a1)
        f0=ph.index("#ifdef CONFIG_ZONE_DMA32\n#define ALLOC_NOFRAGMENT");f1=ph.index("#endif",f0)+len("#endif")
        fragments={"claim_prefix.inc":pa[a0:b0].rstrip("\n")+"\n","steal_prefix.inc":pa[a1:b1].rstrip("\n")+"\n","nofragment.inc":ph[f0:f1]+"\n"}
        for n,s in fragments.items():assert (FIX/n).read_bytes()==s.encode() and ident(s.encode())==lock["exact_excerpts"][n]
        r["source_lock"]=ident(LOCK.read_bytes());r["sources"]={x.relative_to(ROOT).as_posix():ident(x.read_bytes()) for x in (SRC,PROVIDER,FIX/"oracle.c",Path(__file__).resolve(),Path(compare.__file__))}
        def compile(n,raw):
            two=[run(n+"-compile-"+str(i),[dc],input=raw,env={"PATH":""}) for i in range(2)]
            assert two[0]==two[1] and all(cmds[n+"-compile-"+str(i)]["stderr"]["bytes"]==0 for i in range(2))
            p=o/(n+".o");p.write_bytes(two[0]);return p
        provider=baseline/"native.o";assert ident(provider.read_bytes())==base["native"]["object"];route=compile("route",SRC.read_bytes())
        r["route_abi"]=abi_records(route);r["provider_abi"]=abi_records(provider)
        assert r["route_abi"][0]["parameters"]==[6] and r["route_abi"][1]["parameters"]==[1]*6 and r["route_abi"][1]["calls"]==1
        def graph(n,parts):
            d=o/n;d.mkdir();hashes=[ident(x.read_bytes())["sha256"] for x in parts];g=admit_and_link(core,d,parts,exported="native_linux_migrate_fallback_route_v1",expected_object_sha256=hashes)
            (d/"graph-private.json").write_text(json.dumps(g,indent=2));pre=g["prelink"];assert (pre["code"],pre["objects"],pre["records"],pre["relocations"],pre["object_capacity"])==(0,2,4,1,24)
            return Path(g["linked"]["path"]),{x:pre[x] for x in ("code","objects","records","relocations","object_capacity","profile","admitted_object_sha256","immutable_link_inputs","complete_readonly_input_unchanged","input_sha256","output_sha256","workspace_sha256")}
        lib,r["typed_graph"]=graph("positive",[route,provider])
        for n,extra in (("no-dma32",[]),("dma32",["-DCONFIG_ZONE_DMA32"])):
            run(n+"-c",["gcc","-shared","-fPIC","-O2","-Wall","-Wextra","-Werror","-Wno-sign-compare","-Wno-unused-variable","-DCONFIG_CMA","-DCONFIG_MEMORY_ISOLATION",*extra,FIX/"oracle.c","-o",o/(n+".so")])
        run("comparison",[sys.executable,"-I","-S","-B",ROOT/"tests/linux_migrate_fallback_route_v1_compare.py","--route",lib,"--provider",baseline/"native.so","--dma32",o/"dma32.so","--no-dma32",o/"no-dma32.so","--output",o/"comparison.json"])
        r["comparison"]=json.loads((o/"comparison.json").read_bytes())
        wrongsrc=b'''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_find_suitable_fallback_v1)
fn native_linux_find_suitable_fallback_v1(a:u64,b:u64,c:u64,d:u64,e:u64,f:u64) -> (u32) effects(trap) entry(start)
block start(a:u64,b:u64,c:u64,d:u64,e:u64,f:u64)
  result:u32 = int.cast(a) {"mode":"wrap"}
  ret(result)
end
'''
        wrong=compile("wrong-result",wrongsrc);ctrl=o/"gate-controls";ctrl.mkdir();_,gate,receipt=load_gate(ctrl,core);r["gate_refusals"]={}
        for n,parts,want in (("missing-provider",[route],10),("duplicate-provider",[route,provider,provider],9),("wrong-result",[route,wrong],8)):
            data=bundle([x.read_bytes() for x in parts]);code,ans,w=gate_call(gate,data);assert code==want and ans==b"\xa5"*256
            for suffix,x in (("bundle",data),("answer",ans),("workspace",w)):(ctrl/(n+"."+suffix)).write_bytes(x)
            r["gate_refusals"][n]=dict(code=code,output_untouched=True,bundle=ident(data),answer=ident(ans),workspace=ident(w))
        raw=SRC.read_bytes();old=compare.native(lib);r["semantic_mutants"]={}
        muts={"ignore-dma32-config":(b"bool.and(claim_plan__nc,claim_plan__below)",b"bool.and(claim_plan__nset,claim_plan__below)"),
            "wrong-descending-start":(b"jump scan(claim_plan__cr,claim_plan__ten,claim_plan__minord,claim_plan__zero2)",b"jump scan(claim_plan__cr,claim_plan__minord,claim_plan__minord,claim_plan__zero2)"),
            "wrong-ascending-start":(b"jump scan(steal_plan__sr,steal_plan__so,steal_plan__ten2,steal_plan__zero3)",b"jump scan(steal_plan__sr,steal_plan__ten2,steal_plan__ten2,steal_plan__zero3)"),
            "wrong-noclaim-result":(b'noclaim_result__constno:u64 = const() {"value":16711682}',b'noclaim_result__constno:u64 = const() {"value":16711681}'),
            "wrong-found-migratetype":(b"int.shl.checked(pack_found__pm,pack_found__ps)",b"int.shl.checked(pack_found__po,pack_found__ps)")}
        def detect(name,parts):
            bad,g=graph("mutant-"+name,parts);f=compare.native(bad)
            for row in compare.cases():
                want=compare.model(row);b=C.create_string_buffer(row);got=f(b,len(row))
                if got!=want:
                    assert old(b,len(row))==want;r["semantic_mutants"][name]=dict(status="DETECTED",graph=g,old=want,mutant=got,input=row.hex());return
            raise AssertionError(name)
        for n,(oldstr,newstr) in muts.items():
            assert raw.count(oldstr)==1;mut=compile(n,raw.replace(oldstr,newstr));detect(n,[mut,provider])
        psrc=PROVIDER.read_bytes();needle=b"bool.and(claim,denied)";assert psrc.count(needle)==1
        badp=compile("provider-claim-precedence",psrc.replace(needle,b"bool.and(claim,should)"));detect("provider-claim-precedence",[route,badp])
        p=elf(lib.read_bytes());t=p["sections"][".text"];dcod=stack.decode(t["data"],t["address"],shutil.which("objdump"));sy={n:x["value"] for n,x in p["symbols"].items()};an=stack.Analyzer(dcod,[(t["address"],t["address"]+t["size"])],sy,-1,262144)
        b=an.function(sy["native_linux_migrate_fallback_route_v1"]);r["stack"]=dict(raw_synchronous_bytes=b["bytes"],conservative_three_context_plus_4k=3*(b["bytes"]+8)+4096,kernel_deployment_qualified=False)
        assert disjoint.validate_compiler(comp)==q;r["status"]="PASS"
    finally:(o/"report.json").write_text(json.dumps(r,indent=2,sort_keys=True)+"\n")
    print(r["status"],r["comparison"],r["stack"])
if __name__=="__main__":main()
