#!/usr/bin/env python3
"""Independent smaller native watermark route, unchanged provider, actual typed gate."""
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
import linux_zone_watermark_route_v1_compare as compare
FIX=ROOT/"tests/fixtures/linux_zone_watermark_route_v1"
SRC=ROOT/"src/linux_zone_watermark_route_compact_v2.hepta"
PROVIDER=ROOT/"src/linux_zone_watermark_compact_v3.hepta"
LOCK=ROOT/"compatibility/native-linux-zone-watermark-route-v1-source-lock.json"
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def text(b):return elf(b)["sections"][".text"]["data"]
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("core-compiler","compiler-dir","upstream-dir","output"):p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args();o=a.output.resolve();assert o==a.output and not o.is_relative_to(ROOT);o.mkdir()
    r=dict(status="FAIL",full_linux_acceptance="HOLD",production_changed=False,scope="Metadata route only; effectful branches not executed")
    cmds={};r["commands"]=cmds
    def run(n,args,**kw):
        q=subprocess.run(list(map(str,args)),cwd=ROOT,capture_output=True,timeout=180,**kw);(o/(n+".stdout")).write_bytes(q.stdout);(o/(n+".stderr")).write_bytes(q.stderr)
        cmds[n]=dict(exit=q.returncode,stdout=ident(q.stdout),stderr=ident(q.stderr));assert q.returncode==0,n;return q.stdout
    try:
        c=a.core_compiler.resolve(strict=True);comp=a.compiler_dir.resolve(strict=True);dc=comp/"compiler-rebuilt-2";q=disjoint.validate_compiler(comp)
        oldout=o/"fresh-route-v1";run("fresh-route-v1",[sys.executable,"-I","-S","-B",ROOT/"tests/linux_zone_watermark_route_v1_run.py","--core-compiler",c,"--compiler-dir",comp,"--upstream-dir",a.upstream_dir.resolve(strict=True),"--output",oldout])
        oldr=json.loads((oldout/"report.json").read_bytes());assert oldr["status"]=="PASS" and oldr["stack"]["raw_synchronous_bytes"]==5400
        r["fresh_v1"]={k:oldr[k] for k in ("status","typed_graph","comparison","gate_refusals","semantic_mutants","stack")}
        original=oldout/"original-watermark";prior=json.loads((original/"report.json").read_bytes());assert prior["status"]=="PASS"
        r["original_watermark_baseline"]={k:prior[k] for k in ("status","comparison","mutants","original_source_files","upstream_lock")}
        lock=json.loads(LOCK.read_bytes());assert lock["linux_commit"]=="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d";up=a.upstream_dir.resolve(strict=True)
        pa=(up/"page_alloc.c").read_text();mz=(up/"mmzone.h").read_text()
        i=pa.index("\t\tif (test_bit(ZONE_BELOW_HIGH, &zone->flags))");j=pa.index("\t\t\tif (cond_accept_memory(zone, order, alloc_flags))",i)
        k=mz.index("enum zone_flags {");l=mz.index("static inline unsigned long zone_managed_pages",k)
        extracts={"get_page_from_freelist_slice.inc":pa[i:j].encode(),"zone_wmark_helpers.inc":(mz[k:l].rstrip("\n")+"\n").encode()}
        for name,b in extracts.items():assert (FIX/name).read_bytes()==b and ident(b)==lock["exact_excerpts"][name]
        r["source_lock"]=ident(LOCK.read_bytes());r["source_inputs"]={x.relative_to(ROOT).as_posix():ident(x.read_bytes()) for x in (SRC,PROVIDER,FIX/"oracle.c",Path(__file__).resolve(),Path(compare.__file__))}
        def compile(n,src):
            two=[run(n+"-compile-"+str(i),[dc],input=src,env={"PATH":""}) for i in range(2)]
            assert two[0]==two[1] and all(cmds[n+"-compile-"+str(i)]["stderr"]["bytes"]==0 for i in range(2))
            obj=o/(n+".o");obj.write_bytes(two[0]);return obj
        route=compile("route",SRC.read_bytes());provider=compile("provider",PROVIDER.read_bytes())
        oldv3=json.loads((ROOT/"docs/evidence/linux-zone-watermark-compact-v3-actual.json").read_bytes())
        assert ident(provider.read_bytes())==oldv3["candidate"]["object"] and ident(text(provider.read_bytes()))==oldv3["candidate"]["text"]
        r["provider"]=ident(provider.read_bytes());r["route_abi"]=abi_records(route);r["provider_abi"]=abi_records(provider)
        assert r["route_abi"][0]["parameters"]==[6,6,6] and r["route_abi"][1]["parameters"]==[6] and r["route_abi"][1]["calls"]==2
        def graph(name,parts):
            d=o/name;d.mkdir();sh=[ident(x.read_bytes())["sha256"] for x in parts]
            g=admit_and_link(c,d,parts,exported="native_linux_zone_watermark_route_v1",expected_object_sha256=sh);(d/"graph-private.json").write_text(json.dumps(g,indent=2))
            pre=g["prelink"];assert (pre["code"],pre["objects"],pre["records"],pre["relocations"],pre["object_capacity"])==(0,2,3,2,24) and pre["admitted_object_sha256"]==sh
            summary={x:pre[x] for x in ("code","objects","records","relocations","object_capacity","profile","input_sha256","output_sha256","workspace_sha256","admitted_object_sha256","immutable_link_inputs","complete_readonly_input_unchanged")}
            return Path(g["linked"]["path"]),summary
        lib,r["typed_graph"]=graph("positive",[route,provider])
        providerlib=o/"provider.so";run("provider-link",["ld","-shared","-z","noexecstack","--no-undefined","-o",providerlib,provider]);assert text(provider.read_bytes())==text(providerlib.read_bytes())
        oraclelib=o/"route-c.so";run("route-c",["gcc","-shared","-fPIC","-O2","-fno-strict-overflow","-Wall","-Wextra","-Wno-unused-parameter","-Werror","-DCONFIG_MMU","-DCONFIG_MEMORY_ISOLATION",FIX/"oracle.c","-o",oraclelib])
        run("comparison",[sys.executable,"-I","-S","-B",ROOT/"tests/linux_zone_watermark_route_v1_compare.py","--route",lib,"--route-c",oraclelib,"--provider",providerlib,"--cma",original/"cma.so","--no-cma",original/"no-cma.so","--output",o/"comparison.json"])
        r["comparison"]=json.loads((o/"comparison.json").read_bytes())
        v1=compare.load_route(oldout/"positive/linked/native_linux_zone_watermark_route_v1.so");v2=compare.load_route(lib)
        identical=0
        for rows in compare.cases():
            expected=compare.model(*rows);bs=[C.create_string_buffer(x) for x in rows];args=[z for b,x in zip(bs,rows) for z in (b,len(x))]
            assert v1(*args)==v2(*args)==expected;identical+=1
        assert identical==r["comparison"]["actual_native_route_cases"]==oldr["comparison"]["actual_native_route_cases"]
        r["actual_old_new_native_cases"]=identical
        ctrl=o/"gate-controls";ctrl.mkdir();_,gate,receipt=load_gate(ctrl,c)
        wrongsrc=b'''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_zone_watermark_v1)
fn native_linux_zone_watermark_v1(r:readbuf) -> (u32) effects(read,trap) entry(start)
block start(r:readbuf)
  n:usize = buffer.len(r)
  v:u32 = int.cast(n) {"mode":"wrap"}
  ret(v)
end
'''
        wrong=compile("wrong-result",wrongsrc);r["gate_refusals"]={}
        for name,parts,expected in (("missing-provider",[route],10),("duplicate-provider",[route,provider,provider],9),("wrong-typed-result",[route,wrong],8)):
            payload=bundle([x.read_bytes() for x in parts]);code,ans,w=gate_call(gate,payload);assert code==expected and ans==b"\xa5"*256
            for name2,x in (("bundle",payload),("answer",ans),("workspace",w)):(ctrl/(name+"."+name2)).write_bytes(x)
            r["gate_refusals"][name]=dict(code=code,output_untouched=True,bundle=ident(payload),answer=ident(ans),workspace=ident(w))
        old=compare.load_route(lib);r["semantic_mutants"]={}
        raw=SRC.read_bytes()
        mutants={"wrong-below-high":(b"compare.eq(below,o)",b"compare.ne(below,o)"),
            "false-below-high-after-high-pass":(b'highresult:u64 = const() {"value":65537}',b'highresult:u64 = const() {"value":65793}'),
            "incorrect-mark-pair":(b"compare.eq(selectsum,smark)",b"compare.eq(highsum,smark)"),
            "forbid-mark-difference":(b"bool.and(compareit,neq)",b"bool.and(neq,neq)")}
        for name,(needle,new) in mutants.items():
            assert raw.count(needle)==1;obj=compile(name,raw.replace(needle,new));bad,binding=graph("mutant-"+name,[obj,provider])
            f=compare.load_route(bad)
            for rows in compare.cases():
                want=compare.model(*rows);bs=[C.create_string_buffer(x) for x in rows];args=[z for b,x in zip(bs,rows) for z in (b,len(x))]
                got=f(*args)
                if got!=want:
                    assert old(*args)==want;r["semantic_mutants"][name]=dict(status="DETECTED",typed_graph=binding,old=want,mutant=got,input=[x.hex() for x in rows]);break
            else:raise AssertionError(name)
        # A real semantically wrong typed provider still passes type admission;
        # the independent consumer oracle detects it. Type validity is not behavior.
        rawp=PROVIDER.read_bytes();needle=b"compare.gt(threshold__biased,threshold__bmin)";assert rawp.count(needle)==1
        badp=compile("provider-equal",rawp.replace(needle,b"compare.ge(threshold__biased,threshold__bmin)"))
        bad,binding=graph("mutant-provider-equal",[route,badp]);f=compare.load_route(bad)
        for rows in compare.cases():
            want=compare.model(*rows);bs=[C.create_string_buffer(x) for x in rows];args=[z for b,x in zip(bs,rows) for z in (b,len(x))]
            got=f(*args)
            if got!=want:
                assert old(*args)==want;r["semantic_mutants"]["provider-equal"]=dict(status="DETECTED",typed_graph=binding,old=want,mutant=got,input=[x.hex() for x in rows]);break
        else:raise AssertionError("provider-equal")
        # Original strict stack observer: actual linked graph, not a claim of
        # kernel/IRQ deployment. Unsupported instruction/call is reported.
        e=elf(lib.read_bytes());t=e["sections"][".text"];decoded=stack.decode(t["data"],t["address"],shutil.which("objdump"));sy={n:z["value"] for n,z in e["symbols"].items()};an=stack.Analyzer(decoded,[(t["address"],t["address"]+t["size"])],sy,-1,262144)
        try:
            b=an.function(sy["native_linux_zone_watermark_route_v1"]);r["stack"]=dict(status="OBSERVED",raw_synchronous_bytes=b["bytes"],conservative_three_context_plus_4k=3*(b["bytes"]+8)+4096,kernel_deployment_qualified=False);assert b["bytes"]<oldr["stack"]["raw_synchronous_bytes"]
        except stack.ProofError as exc:r["stack"]=dict(status="REFUSED",reason=str(exc),kernel_deployment_qualified=False)
        assert disjoint.validate_compiler(comp)==q
        r["status"]="PASS"
    finally:(o/"report.json").write_text(json.dumps(r,indent=2,sort_keys=True)+"\n")
    print(r["status"],r["comparison"],r["stack"])
if __name__=="__main__":main()
