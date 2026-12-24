#!/usr/bin/env python3
"""Original gate24 disk-init metadata graph, independent opt-in lifetime consumer."""
import argparse,ctypes as C,gzip,hashlib,json,struct,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
import disk_init_pmm_build_support as pmm
import bootstrap_hia_link_views as views
import bootstrap_hia_link_disjoint as disjoint
import bootstrap_hia_kernel as kernel
from build_hia_linux_vfs_dispatch import admit_and_link
from hia_view_prelink24 import load_gate
from hia_link_scalar_support import gate_call
from hia_link_views_support import bundle,abi_records
from virtio_blk_legacy_support import elf
import test_disk_init_pmm as original
def ident(x):return dict(bytes=len(x),sha256=hashlib.sha256(x).hexdigest())
def text(x):return elf(x)["sections"][".text"]["data"]
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("core-compiler","views-compiler-dir","disjoint-compiler-dir","kernel-compiler-dir","output"):p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args();o=a.output.resolve();assert a.output==o and not o.is_relative_to(ROOT);o.mkdir()
    r=dict(status="FAIL",full_linux_acceptance="HOLD",production_changed=False,scope="owned ordinary host metadata only; opt-in external consumer, not a gate24 replacement")
    cmds={};r["commands"]=cmds
    def run(n,args,expected=0,**kw):
        z=subprocess.run(list(map(str,args)),cwd=ROOT,capture_output=True,timeout=180,**kw);(o/(n+".stdout")).write_bytes(z.stdout);(o/(n+".stderr")).write_bytes(z.stderr)
        cmds[n]=dict(exit=z.returncode,stdout=ident(z.stdout),stderr=ident(z.stderr));assert z.returncode==expected,n;return z.stdout
    def loaded(library,path,name,restype):
        native=getattr(library,name);native.argtypes=[C.c_void_p,C.c_uint64]*3;native.restype=restype
        e=elf(path.read_bytes());t=e["sections"][".text"];base=C.cast(native,C.c_void_p).value-e["symbols"][name]["value"];addr=base+t["address"]
        assert C.string_at(addr,t["size"])==t["data"]
        return native,(addr,t["data"])
    try:
        c=a.core_compiler.resolve(strict=True);v=a.views_compiler_dir.resolve(strict=True);d=a.disjoint_compiler_dir.resolve(strict=True);k=a.kernel_compiler_dir.resolve(strict=True)
        vc=v/"compiler-rebuilt-2";dc=d/"compiler-rebuilt-2";kc=k/"compiler-rebuilt-2"
        qv=views.validate_compiler(v);qd=disjoint.validate_compiler(d);qk=kernel.validate_compiler(k)
        assert ident(c.read_bytes())["sha256"]==json.loads((ROOT/"compatibility/hia-toolchain-lock.json").read_bytes())["compiler_sha256"]
        contract=json.loads((ROOT/"compatibility/disk-init-pmm-abi.json").read_bytes());assert ident(pmm.SOURCE.read_bytes())["sha256"]==contract["source_sha256"]
        for name,(path,exp) in pmm.PROVIDERS.items():
            assert contract["providers"][name]==dict(source=str(path.relative_to(ROOT)),source_sha256=ident(path.read_bytes())["sha256"],linked_export=exp,original_body_preserved_except_public_definition=True)
        rows=[];paths=[];sha=[]
        for name,src,comp in (("coordinator",pmm.SOURCE.read_bytes(),dc),("discover",pmm.adapted_source("discover"),vc),("pages",pmm.adapted_source("pages"),vc)):
            row=pmm.unified.strict.compile_twice(comp,o,name,src);path=Path(row["path"]);paths.append(path);sha.append(row["object_sha256"])
            rows.append(dict(name=name,source=ident(src),object=ident(path.read_bytes()),text=ident(text(path.read_bytes())),abi=abi_records(path)))
        assert sha[-1]=="e302b7c3687e6e12a050c02193689c1899ce2af2e7cccf0f29883ccf8cb8a3d7"
        r["original_objects"]=rows;r["compilers"]={name:ident(x.read_bytes()) for name,x in (("core",c),("views",vc),("disjoint",dc),("kernel",kc))}
        admission=o/"admission";admission.mkdir();graph=admit_and_link(c,admission,paths,exported=pmm.EXPORT,expected_object_sha256=sha)
        (o/"graph-private.json").write_text(json.dumps(graph,indent=2))
        g=graph["prelink"];assert (g["code"],g["objects"],g["records"],g["relocations"],g["object_capacity"])==(0,3,5,2,24) and g["admitted_object_sha256"]==sha
        r["original_gate24"]={key:g[key] for key in ("code","objects","records","relocations","object_capacity","profile","input_sha256","output_sha256","workspace_sha256","admitted_object_sha256","immutable_link_inputs","complete_readonly_input_unchanged")}
        r["original_gate24"]["native_gate_object_sha256"]=g["native_gate"]["object_sha256"]
        libpath=Path(graph["linked"]["path"]);r["original_graph_library"]=ident(libpath.read_bytes())
        library=C.CDLL(str(libpath));coordinator,loaded_graph=loaded(library,libpath,pmm.EXPORT,C.c_uint64)
        original_pages,_=loaded(library,libpath,"native_disk_init_pmm_pages",C.c_uint32)
        lockraw=(ROOT/"src/default_pmm_serial_owner_v1.hepta").read_bytes()
        copies=[run("lock-compile-"+str(i),[kc],input=lockraw,env={"PATH":""}) for i in range(2)]
        assert copies[0]==copies[1] and ident(copies[0])["sha256"]=="be3e1ad895b9739f5c0130577e521a793ed477437110adbb802b5851404d298d"
        lo=o/"lock.o";lo.write_bytes(copies[0]);lr=o/"lock-renamed.o";run("lock-rename",["objcopy","--redefine-sym","f0=default_pmm_serial_lock_f0",lo,lr]);assert text(lo.read_bytes())==text(lr.read_bytes())
        bridge=o/"bridge.o";run("bridge",["gcc","-c","-m64","-nostdlib","-fno-pie","-o",bridge,ROOT/"arch/x86_64/pmm_multi_arena_serialized_entry_v1.S"])
        # No invented record or linker invocation after a rejected gate.
        ctrl=o/"gate-controls";ctrl.mkdir();_,gate,receipt=load_gate(ctrl,c)
        base=[x.read_bytes() for x in paths];r["gate_controls"]=[]
        for name,items,expect in (("original",base,0),("append-untyped-bridge",base+[bridge.read_bytes()],3),("replace-pages-with-bridge",base[:2]+[bridge.read_bytes(),lr.read_bytes()],3),("append-kernel-scalar",base+[lo.read_bytes()],3)):
            payload=bundle(items);code,ans,work=gate_call(gate,payload);assert code==expect
            if expect:assert ans==b"\xa5"*256
            else:assert ans[:8]==b"HIALVO01"
            for n,x in (("bundle",payload),("answer",ans),("workspace",work)):(ctrl/(name+"."+n)).write_bytes(x)
            r["gate_controls"].append(dict(label=name,code=code,bundle=ident(payload),answer=ident(ans),workspace=ident(work),output_untouched=bool(expect)))
        for name,prof,compiler in (("views","link-views",vc),("disjoint","disjoint",dc)):
            raw=lockraw.replace(b"program.kernel-tlb.v1",("program."+prof+".v1").encode(),1)
            assert not run("mixed-profile-"+name,[compiler],expected=2,input=raw,env={"PATH":""}) and cmds["mixed-profile-"+name]["stderr"]["bytes"]==0
        candidate=o/"candidate.so";run("candidate-link",["ld","-shared","-z","noexecstack","--no-undefined","-o",candidate,bridge,paths[-1],lr])
        el=elf(candidate.read_bytes());t=el["sections"][".text"];sy=el["symbols"]
        for tag,target in (("acquire","default_pmm_serial_lock_f0"),("core","native_disk_init_pmm_pages"),("release","default_pmm_serial_lock_f0")):
            addr=sy["default_pmm_"+tag+"_call"]["value"];off=addr-t["address"];assert t["data"][off]==0xe8 and addr+5+struct.unpack_from("<i",t["data"],off+1)[0]==sy[target]["value"]
        assert t["data"].count(text(paths[-1].read_bytes()))==1 and t["data"].count(text(lo.read_bytes()))==1
        r["candidate"]=dict(library=ident(candidate.read_bytes()),original_provider_object=ident(paths[-1].read_bytes()),bridge=ident(bridge.read_bytes()),lock=ident(lo.read_bytes()),gate24_admitted=False,original_graph_unmodified=True)
        candlib=C.CDLL(str(candidate));cand,loaded_candidate=loaded(candlib,candidate,"candidate_native_disk_init_pmm_pages",C.c_uint32)
        r["coordinator_cases"]=[];r["lifetime_cases"]=[]
        # Trace contains actual host virtual addresses; retained privately only.
        with gzip.open(o/"trace-private.jsonl.gz","wt",encoding="utf-8") as trace:
            life={"ordinary-64m","one-page","middle-module","overlapping-modules","maximum-32-arenas","maximum-64-module-records","ordinary-map-00","ordinary-map-01"}
            for label,boot,work,metadata in original.cases():
                roots,expected,row=original.invoke(coordinator,label,boot,work,metadata,trace)
                r["coordinator_cases"].append(row)
                if expected["status"]==0:
                    _,_,again=original.invoke(coordinator,label+"-already-published",*[x.read() for x in roots],trace);assert again["signed_status"]==-16;r["coordinator_cases"].append(again)
                    if label in life:
                        roots2,e,row2=original.invoke(coordinator,label+"-second-actual-initialization",boot,work,metadata,trace)
                        assert expected==e and [x.read() for x in roots]==[x.read() for x in roots2]
                        base_result=original.lifetime(original_pages,label+"-original",roots,expected,trace)
                        cand_result=original.lifetime(cand,label+"-candidate",roots2,e,trace)
                        assert {k:v for k,v in base_result.items() if k!="label"}=={k:v for k,v in cand_result.items() if k!="label"} and [x.read() for x in roots]==[x.read() for x in roots2]
                        r["lifetime_cases"].append(dict(label=label,actual_initialization=row2,original=base_result,candidate=cand_result))
        assert len(r["lifetime_cases"])==8
        for addr,data in (loaded_graph,loaded_candidate):assert C.string_at(addr,len(data))==data
        assert views.validate_compiler(v)==qv and disjoint.validate_compiler(d)==qd and kernel.validate_compiler(k)==qk
        r["coordinator_calls"]=len(r["coordinator_cases"]);r["coordinator_accepted"]=sum(x["status"]==0 for x in r["coordinator_cases"]);r["coordinator_refused"]=r["coordinator_calls"]-r["coordinator_accepted"]
        r["extra_actual_initializations"]=len(r["lifetime_cases"])
        r["lifetime_calls_per_arm"]=sum(len(x["original"]["calls"]) for x in r["lifetime_cases"])
        r["lifetime_metadata_compared_bytes_per_arm"]=4096*r["lifetime_calls_per_arm"]
        r["trace_private_identity"]=ident((o/"trace-private.jsonl.gz").read_bytes())
        r["status"]="PASS"
    finally:(o/"report.json").write_text(json.dumps(r,indent=2,sort_keys=True)+"\n")
    print({x:r[x] for x in ("status","coordinator_calls","coordinator_accepted","coordinator_refused","extra_actual_initializations","lifetime_calls_per_arm","lifetime_metadata_compared_bytes_per_arm")})
if __name__=="__main__":main()
