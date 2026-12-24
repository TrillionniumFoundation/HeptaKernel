#!/usr/bin/env python3
"""Actual default multi-arena provider opt-in serialization qualification."""
import argparse,ctypes as C,hashlib,json,struct,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
import bootstrap_hia_link_views as views
import bootstrap_hia_kernel as kernel
import disk_init_pmm_build_support as provider
from hia_link_views_support import abi_records
from virtio_blk_legacy_support import elf
import test_pmm_multi_arena as original
def ident(x):return dict(bytes=len(x),sha256=hashlib.sha256(x).hexdigest())
def text(x):return elf(x)["sections"][".text"]["data"]
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("core-compiler","views-compiler-dir","kernel-compiler-dir","output"):p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args();o=a.output.resolve();assert o==a.output and not o.is_relative_to(ROOT);o.mkdir()
    r=dict(status="FAIL",full_linux_acceptance="HOLD",production_changed=False);cmds={};r["commands"]=cmds
    def run(n,args,**kw):
        x=subprocess.run(list(map(str,args)),cwd=ROOT,capture_output=True,timeout=180,**kw)
        (o/(n+".stdout")).write_bytes(x.stdout);(o/(n+".stderr")).write_bytes(x.stderr);cmds[n]=dict(exit=x.returncode,stdout=ident(x.stdout),stderr=ident(x.stderr));assert x.returncode==0,n;return x.stdout
    try:
        c=a.core_compiler.resolve(strict=True);v=a.views_compiler_dir.resolve(strict=True);k=a.kernel_compiler_dir.resolve(strict=True);vc=v/"compiler-rebuilt-2";kc=k/"compiler-rebuilt-2"
        qv=views.validate_compiler(v);qk=kernel.validate_compiler(k)
        assert ident(c.read_bytes())["sha256"]==json.loads((ROOT/"compatibility/hia-toolchain-lock.json").read_bytes())["compiler_sha256"]
        raw=(ROOT/"src/pmm_multi_arena.hepta").read_bytes();assert ident(raw)["sha256"]=="d54243169f450fcec9ebb4dc374a20a8c2ff31cdff49ec654c249786dbf7625c"
        ad=provider.adapted_source("pages");assert ident(ad)["sha256"]=="92e3be9e0cb4244aef5840b6f66bb95f7f7da31bc2e422e1801103f9d342976c"
        lockraw=(ROOT/"src/default_pmm_serial_owner_v1.hepta").read_bytes();assert ident(lockraw)["sha256"]=="e7e196b9baa3279ca5093ad61f3eb08bdc7a108ecdb0a7876675d681aafae239"
        r["sources"]={x:ident((ROOT/x).read_bytes()) for x in ("src/pmm_multi_arena.hepta","src/kernel.hepta","src/default_pmm_serial_owner_v1.hepta","arch/x86_64/default_pmm_serialized_entry_v1.S","arch/x86_64/pmm_multi_arena_serialized_entry_v1.S","tests/pmm_multi_arena_serialized_v1_compare.py","tests/pmm_multi_arena_serialized_v1_concurrent.c","tests/pmm_multi_arena_serialized_v1_run.py","tests/test_pmm_multi_arena.py")}
        r["compilers"]={"core":ident(c.read_bytes()),"views":ident(vc.read_bytes()),"kernel":ident(kc.read_bytes())};r["objects"]={}
        def native(n,src,compiler):
            two=[run(n+"-compile-"+str(i),[compiler],input=src,env={"PATH":""}) for i in range(2)]
            assert two[0]==two[1] and all(cmds[n+"-compile-"+str(i)]["stderr"]["bytes"]==0 for i in range(2))
            p=o/(n+".o");p.write_bytes(two[0]);assert not run(n+"-undefined",["nm","-u",p]).strip() and not any(x["size"] for x in elf(two[0])["sections"].values() if x["type"] in (4,9))
            r["objects"][n]={"object":ident(two[0]),"text":ident(text(two[0]))};return p
        core=native("core",raw,c);adapt=native("adapted",ad,vc);single=native("single",(ROOT/"src/kernel.hepta").read_bytes(),c);lock=native("lock",lockraw,kc)
        assert ident(adapt.read_bytes())["sha256"]=="e302b7c3687e6e12a050c02193689c1899ce2af2e7cccf0f29883ccf8cb8a3d7"
        r["provider_abi"]=abi_records(adapt);assert r["provider_abi"]==[dict(kind=2,name="native_disk_init_pmm_pages",parameters=[6,7,7],result=3,effects=14,register_words=6,symbol=2,calls=0,contract=1)]
        needle=b"x86.atomic.cmpxchg64(co,cold,ct)";assert lockraw.count(needle)==1
        bad=native("no-store",lockraw.replace(needle,b"x86.atomic.cmpxchg64(co,cold,cold)"),kc)
        def link(n,objs,alias=None):
            p=o/(n+".so");args=["ld","-shared","-z","noexecstack","--no-undefined","-o",p]
            if alias:args+=["--defsym","f0="+alias]
            run(n+"-link",[*args,*objs]);return p
        cl=link("core",[core]);al=link("adapted",[adapt],"native_disk_init_pmm_pages");sl=link("single",[single]);ll=link("lock",[lock]);bl=link("no-store",[bad])
        for p,q in ((cl,core),(al,adapt),(sl,single),(ll,lock),(bl,bad)):assert text(p.read_bytes())==text(q.read_bytes())
        bridge=o/"bridge.o";run("bridge",["gcc","-c","-m64","-nostdlib","-fno-pie","-o",bridge,ROOT/"arch/x86_64/pmm_multi_arena_serialized_entry_v1.S"])
        renamed=o/"lock-renamed.o";run("lock-rename",["objcopy","--redefine-sym","f0=default_pmm_serial_lock_f0",lock,renamed]);assert text(lock.read_bytes())==text(renamed.read_bytes())
        candidate=link("wrapper",[bridge,adapt,renamed],"candidate_native_disk_init_pmm_pages")
        g=elf(candidate.read_bytes());t=g["sections"][".text"];sy=g["symbols"]
        for tag,target in (("acquire","default_pmm_serial_lock_f0"),("core","native_disk_init_pmm_pages"),("release","default_pmm_serial_lock_f0")):
            addr=sy["default_pmm_"+tag+"_call"]["value"];off=addr-t["address"];assert t["data"][off]==0xe8 and addr+5+struct.unpack_from("<i",t["data"],off+1)[0]==sy[target]["value"]
        assert t["data"].count(text(adapt.read_bytes()))==1 and t["data"].count(text(lock.read_bytes()))==1
        assert sy["candidate_native_disk_init_pmm_pages"]["value"]==sy["f0"]["value"]
        r["candidate"]=dict(library=ident(candidate.read_bytes()),text=ident(t["data"]),exact_original_provider_retained=True)
        run("three-arm",[sys.executable,"-I","-S","-B",ROOT/"tests/pmm_multi_arena_serialized_v1_compare.py","--candidate",candidate,"--core",cl,"--adapted",al,"--single",sl,"--output",o/"three-arm"])
        r["three_arm"]=json.loads((o/"three-arm/report.json").read_bytes())
        r["candidate_guard_pages"]=json.loads(run("candidate-guards",[sys.executable,"-B",ROOT/"tests/test_pmm_multi_arena.py","--library",candidate,"--guard-worker"]))
        assert r["candidate_guard_pages"]==dict(cases=314,exact_start_and_end_guards=True,readonly_state_cases=288)
        exe=o/"concurrent";run("concurrent-compile",["gcc","-std=gnu11","-O2","-pthread","-Wall","-Wextra","-Werror",ROOT/"tests/pmm_multi_arena_serialized_v1_concurrent.c","-o",exe,"-ldl"])
        r["concurrency"]=[json.loads(run("pthread-"+str(i),[exe,candidate])) for i in range(3)]
        for z in r["concurrency"]:
            assert z["arena_count"]==3 and z["claims"]==z["releases"]==z["legacy_double_free"]==384 and z["cross_arena_claims"]==288 and z["duplicate_live_claims"]==0
        maxexe=o/"concurrent-max";run("concurrent-max-compile",["gcc","-std=gnu11","-O2","-pthread","-Wall","-Wextra","-Werror","-DMAX_LAYOUT",ROOT/"tests/pmm_multi_arena_serialized_v1_concurrent.c","-o",maxexe,"-ldl"])
        r["max_concurrency"]=json.loads(run("pthread-max",[maxexe,candidate]));z=r["max_concurrency"]
        assert z["arena_count"]==32 and z["state_bytes"]==264480 and z["claims"]==z["releases"]==z["legacy_double_free"]==2 and z["cross_arena_claims"]==1 and z["duplicate_live_claims"]==0

        # Actual direct adapted provider is a negative bypass: while the
        # candidate lease is held it still answers, so it cannot substitute.
        lib=C.CDLL(str(candidate));entry=lib.candidate_native_disk_init_pmm_pages;entry.argtypes=[C.c_void_p,C.c_uint64]*3;entry.restype=C.c_uint32
        desc=lib.default_pmm_owner_fixture_address;desc.argtypes=[];desc.restype=C.c_uint64
        owner=desc();d=(C.c_uint64*5).from_address(owner-8)
        lk=C.CDLL(str(ll)).f0;lk.argtypes=[C.c_uint64]*6;lk.restype=C.c_uint64
        rawstate=original.pack([original.arena(0x900000,3,1),original.arena(0x400000,17,2)])
        state=C.create_string_buffer(rawstate);stateptr=C.addressof(state);n=len(rawstate)
        tok=lk(owner,24,stateptr,n,0,255);assert tok>>52==0
        req=C.create_string_buffer(original.request(2,0));rep=C.create_string_buffer(b"\xaa"*24);before=tuple(d)
        assert entry(req,32,rep,24,stateptr,n)==0x80000007 and rep.raw==b"\xaa"*24+b"\0" and bytes(state)[:n]==rawstate and tuple(d)==before
        bypass=original.load(al);assert bypass(req,32,rep,24,stateptr,n)==0 and struct.unpack("<3Q",rep.raw[:24])==(0,17,(1<<64)-1) and bytes(state)[:n]==rawstate
        assert lk(owner,24,stateptr,n,1,tok)==0 and entry(req,32,rep,24,stateptr,n)==0
        # Actual no-store mutant returns a token without owner acquisition.
        badfn=C.CDLL(str(bl)).f0;badfn.argtypes=[C.c_uint64]*6;badfn.restype=C.c_uint64
        G=0xa55aa55a5aa55aa5;fresh=(C.c_uint64*5)(G,0,0,0,G);root=C.addressof(fresh)+8
        tok=badfn(root,24,stateptr,n,0,0);assert tok>>52==0 and tok!=0 and fresh[1]!=tok
        r["negative"]={"direct_original_bypass":"REFUSED","native_no_store":"REFUSED","held_busy_no_state_or_reply_write":True}
        assert views.validate_compiler(v)==qv and kernel.validate_compiler(k)==qk and provider.adapted_source("pages")==ad
        r["status"]="PASS"
    finally:(o/"report.json").write_text(json.dumps(r,indent=2,sort_keys=True)+"\n")
    print(r["status"])
if __name__=="__main__":main()
