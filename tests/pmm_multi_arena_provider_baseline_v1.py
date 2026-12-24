#!/usr/bin/env python3
"""Replay the actual default link-views multi-arena provider and original Core."""
import argparse, hashlib, json, subprocess, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
import bootstrap_hia_link_views as views
import disk_init_pmm_build_support as support
from hia_link_views_support import abi_records
from virtio_blk_legacy_support import elf
def ident(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def text(raw):return elf(raw)["sections"][".text"]["data"]
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("core-compiler","views-compiler-dir","output"):p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args();o=a.output.resolve();assert a.output==o and not o.is_relative_to(ROOT);o.mkdir()
    r=dict(status="FAIL",full_linux_acceptance="HOLD",default_runtime_integrated=False);cmds={};r["commands"]=cmds
    def run(n,args,**kw):
        p=subprocess.run(list(map(str,args)),cwd=ROOT,capture_output=True,timeout=180,**kw);(o/(n+".stdout")).write_bytes(p.stdout);(o/(n+".stderr")).write_bytes(p.stderr)
        cmds[n]=dict(exit=p.returncode,stdout=ident(p.stdout),stderr=ident(p.stderr));assert p.returncode==0,n;return p.stdout
    try:
        core=a.core_compiler.resolve(strict=True);v=a.views_compiler_dir.resolve(strict=True);vc=v/"compiler-rebuilt-2"
        q=views.validate_compiler(v)
        assert ident(core.read_bytes())["sha256"]==json.loads((ROOT/"compatibility/hia-toolchain-lock.json").read_bytes())["compiler_sha256"]
        raw=(ROOT/"src/pmm_multi_arena.hepta").read_bytes()
        expected=json.loads((ROOT/"compatibility/disk-init-pmm-abi.json").read_bytes())["providers"]["pages"]
        assert expected==dict(source="src/pmm_multi_arena.hepta",source_sha256=ident(raw)["sha256"],linked_export="native_disk_init_pmm_pages",original_body_preserved_except_public_definition=True)
        assert expected["source_sha256"]=="d54243169f450fcec9ebb4dc374a20a8c2ff31cdff49ec654c249786dbf7625c"
        adapted=support.adapted_source("pages");(o/"adapted.hepta").write_bytes(adapted)
        r["source_inputs"]={str(p.relative_to(ROOT)):ident(p.read_bytes()) for p in (ROOT/"src/pmm_multi_arena.hepta",ROOT/"src/kernel.hepta",ROOT/"tests/test_pmm_multi_arena.py",ROOT/"tests/disk_init_pmm_build_support.py",ROOT/"compatibility/disk-init-pmm-abi.json",Path(__file__).resolve())}
        r["adapted_source"]=ident(adapted);r["compilers"]={"core":ident(core.read_bytes()),"views":ident(vc.read_bytes())};r["native"]={}
        for name,src,compiler in (("core",raw,core),("adapted",adapted,vc),("single",(ROOT/"src/kernel.hepta").read_bytes(),core)):
            copies=[run(name+"-compile-"+str(i),[compiler],input=src,env={"PATH":""}) for i in range(2)]
            assert copies[0]==copies[1] and all(cmds[name+"-compile-"+str(i)]["stderr"]["bytes"]==0 for i in range(2))
            obj=o/(name+".o");obj.write_bytes(copies[0]);assert not run(name+"-undefined",["nm","-u",obj]).strip()
            assert not any(v["size"] for v in elf(copies[0])["sections"].values() if v["type"] in (4,9))
            lib=o/(name+".so");args=["ld","-shared","-z","noexecstack","--no-undefined","-o",lib]
            if name=="adapted":
                rec=abi_records(obj);assert rec==[dict(kind=2,name="native_disk_init_pmm_pages",parameters=[6,7,7],result=3,effects=14,register_words=6,symbol=2,calls=0,contract=1)]
                r["actual_default_provider_abi"]=rec
                args+=["--defsym","f0=native_disk_init_pmm_pages"]
            run(name+"-link",[*args,obj]);assert text(copies[0])==text(lib.read_bytes())
            r["native"][name]=dict(object=ident(copies[0]),library=ident(lib.read_bytes()),text=ident(text(copies[0])))
        for n in ("core","adapted"):
            out=o/(n+"-report.json");args=[sys.executable,"-B",ROOT/"tests/test_pmm_multi_arena.py","--library",o/(n+".so"),"--object",o/(n+".o"),"--single-arena",o/"single.so","--output",out]
            if n=="core":args+=["--compiler",core]
            run(n+"-original-tests",args);r[n+"_regression"]=json.loads(out.read_bytes())
        assert r["core_regression"]["native_model"]==r["adapted_regression"]["native_model"] and r["core_regression"]["guard_pages"]==r["adapted_regression"]["guard_pages"]
        assert views.validate_compiler(v)==q and support.adapted_source("pages")==adapted
        r["status"]="PASS"
    finally:(o/"report.json").write_text(json.dumps(r,indent=2,sort_keys=True)+"\n")
    print(r["status"])
if __name__=="__main__":main()
