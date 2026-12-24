#!/usr/bin/env python3
"""Explicit, fail-closed, nondefault original-PMM owner build and replay."""
import argparse, hashlib, json, shutil, struct, subprocess, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
from virtio_blk_legacy_support import elf
import bootstrap_hia_kernel as kernel
LOCK="compatibility/native-default-pmm-serialized-v1-build-lock.json"
SOURCE_PATHS=("src/kernel.hepta","src/default_pmm_serial_owner_v1.hepta","arch/x86_64/default_pmm_serialized_entry_v1.S","compatibility/native-default-pmm-serialized-v1-abi.json","compatibility/hia-toolchain-lock.json","compatibility/hia-kernel-toolchain-lock.json","tools/bootstrap_hia_kernel.py","tools/default_pmm_serialized_owner_v1.py","tools/default_pmm_serialized_owner_v1.mk","tests/default_pmm_serialized_owner_boundaries.py","tests/default_pmm_serialized_owner_build_controls.py","tests/test_native.py","tests/virtio_blk_legacy_support.py")
FILES=("kernel.o","lock.o","bridge.o","kernel-renamed.o","lock-renamed.o","core.so","lock.so","wrapper.so")
def ident(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def require(ok,msg):
    if not ok:raise ValueError(msg)
def read(p):
    require(p.is_file() and not p.is_symlink(),"missing or indirect file: "+p.name)
    return p.read_bytes()
def source(root=ROOT):
    lock=json.loads(read(root/LOCK));require(lock["schema"]=="heptakernel.default-pmm-serialized-build.v1","bad build lock")
    require(set(lock["sources"])==set(SOURCE_PATHS) and set(lock["outputs"])==set(FILES),"bad lock roster")
    for n in SOURCE_PATHS:require(ident(read(root/n))==lock["sources"][n],"source mismatch: "+n)
    return lock
def text(raw):return elf(raw)["sections"][".text"]["data"]
def verify(output,lock):
    require(output.is_dir() and not output.is_symlink(),"bad output directory")
    require({x.name for x in output.iterdir()}==set(FILES)|{"manifest.json"},"bad or missing output roster")
    data={n:read(output/n) for n in FILES}
    for n,raw in data.items():require(ident(raw)==lock["outputs"][n],"output identity mismatch: "+n)
    require(text(data["kernel.o"])==text(data["kernel-renamed.o"])==text(data["core.so"]),"core text mismatch")
    require(text(data["lock.o"])==text(data["lock-renamed.o"])==text(data["lock.so"]),"lock text mismatch")
    g=elf(data["wrapper.so"]);t=g["sections"][".text"];sy=g["symbols"]
    for tag,target in (("acquire","default_pmm_serial_lock_f0"),("core","default_pmm_core_f0"),("release","default_pmm_serial_lock_f0")):
        at=sy["default_pmm_"+tag+"_call"]["value"];p=at-t["address"]
        require(t["data"][p]==0xe8 and at+5+struct.unpack_from("<i",t["data"],p+1)[0]==sy[target]["value"],"wrapper call binding mismatch: "+tag)
    require(t["data"].count(text(data["kernel.o"]))==1 and t["data"].count(text(data["lock.o"]))==1,"native exact text missing")
    m=json.loads(read(output/"manifest.json"));require(m["outputs"]==lock["outputs"] and m["source_lock"]==ident(read(ROOT/LOCK)) and m["status"]=="PASS","manifest mismatch")
    return m
def build(output,core,ker,lock):
    require(not output.exists() and output.is_absolute() and not output.is_relative_to(ROOT),"output must be fresh external directory")
    core=core.resolve(strict=True);ker=ker.resolve(strict=True);kc=ker/"compiler-rebuilt-2"
    require(ident(read(core))==lock["compilers"]["core"],"wrong core compiler")
    require(ident(read(kc))==lock["compilers"]["kernel"],"wrong kernel compiler")
    qualification=kernel.validate_compiler(ker)
    output.mkdir(mode=0o700);commands={}
    def run(label,args,**kwargs):
        r=subprocess.run(list(map(str,args)),cwd=ROOT,capture_output=True,timeout=60,**kwargs);require(r.returncode==0,label+" failed")
        commands[label]={"exit":r.returncode,"stdout":ident(r.stdout),"stderr":ident(r.stderr)}
        return r.stdout
    try:
        def native(n,src,compiler):
            raw=read(ROOT/src);copies=[run(n+"-compile-"+str(i),[compiler],input=raw,env={"PATH":""}) for i in range(2)]
            require(copies[0]==copies[1] and commands[n+"-compile-0"]["stderr"]["bytes"]==commands[n+"-compile-1"]["stderr"]["bytes"]==0,"nondeterministic native object")
            require(ident(copies[0])==lock["outputs"][n+".o"],"native object pin mismatch")
            obj=output/(n+".o");obj.write_bytes(copies[0]);require(not run(n+"-undefined",["nm","-u",obj]).strip(),"undefined native symbols")
            require(not any(v["size"] for v in elf(copies[0])["sections"].values() if v["type"] in (4,9)),"native relocation")
            return obj
        co=native("kernel","src/kernel.hepta",core);lo=native("lock","src/default_pmm_serial_owner_v1.hepta",kc);br=output/"bridge.o"
        run("bridge",["gcc","-c","-m64","-nostdlib","-fno-pie","-o",br,ROOT/"arch/x86_64/default_pmm_serialized_entry_v1.S"])
        for p,sym in ((co,"default_pmm_core_f0"),(lo,"default_pmm_serial_lock_f0")):
            run(p.stem+"-rename",["objcopy","--redefine-sym","f0="+sym,p,output/(p.stem+"-renamed.o")])
        for n,objs in (("core",[co]),("lock",[lo]),("wrapper",[br,output/"kernel-renamed.o",output/"lock-renamed.o"])):
            run(n+"-link",["ld","-shared","-z","noexecstack","--no-undefined","-o",output/(n+".so"),*objs])
        require(kernel.validate_compiler(ker)==qualification and source()==lock,"qualification changed")
        m=dict(status="PASS",source_lock=ident(read(ROOT/LOCK)),outputs=lock["outputs"],commands=commands,host_tools={n:ident(read(Path(shutil.which(n)).resolve())) for n in ("gcc","ld","nm","objcopy")},default_runtime_integrated=False)
        (output/"manifest.json").write_text(json.dumps(m,indent=2,sort_keys=True)+"\n")
        verify(output,lock)
    except BaseException:
        # Preserve the failed private candidate but never publish a PASS manifest.
        (output/"manifest.json").write_text(json.dumps(dict(status="FAIL",commands=commands),indent=2)+"\n")
        raise
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("operation",choices=("source","build","verify"));p.add_argument("--output",type=Path);p.add_argument("--core-compiler",type=Path);p.add_argument("--kernel-compiler-dir",type=Path);a=p.parse_args()
    require(__debug__,"assertions required");lock=source()
    if a.operation=="build":
        require(a.output is not None and a.core_compiler is not None and a.kernel_compiler_dir is not None,"explicit build inputs required")
        build(a.output,a.core_compiler,a.kernel_compiler_dir,lock)
    if a.operation=="verify":
        require(a.output is not None,"explicit output required");verify(a.output,lock)
    print(json.dumps(dict(status="PASS",operation=a.operation,default_runtime_integrated=False)))
if __name__=="__main__":main()
