#!/usr/bin/env python3
"""Original allocator and unchanged foundation caller: opt-in serialized ABI qualification."""
import argparse, hashlib, json, shutil, struct, subprocess, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import bootstrap_hia_kernel as kernel
from virtio_blk_legacy_support import elf
from test_x86_ext2_dir_emit import qemu_qualification
from test_boot import run as boot
SUPPORT=dict(e820_region="e820_f0",arena_router="arena_f0",owner_binding="owner_f0",reservation_gate="reservation_f0",x86_pte_leaf="pte_f0",x86_pt_commit="pt_commit_f0",x86_pf_gate="pf_gate_f0",x86_idt_gate="idt_gate_f0",x86_user_gdt="user_gdt_f0",x86_tss_gdt="tss_gdt_f0",x86_tss_state="tss_state_f0")
def identity(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def text(path):return elf(path.read_bytes())["sections"][".text"]["data"]
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("kernel-compiler-dir","core-compiler","qemu","qemu-binary","output"):p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args();o=a.output.resolve();assert a.output==o and not o.is_relative_to(ROOT);o.mkdir()
    b=o/"build";b.mkdir();(o/"src").mkdir()
    runs={};report=dict(status="FAIL",commands=runs,full_linux_acceptance="HOLD",production_changed=False)
    def run(label,argv,cwd=ROOT,**kw):
        r=subprocess.run(list(map(str,argv)),cwd=cwd,capture_output=True,timeout=180,**kw)
        (o/(label+".stdout")).write_bytes(r.stdout);(o/(label+".stderr")).write_bytes(r.stderr)
        runs[label]=dict(exit=r.returncode,stdout=identity(r.stdout),stderr=identity(r.stderr))
        assert r.returncode==0,label
        return r.stdout
    def compile(label,raw,compiler):
        two=[run(label+str(i),[compiler],input=raw,env={"PATH":""}) for i in range(2)]
        assert two[0]==two[1] and all(runs[label+str(i)]["stderr"]["bytes"]==0 for i in range(2))
        obj=b/(label+".o");obj.write_bytes(two[0]);assert not run(label+"-nm",["nm","-u",obj]).strip()
        assert not any(s["size"] for s in elf(two[0])["sections"].values() if s["type"] in (4,9))
        report.setdefault("objects",{})[label]={"source":identity(raw),"object":identity(two[0]),"text":identity(text(obj))}
        return obj
    def rename(obj,symbol):
        dest=obj.with_name(obj.stem+"-renamed.o")
        run(obj.stem+"-rename",["objcopy","--redefine-sym","f0="+symbol,obj,dest])
        assert text(obj)==text(dest);return dest
    def calls(path,core,lock):
        e=elf(path.read_bytes());t=e["sections"][".text"];sym=e["symbols"]
        for prefix,dest in [("acquire","default_pmm_serial_lock_f0"),("core","default_pmm_core_f0"),("release","default_pmm_serial_lock_f0")]:
            at=sym["default_pmm_"+prefix+"_call"]["value"];off=at-t["address"];assert t["data"][off]==0xe8
            assert at+5+struct.unpack_from("<i",t["data"],off+1)[0]==sym[dest]["value"]
        for obj in (core,lock):assert t["data"].count(text(obj))==1
    def linkso(label,*objs):
        lib=b/(label+".so");run(label+"-so",["ld","-shared","-z","noexecstack","--no-undefined","-o",lib,*objs]);return lib
    try:
        q=qemu_qualification(a.qemu,a.qemu_binary);k=kernel.validate_compiler(a.kernel_compiler_dir)
        c=a.core_compiler.resolve(strict=True);kc=a.kernel_compiler_dir.resolve(strict=True)/"compiler-rebuilt-2"
        assert identity(c.read_bytes())["sha256"]==json.loads((ROOT/"compatibility/hia-toolchain-lock.json").read_bytes())["compiler_sha256"]
        old=(ROOT/"src/kernel.hepta").read_bytes();assert identity(old)["sha256"]=="5096789c956e4ff00e7fcdf23a3f498be82cad04db9ee86e9f9d5882e5644c6c"
        raw=(ROOT/"src/default_pmm_serial_owner_v1.hepta").read_bytes()
        core=compile("kernel",old,c);lock=compile("lock",raw,kc)
        needle=b"x86.atomic.cmpxchg64(co,cold,ct)";assert raw.count(needle)==1
        bad=compile("no-store",raw.replace(needle,b"x86.atomic.cmpxchg64(co,cold,cold)"),kc)
        cr=rename(core,"default_pmm_core_f0");lr=rename(lock,"default_pmm_serial_lock_f0");br=rename(bad,"default_pmm_serial_lock_f0")
        bridge=b/"bridge.o";bridge_source=(ROOT/"arch/x86_64/default_pmm_serialized_entry_v1.S").read_bytes()
        run("bridge",["gcc","-c","-m64","-nostdlib","-fno-pie","-o",bridge,ROOT/"arch/x86_64/default_pmm_serialized_entry_v1.S"])
        wrong=bridge_source.replace(b"movq 40(%rsp),%rcx\n    movq $1,%r8",b"movq 40(%rsp),%rcx\n    incq %rcx\n    movq $1,%r8")
        assert wrong!=bridge_source;(o/"wrong.S").write_bytes(wrong);wrongobj=b/"wrong.o"
        run("wrong-bridge",["gcc","-c","-m64","-nostdlib","-fno-pie","-o",wrongobj,o/"wrong.S"])
        cl=linkso("core",core);ll=linkso("lock",lock);bl=linkso("no-store",bad);wl=linkso("wrapper",bridge,cr,lr);calls(wl,core,lock)
        assert text(cl)==text(core) and text(ll)==text(lock)
        (o/"src/kernel.hepta").write_bytes(old)
        run("original-regression",[sys.executable,"-B",ROOT/"tests/test_native.py",cl,"--report",o/"original.json"],cwd=o)
        r=json.loads((o/"original.json").read_bytes());report["original_regression"]={x:r[x] for x in ("status","calls","cases","library_text_matches_object","object_sha256","source_sha256")}
        for label,l,extra in [("dual",ll,[]),("negative",bl,["--negative"])]:
            run(label,[sys.executable,"-I","-S","-B",ROOT/"tests/default_pmm_serialized_v1_compare.py","--wrapper",wl,"--original",cl,"--lock",l,"--output",o/label,*extra])
            report[label]=json.loads((o/label/"summary.json").read_bytes())
        exe=b/"concurrent";run("concurrent-build",["gcc","-std=gnu11","-O2","-pthread","-Wall","-Wextra","-Werror",ROOT/"tests/default_pmm_serialized_v1_concurrent.c","-o",exe,"-ldl"])
        report["concurrency"]=[json.loads(run("threads-"+str(n),[exe,wl,n,t,r])) for n,t,r in [(1024,16,32),(65536,2,2)]]
        supporting=[rename(compile(n,(ROOT/("src/"+n+".hepta")).read_bytes(),c),s) for n,s in SUPPORT.items()]
        run("pack",[sys.executable,"-B",ROOT/"tools/pack_boot_cases.py",ROOT/"tests/boot-cases.json",b/"boot-cases.bin"])
        bootobj=b/"boot.o";run("boot-build",["gcc","-c","-m64","-nostdlib","-fno-pie","-o",bootobj,ROOT/"arch/x86_64/boot.S"],cwd=o)
        report["guest"]={}
        for label,parts in [("original",[core]),("opt-in",[bridge,cr,lr]),("no-store",[bridge,cr,br]),("wrong-extent",[wrongobj,cr,lr])]:
            image=b/(label+".elf");image32=b/(label+"32.elf")
            run(label+"-guest-link",["ld","-nostdlib","-z","noexecstack","-z","max-page-size=0x1000","-T",ROOT/"arch/x86_64/linker.ld","-o",image,bootobj,*parts,*supporting])
            if label!="original":calls(image,core,bad if label=="no-store" else lock)
            run(label+"-guest32",["objcopy","-O","elf32-i386",image,image32])
            mode="positive" if label in ("original","opt-in") else "allocator_negative"
            for machine,mem in [("pc","32"),("q35","64")]:
                z=boot(str(a.qemu),str(image32),machine,mem,mode);(o/(label+"-"+machine+".json")).write_text(json.dumps(z,indent=2))
                assert z["status"]=="PASS",(label,machine,z["returncode"])
                report["guest"][label+"-"+machine]={i:z[i] for i in ("status","returncode","stdout","stderr","image_sha256")}
        for machine in ("pc","q35"):
            assert report["guest"]["original-"+machine]["stdout"]==report["guest"]["opt-in-"+machine]["stdout"]
        assert qemu_qualification(a.qemu,a.qemu_binary)==q and kernel.validate_compiler(a.kernel_compiler_dir)==k
        report["status"]="PASS"
    finally:
        (o/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print(report["status"])
if __name__=="__main__": main()
