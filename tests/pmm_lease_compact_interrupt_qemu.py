#!/usr/bin/env python3
"""Real PC/Q35 PIT IRQ nested HIA lease and E820 physical-frame fixture."""
import argparse
import dataclasses
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import bootstrap_hia_kernel as kernel
import check_disk_init_boot_stack as stack
from virtio_blk_legacy_support import elf
from test_x86_ext2_dir_emit import qemu_qualification
SOURCE=ROOT/"src/pmm_atomic_dual_lease_compact_v2.hepta"
BOOT=ROOT/"arch/x86_64/pmm_lease_compact_interrupt_test.S"
LINKER=ROOT/"tests/pmm_lease_compact_interrupt.ld"
def ident(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def read(path):return ident(Path(path).read_bytes())
def sanitize(o):
    if isinstance(o,dict):return {k:sanitize(v) for k,v in o.items() if k!="path"}
    if isinstance(o,list):return [sanitize(x) for x in o]
    return o
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--kernel-compiler-dir",type=Path,required=True);p.add_argument("--qemu-wrapper",type=Path,required=True);p.add_argument("--qemu-binary",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args()
    out=a.output.resolve();assert out==a.output and not out.is_relative_to(ROOT);out.mkdir(parents=True,exist_ok=False)
    report={"status":"FAIL","schema":"heptakernel.pmm-lease-compact-real-pit-guest-v1","runs":[],"static_controls":[]}
    commands={}
    def run(directory,label,argv,*,expected=0,timeout=120,**kwargs):
        start=time.monotonic_ns();r=subprocess.run(list(map(str,argv)),cwd=ROOT,capture_output=True,timeout=timeout,**kwargs);elapsed=time.monotonic_ns()-start
        (directory/(label+".stdout")).write_bytes(r.stdout);(directory/(label+".stderr")).write_bytes(r.stderr)
        commands[str(directory.relative_to(out))+"/"+label]={"exit":r.returncode,"elapsed_ns":elapsed,"stdout":ident(r.stdout),"stderr":ident(r.stderr)}
        assert r.returncode==expected,(label,r.returncode,expected)
        return r
    try:
        kdir=a.kernel_compiler_dir.resolve(strict=True);compiler=kdir/"compiler-rebuilt-2";qualification=kernel.validate_compiler(kdir)
        launcher,binary=a.qemu_wrapper.resolve(strict=True),a.qemu_binary.resolve(strict=True)
        qbefore=qemu_qualification(launcher,binary)
        report["qemu"]=sanitize(qbefore);report["kernel_compiler"]=qualification
        v=run(out,"qemu-version",[launcher,"--version"],timeout=60);assert b"10.0.13" in v.stdout and not v.stderr
        report["qemu_version"]=v.stdout.decode().splitlines()[0]
        raw=SOURCE.read_bytes();boot=BOOT.read_bytes();linker=LINKER.read_bytes()
        assert ident(raw)["sha256"]=="39b12ce307cd6c1ad150cfdec980f78c2d4168bb0a3c441e112775d33201eaa8"
        report["sources"]={path.relative_to(ROOT).as_posix():read(path) for path in (SOURCE,BOOT,LINKER,Path(__file__).resolve(),kernel.LOCK)}
        tools={n:Path(shutil.which(n) or "").resolve(strict=True) for n in ("gcc","ld","objcopy","objdump","nm")};report["tools"]={k:read(v) for k,v in tools.items()}
        def compile(label,payload):
            directory=out/label;directory.mkdir()
            results=[run(directory,f"native-{i}",[compiler],input=payload,env={"PATH":""}) for i in range(2)]
            assert results[0].stdout==results[1].stdout and results[0].stdout.startswith(b"\x7fELF") and all(not r.stderr for r in results)
            native=directory/"native.o";native.write_bytes(results[0].stdout)
            assert not run(directory,"undefined",[tools["nm"],"-u",native]).stdout.strip()
            parsed=elf(native.read_bytes());assert not any(v["size"] for v in parsed["sections"].values() if v["type"] in (4,9))
            return native,parsed
        native,parsed=compile("native-candidate",raw)
        section=parsed["sections"][".text"];decoded=stack.decode(section["data"],section["address"],str(tools["objdump"]));modeled=dict(decoded);sites=[]
        for address,ins in decoded.items():
            if ins.operation=="lock":
                assert ins.raw==bytes.fromhex("f0480fb10a") and ins.operands=="cmpxchg QWORD PTR [rdx],rcx"
                modeled[address]=dataclasses.replace(ins,operation="nop",operands="");sites.append(address)
        assert len(sites)==raw.count(b"x86.atomic.cmpxchg64(")==30
        sy={n:r["value"] for n,r in parsed["symbols"].items()}
        analyzer=stack.Analyzer(modeled,[(section["address"],section["address"]+section["size"])],sy,-1,65536)
        b=analyzer.function(sy["f0"]);assert b["return_sites"] and not analyzer.handoff_sites
        required=3*(b["bytes"]+8)+4096;assert required==16144<=16384
        report["stack_analysis"]={"raw_native_bound":b["bytes"],"conservative_required":required,"capacity":16384,"atomic_sites":sites}
        native_variants={"candidate":(native,parsed)}
        for name,old,new in (("no-store",b"x86.atomic.cmpxchg64(tptr,tz,tt)",b"x86.atomic.cmpxchg64(tptr,tz,tz)"),("stale-release",b"match:bool = compare.eq(actual,ct)",b"match:bool = compare.eq(actual,actual)")):
            assert raw.count(old)==1
            mutant=raw.replace(old,new);n,mp=compile("native-"+name,mutant);assert mp["sections"][".text"]["data"]!=section["data"]
            native_variants[name]=(n,mp)
        def link(label,variant,observer,*,detect_fake=False):
            directory=out/label;directory.mkdir();src=directory/"observer.S";src.write_bytes(observer)
            native,orig=native_variants[variant];copy=directory/"native.o";copy.write_bytes(native.read_bytes())
            obs=directory/"observer.o";guest=directory/"guest.elf";image=directory/"guest32.elf"
            run(directory,"assemble",[tools["gcc"],"-m64","-c","-nostdlib","-fno-pie",src,"-o",obs])
            run(directory,"link",[tools["ld"],"-nostdlib","-z","noexecstack","-z","max-page-size=0x1000","-T",LINKER,"-o",guest,obs,copy])
            run(directory,"elf32",[tools["objcopy"],"-O","elf32-i386",guest,image])
            g=elf(guest.read_bytes());sym={n:r["value"] for n,r in g["symbols"].items()}
            text=g["sections"][".text"];native_text=orig["sections"][".text"]
            base=sym["f0"]-orig["symbols"]["f0"]["value"]+native_text["address"]
            off=base-text["address"];assert native_text["flags"]&7==text["flags"]&7==6
            assert 0<=off and off+native_text["size"]<=text["size"] and text["data"][off:off+native_text["size"]]==native_text["data"]
            assert sym["native_text_start"]==base and sym["native_text_end"]==base+native_text["size"]
            links={}
            for call,ret in (("foreground_native_call","foreground_native_return"),("irq_native_call","irq_native_return")):
                offset=sym[call]-text["address"];code=text["data"][offset:offset+5]
                good=len(code)==5 and code[0]==0xe8 and sym[ret]==sym[call]+5 and sym[ret]+int.from_bytes(code[1:],"little",signed=True)==sym["f0"]
                if detect_fake and call=="irq_native_call":
                    assert not good
                    report["static_controls"].append({"label":"fake_irq_call_rejected","status":"REFUSED","native_text_preserved":True,"guest_executions":0,"observer":ident(observer)})
                    return directory,None,None
                assert good,call
                links[call]={"address":sym[call],"return":sym[ret],"target":sym["f0"],"bytes":code.hex()}
            outtext=directory/"guest32.text";run(directory,"elf32-text",[tools["objcopy"],"-O","binary","-j",".text",image,outtext]);assert outtext.read_bytes()==text["data"]
            assert sym["stack_bottom"]==0x601000 and sym["stack_top"]==0x605000 and sym["stack_top"]-sym["stack_bottom"]==16384
            binding={"guest":read(guest),"elf32":read(image),"observer":ident(observer),"native_object":read(copy),"native_text":ident(native_text["data"]),"native_text_start":base,"native_text_end":base+native_text["size"],"complete_linked_native_text_equal":True,"elf32_text_equal":True,"stack_bottom":sym["stack_bottom"],"stack_top":sym["stack_top"],"calls":links}
            return directory,image,binding
        no_irq=boot.replace(b"    sti\nmain_loop:\n",b"    cli\nmain_loop:\n");assert no_irq!=boot
        guard_old=b"    movl $0,stack_pt\n    movl $0,stack_pt+4\n";assert boot.count(guard_old)==1
        no_guard=boot.replace(guard_old,b"")
        fake_old=b"irq_native_call:\n    call f0\nirq_native_return:";assert boot.count(fake_old)==1
        fake=boot.replace(fake_old,b"irq_native_call:\n    movabsq $(7 << 52),%rax\nirq_native_return:")
        link("fake-call-static","candidate",fake,detect_fake=True)
        for label,variant,observer in (("candidate","candidate",boot),("native-no-store","no-store",boot),("native-stale-release","stale-release",boot),("observer-no-irq","candidate",no_irq),("observer-no-guard","candidate",no_guard)):
            directory,image,binding=link("guest-"+label,variant,observer);assert image is not None
            for machine,ram in (("pc","32M"),("q35","64M")):
                args=[launcher,"-machine",machine,"-cpu","qemu64","-smp","1","-m",ram,"-accel","tcg","-display","none","-serial","none","-monitor","none","-no-reboot","-device","isa-debug-exit,iobase=0xf4,iosize=0x04","-debugcon","stdio","-global","isa-debugcon.iobase=0xe9","-kernel",image]
                r=run(directory,machine,args,expected=33 if label=="candidate" else 35,timeout=45,stdin=subprocess.DEVNULL)
                assert not r.stderr
                row={"label":label,"machine":machine,"ram":ram,"binding":binding,"exit":r.returncode,"stdout":ident(r.stdout)}
                if label=="candidate":
                    pattern=rb"LEASE:IRQ=([0-9a-f]{16})\nLEASE:INSIDE=([0-9a-f]{16})\nLEASE:NESTED_BUSY=([0-9a-f]{16})\nLEASE:LOW_UNTOUCHED=([0-9a-f]{16})\nLEASE:PHYSICAL=([0-9a-f]{16})\nLEASE:CROSS_ZONE=([0-9a-f]{16})\nLEASE:GUARDS=([0-9a-f]{16})\nLEASE:ROUNDS=([0-9a-f]{16})\nLEASE:PASS\n"
                    match=re.fullmatch(pattern,r.stdout);assert match
                    irq,inside,busy,low,physical,cross,guards,rounds=(int(x,16) for x in match.groups())
                    assert irq>=inside>=busy>0 and 0<low<12288 and physical==20013 and cross==13 and guards==2 and rounds==20000
                    row.update(status="PASS",irq=irq,inside_native=inside,nested_busy=busy,low_untouched_bytes=low,physical_checks=physical,cross_zone_frames=cross,guard_faults=guards,rounds=rounds,caller_reserve_verified_bytes=4096,owner_snapshot_verified_bytes_per_nested_busy=176)
                else:
                    assert r.stdout==b"LEASE:FAIL\n";row["status"]="DETECTED"
                report["runs"].append(row)
        assert qemu_qualification(launcher,binary)==qbefore
        assert kernel.validate_compiler(kdir)==qualification and SOURCE.read_bytes()==raw and BOOT.read_bytes()==boot and LINKER.read_bytes()==linker
        assert len(report["runs"])==10 and len(report["static_controls"])==1
        report["status"]="PASS"
    finally:
        report["commands"]=commands;report["full_linux_acceptance"]="HOLD";report["default_runtime_integrated"]=False;report["smp_qualified"]=False
        (out/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print(json.dumps({"status":report["status"],"positive":[{k:x[k] for k in ("machine","irq","inside_native","nested_busy","low_untouched_bytes","physical_checks","cross_zone_frames")} for x in report["runs"] if x["status"]=="PASS"],"detected":sum(x["status"]=="DETECTED" for x in report["runs"]),"static_controls":len(report["static_controls"]),"full_linux_acceptance":"HOLD"}))
if __name__=="__main__":main()
