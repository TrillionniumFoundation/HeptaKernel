#!/usr/bin/env python3
"""Actual INIT/SIPI dual CPU PMM lease with physical and BSP PIT IRQ observer."""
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
BOOT=ROOT/"arch/x86_64/pmm_lease_compact_smp_test.S"
WORKER=ROOT/"tests/pmm_lease_compact_smp_worker.c"
LINKER=ROOT/"tests/pmm_lease_compact_smp.ld"
def ident(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def read(path):return ident(Path(path).read_bytes())
def sanitize(o):
    if isinstance(o,dict):return {k:sanitize(v) for k,v in o.items() if k!="path"}
    if isinstance(o,list):return [sanitize(x) for x in o]
    return o
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--kernel-compiler-dir",type=Path,required=True);p.add_argument("--qemu-wrapper",type=Path,required=True);p.add_argument("--qemu-binary",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args()
    out=a.output.resolve();assert out==a.output and not out.is_relative_to(ROOT);out.mkdir(parents=True,exist_ok=False)
    report={"status":"FAIL","schema":"heptakernel.pmm-lease-compact-init-sipi-smp-qemu.v1","runs":[],"static_controls":[]};commands={}
    def run(directory,label,argv,*,expected=0,timeout=120,**kwargs):
        start=time.monotonic_ns();r=subprocess.run(list(map(str,argv)),cwd=ROOT,capture_output=True,timeout=timeout,**kwargs);elapsed=time.monotonic_ns()-start
        (directory/(label+".stdout")).write_bytes(r.stdout);(directory/(label+".stderr")).write_bytes(r.stderr)
        commands[str(directory.relative_to(out))+"/"+label]={"exit":r.returncode,"elapsed_ns":elapsed,"stdout":ident(r.stdout),"stderr":ident(r.stderr)}
        assert r.returncode==expected,(label,r.returncode,expected)
        return r
    try:
        kdir=a.kernel_compiler_dir.resolve(strict=True);compiler=kdir/"compiler-rebuilt-2";qualification=kernel.validate_compiler(kdir)
        launcher,binary=a.qemu_wrapper.resolve(strict=True),a.qemu_binary.resolve(strict=True);qbefore=qemu_qualification(launcher,binary)
        report["qemu"]=sanitize(qbefore);report["kernel_compiler"]=qualification
        v=run(out,"qemu-version",[launcher,"--version"]);assert b"10.0.13" in v.stdout and not v.stderr;report["qemu_version"]=v.stdout.decode().splitlines()[0]
        raw=SOURCE.read_bytes();boot=BOOT.read_bytes();worker=WORKER.read_bytes();linker=LINKER.read_bytes()
        assert ident(raw)["sha256"]=="39b12ce307cd6c1ad150cfdec980f78c2d4168bb0a3c441e112775d33201eaa8"
        report["sources"]={x.relative_to(ROOT).as_posix():read(x) for x in (SOURCE,BOOT,WORKER,LINKER,Path(__file__).resolve(),kernel.LOCK)}
        tools={n:Path(shutil.which(n) or "").resolve(strict=True) for n in ("gcc","ld","objcopy","objdump","nm")};report["tools"]={k:read(v) for k,v in tools.items()}
        def compile(label,payload):
            directory=out/label;directory.mkdir()
            results=[run(directory,f"native-{i}",[compiler],input=payload,env={"PATH":""}) for i in range(2)]
            assert results[0].stdout==results[1].stdout and results[0].stdout.startswith(b"\x7fELF") and all(not r.stderr for r in results)
            native=directory/"native.o";native.write_bytes(results[0].stdout)
            assert not run(directory,"undefined",[tools["nm"],"-u",native]).stdout.strip()
            parsed=elf(native.read_bytes());assert not any(v["size"] for v in parsed["sections"].values() if v["type"] in (4,9))
            return native,parsed
        n,parsed=compile("native-candidate",raw);section=parsed["sections"][".text"]
        decoded=stack.decode(section["data"],section["address"],str(tools["objdump"]));modeled=dict(decoded);sites=[]
        for addr,ins in decoded.items():
            if ins.operation=="lock":
                assert ins.raw==bytes.fromhex("f0480fb10a") and ins.operands=="cmpxchg QWORD PTR [rdx],rcx"
                modeled[addr]=dataclasses.replace(ins,operation="nop",operands="");sites.append(addr)
        assert len(sites)==raw.count(b"x86.atomic.cmpxchg64(")==30
        symbols={n:r["value"] for n,r in parsed["symbols"].items()}
        analyzer=stack.Analyzer(modeled,[(section["address"],section["address"]+section["size"])],symbols,-1,65536)
        b=analyzer.function(symbols["f0"]);assert b["return_sites"] and not analyzer.handoff_sites;required=3*(b["bytes"]+8)+4096;assert required==16144<=16384
        names=re.findall(rb"^fn (\w+)\(",raw,re.M);starts=sorted({section["address"],*[int(ins.operands.split()[0],16) for ins in decoded.values() if ins.operation=="call"]})
        assert len(names)==len(starts);named={name.decode():addr for name,addr in zip(names,starts)}
        assert [x.decode() for x in names[-3:]]==["compact_claim","compact_release","compact_recover"]
        held_start=named["compact_claim"];held_end=symbols["f0"]
        assert held_start<named["compact_release"]<named["compact_recover"]<held_end
        assert not any(ins.operation=="call" and held_start<=addr<held_end for addr,ins in decoded.items())
        # Source-gated ownership: these exact leaf calls occur only from
        # the acquired-and-validated dispatch; neither is reachable from
        # the preflight or unlock routine. No other leaf range is assumed.
        assert raw.count(b'call(clao,clat) {"function":"compact_claim"}')==1
        assert raw.count(b'call(lo,la,lt) {"function":"compact_release"}')==1
        assert raw.count(b'call(yo,yt) {"function":"compact_recover"}')==1
        assert b"branch acquired validate_geo" in raw and b"branch valid_roster dispatch" in raw
        report["stack_and_held_range"]={"raw_native_bound":b["bytes"],"required":required,"capacity":16384,"atomic_sites":sites,"held_leaf_start":held_start-section["address"],"held_leaf_end":held_end-section["address"],"leaf_functions":{k:named[k] for k in ("compact_claim","compact_release","compact_recover")},"no_internal_calls_in_held_interval":True}
        variants={"candidate":(n,parsed)}
        for name,old,new in (("no-store",b"x86.atomic.cmpxchg64(tptr,tz,tt)",b"x86.atomic.cmpxchg64(tptr,tz,tz)"),("stale-release",b"match:bool = compare.eq(actual,ct)",b"match:bool = compare.eq(actual,actual)")):
            assert raw.count(old)==1;mut=raw.replace(old,new);mn,mp=compile("native-"+name,mut);assert mp["sections"][".text"]["data"]!=section["data"]
            mtext=mp["sections"][".text"];md=stack.decode(mtext["data"],mtext["address"],str(tools["objdump"]))
            mstarts=sorted({mtext["address"],*[int(i.operands.split()[0],16) for i in md.values() if i.operation=="call"]})
            assert mstarts==starts and mp["symbols"]["f0"]["value"]==held_end and mtext["size"]==section["size"]
            assert not any(i.operation=="call" and held_start<=addr<held_end for addr,i in md.items())
            report.setdefault("mutant_held_range_controls",{})[name]={"all_function_starts_identical":True,"held_leaf_start":held_start,"held_leaf_end":held_end,"native_text_size":mtext["size"]}
            variants[name]=(mn,mp)
        def link(label,variant,observer,cflags=(),aflags=(),*,detect_fake=False):
            directory=out/label;directory.mkdir();asrc=directory/"observer.S";asrc.write_bytes(observer);csrc=directory/"worker.c";csrc.write_bytes(worker)
            native,orig=variants[variant];cp=directory/"native.o";cp.write_bytes(native.read_bytes())
            obs=directory/"observer.o";cw=directory/"worker.o";guest=directory/"guest.elf";image=directory/"guest32.elf"
            run(directory,"assemble",[tools["gcc"],"-m64","-c","-nostdlib","-fno-pie",f"-DSMP_HELD_START={held_start-section['address']}",f"-DSMP_HELD_END={held_end-section['address']}",*aflags,asrc,"-o",obs])
            run(directory,"worker",[tools["gcc"],"-m64","-c","-O2","-ffreestanding","-fno-stack-protector","-fno-pie","-mno-red-zone","-mgeneral-regs-only","-Wall","-Wextra","-Werror",*cflags,csrc,"-o",cw])
            run(directory,"link",[tools["ld"],"-nostdlib","-z","noexecstack","-z","max-page-size=0x1000","-T",LINKER,"-o",guest,obs,cw,cp])
            assert not run(directory,"undefined",[tools["nm"],"-u",guest]).stdout.strip()
            run(directory,"elf32",[tools["objcopy"],"-O","elf32-i386",guest,image])
            g=elf(guest.read_bytes());sy={key:r["value"] for key,r in g["symbols"].items()}
            t=g["sections"][".text"];ot=orig["sections"][".text"];base=sy["f0"]-orig["symbols"]["f0"]["value"]+ot["address"];off=base-t["address"]
            assert ot["flags"]&7==t["flags"]&7==6 and 0<=off and off+ot["size"]<=t["size"] and t["data"][off:off+ot["size"]]==ot["data"]
            assert sy["native_text_start"]==base and sy["native_text_end"]==base+ot["size"]
            links={}
            for call,ret in (("smp_native_call_site","smp_native_return"),("smp_irq_native_call","smp_irq_native_return")):
                co=sy[call]-t["address"];code=t["data"][co:co+5]
                good=len(code)==5 and code[0]==0xe8 and sy[ret]==sy[call]+5 and sy[ret]+int.from_bytes(code[1:],"little",signed=True)==sy["f0"]
                if detect_fake and call=="smp_irq_native_call":
                    assert not good;report["static_controls"].append({"status":"REFUSED","label":"fake_nested_IRQ_call","guest_executions":0});return directory,None,None
                assert good,call
                links[call]={"address":sy[call],"target":sy["f0"],"bytes":code.hex()}
            tr0=sy["ap_trampoline_start"]-t["address"];tr1=sy["ap_trampoline_end"]-t["address"];tr=t["data"][tr0:tr1]
            assert 0<len(tr)<4096
            far=b"\x66\xea"+sy["ap32_entry"].to_bytes(4,"little")+b"\x08\x00"
            assert tr.endswith(far)
            assert (sy["bsp_stack_bottom"],sy["bsp_stack_top"],sy["ap_stack_bottom"],sy["ap_stack_top"])==(0x601000,0x605000,0x607000,0x60b000)
            extracted=directory/"guest32.text";run(directory,"elf32-text",[tools["objcopy"],"-O","binary","-j",".text",image,extracted]);assert extracted.read_bytes()==t["data"]
            binding={"guest":read(guest),"elf32":read(image),"observer":ident(observer),"worker":ident(worker),"native_object":read(cp),"native_text":ident(ot["data"]),"native_text_start":base,"complete_native_text_equal":True,"elf32_text_equal":True,"calls":links,"trampoline":{**ident(tr),"physical_destination":0x8000,"far_jump_target":sy["ap32_entry"],"far_jump_selector":8},"held_native_leaf_start":base+held_start-section["address"],"held_native_leaf_end":base+held_end-section["address"]}
            return directory,image,binding
        fake_old=b"smp_irq_native_call:\n    call f0\nsmp_irq_native_return:";assert boot.count(fake_old)==1
        link("fake-call-static","candidate",boot.replace(fake_old,b"smp_irq_native_call:\n    movabsq $(7 << 52),%rax\nsmp_irq_native_return:"),detect_fake=True)
        variants_to_run=(("candidate","candidate",(),(),None),("native-no-store","no-store",(),(),None),("native-stale-release","stale-release",(),(),None),
                         ("missed-sipi","candidate",("-DSMP_MISSED_SIPI",),(),16),("wrong-ap-id","candidate",("-DSMP_WRONG_AP_ID",),(),3),
                         ("no-ap-guard","candidate",(),("-DSMP_NO_AP_GUARD",),None),("no-irq","candidate",("-DSMP_NO_IRQ",),(),49))
        for label,variant,cflags,aflags,error in variants_to_run:
            directory,image,binding=link("guest-"+label,variant,boot,cflags,aflags);assert image is not None
            for machine,ram in (("pc","32M"),("q35","64M")):
                args=[launcher,"-machine",machine,"-cpu","qemu64","-smp","2","-m",ram,"-accel","tcg,thread=multi","-display","none","-serial","none","-monitor","none","-no-reboot","-device","isa-debug-exit,iobase=0xf4,iosize=0x04","-debugcon","stdio","-global","isa-debugcon.iobase=0xe9","-kernel",image]
                r=run(directory,machine,args,expected=33 if label=="candidate" else 35,timeout=45,stdin=subprocess.DEVNULL)
                assert not r.stderr
                row={"machine":machine,"ram":ram,"label":label,"exit":r.returncode,"binding":binding,"stdout":ident(r.stdout)}
                if label=="candidate":
                    lines=r.stdout.decode().splitlines();assert lines[-1]=="LEASESMP:PASS"
                    counts={}
                    for line in lines[:-1]:
                        m=re.fullmatch(r"LEASESMP:([A-Z_]+)=([0-9a-f]{16})",line);assert m and m[1] not in counts;counts[m[1]]=int(m[2],16)
                    expected={"BSP_ID":0,"AP_ID":0x100000001,"BARRIER":11264,"BSP_MODE":2,"AP_MODE":1,"CLAIMS":1024,"RELEASES":1024,"FROZEN_STALE":512,"STALE":1024,"CANCEL":1024,"PHYSICAL":1024,"CROSS_READS":1024,"RECOVERY":512,"STATE":2561,"BSP_GUARD":2,"AP_GUARD":2}
                    assert all(counts[k]==v for k,v in expected.items())
                    assert counts["BSP_CALLS"]>0 and counts["AP_CALLS"]>0 and counts["IRQ"]>=counts["INSIDE"]>=counts["NESTED_BUSY"]>0
                    assert 0<counts["BSP_LOW"]<12288 and 0<counts["AP_LOW"]<12288
                    row.update(status="PASS",counts=counts,actual_native_calls=counts["BSP_CALLS"]+counts["AP_CALLS"]+counts["NESTED_BUSY"],nested_owner_snapshot_bytes=176*counts["NESTED_BUSY"],caller_reserve_verified_bytes_per_cpu=4096)
                else:
                    assert r.stdout.endswith(b"LEASESMP:FAIL\n") and b"LEASESMP:PASS" not in r.stdout
                    if error is not None:assert r.stdout==f"LEASESMP:ERROR={error:016x}\nLEASESMP:FAIL\n".encode()
                    row["status"]="DETECTED";row["observer_error_output"]=r.stdout.decode()
                report["runs"].append(row)
        assert len(report["runs"])==14 and len(report["static_controls"])==1
        assert qemu_qualification(launcher,binary)==qbefore and kernel.validate_compiler(kdir)==qualification
        assert SOURCE.read_bytes()==raw and BOOT.read_bytes()==boot and WORKER.read_bytes()==worker and LINKER.read_bytes()==linker
        report["status"]="PASS"
    finally:
        report["commands"]=commands;report["full_linux_acceptance"]="HOLD";report["default_runtime_integrated"]=False;report["smp_guest_scope"]="one BSP and one actual SIPI-started AP; TCG two CPU fixture only"
        (out/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print(json.dumps({"status":report["status"],"positive":[{"machine":x["machine"],"calls":x["actual_native_calls"],"nested_busy":x["counts"]["NESTED_BUSY"]} for x in report["runs"] if x["status"]=="PASS"],"negatives":sum(x["status"]=="DETECTED" for x in report["runs"]),"static_controls":len(report["static_controls"]),"full_linux_acceptance":"HOLD"}))
if __name__=="__main__":main()
