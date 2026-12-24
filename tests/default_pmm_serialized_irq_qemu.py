#!/usr/bin/env python3
"""Two-CPU original PMM ABI with fixed BSP IRQ BUSY qualification, no default switch."""
import argparse, hashlib, json, re, struct, subprocess, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import bootstrap_hia_kernel as kernel
from virtio_blk_legacy_support import elf
from test_x86_ext2_dir_emit import qemu_qualification
BOOT=ROOT/"arch/x86_64/default_pmm_serialized_irq_test.S"
WORKER=ROOT/"tests/default_pmm_serialized_irq_worker.c"
LINKER=ROOT/"tests/default_pmm_serialized_irq.ld"
CORE=ROOT/"src/kernel.hepta"
LOCK=ROOT/"src/default_pmm_serial_owner_v1.hepta"
BRIDGE=ROOT/"arch/x86_64/default_pmm_serialized_entry_v1.S"
def ident(v):return dict(bytes=len(v),sha256=hashlib.sha256(v).hexdigest())
def text(p):return elf(p.read_bytes())["sections"][".text"]["data"]
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("core-compiler","kernel-compiler-dir","qemu","qemu-binary","output"):p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args();o=a.output.resolve();assert o==a.output and not o.is_relative_to(ROOT);o.mkdir()
    receipt=dict(status="FAIL",full_linux_acceptance="HOLD",production_changed=False,boot_scope="Metadata only; two actual TCG CPUs; fixed BSP PIT query only; no physical publishing/TLB")
    commands={};receipt["commands"]=commands
    def run(d,label,args,expected=0,**kwargs):
        r=subprocess.run(list(map(str,args)),capture_output=True,cwd=ROOT,timeout=60,**kwargs)
        (d/(label+".stdout")).write_bytes(r.stdout);(d/(label+".stderr")).write_bytes(r.stderr)
        commands[d.name+"/"+label]=dict(exit=r.returncode,stdout=ident(r.stdout),stderr=ident(r.stderr))
        assert r.returncode==expected,(d.name,label,r.returncode)
        return r.stdout
    try:
        q=qemu_qualification(a.qemu,a.qemu_binary);k=kernel.validate_compiler(a.kernel_compiler_dir)
        c=a.core_compiler.resolve(strict=True);kc=a.kernel_compiler_dir.resolve(strict=True)/"compiler-rebuilt-2"
        assert ident(c.read_bytes())["sha256"]==json.loads((ROOT/"compatibility/hia-toolchain-lock.json").read_bytes())["compiler_sha256"]
        old=CORE.read_bytes();assert ident(old)["sha256"]=="5096789c956e4ff00e7fcdf23a3f498be82cad04db9ee86e9f9d5882e5644c6c"
        receipt["sources"]={p.relative_to(ROOT).as_posix():ident(p.read_bytes()) for p in (BOOT,WORKER,LINKER,CORE,LOCK,BRIDGE,Path(__file__).resolve())}
        receipt["qemu"]={k:q[k] for k in ("launcher","binary","manifest","archive_sha256","qualification")};receipt["qemu"]["members"]=len(q["complete_file_inventory"])
        receipt["compilers"]={"core":ident(c.read_bytes()),"kernel":ident(kc.read_bytes())}
        def native(label,raw,compiler,symbol):
            copies=[run(o,label+str(i),[compiler],input=raw,env={"PATH":""}) for i in range(2)]
            assert copies[0]==copies[1] and all(commands[o.name+"/"+label+str(i)]["stderr"]["bytes"]==0 for i in range(2))
            obj=o/(label+".o");obj.write_bytes(copies[0]);assert not run(o,label+"-undefined",["nm","-u",obj]).strip()
            assert not any(v["size"] for v in elf(copies[0])["sections"].values() if v["type"] in (4,9))
            renamed=o/(label+"-renamed.o");run(o,label+"-rename",["objcopy","--redefine-sym","f0="+symbol,obj,renamed]);assert text(obj)==text(renamed);return renamed
        core=native("kernel",old,c,"default_pmm_core_f0")
        raw=LOCK.read_bytes();lock=native("lock",raw,kc,"default_pmm_serial_lock_f0")
        needle=b"x86.atomic.cmpxchg64(co,cold,ct)";assert raw.count(needle)==1
        bad=native("no-store",raw.replace(needle,b"x86.atomic.cmpxchg64(co,cold,cold)"),kc,"default_pmm_serial_lock_f0")
        wrong=BRIDGE.read_bytes().replace(b"movq 40(%rsp),%rcx\n    movq $1,%r8",b"movq 40(%rsp),%rcx\n    incq %rcx\n    movq $1,%r8");assert wrong!=BRIDGE.read_bytes();(o/"wrong.S").write_bytes(wrong)
        receipt["runs"]=[]
        for label,asmflags,cflags,lk,bridge_src,expected in [
            ("positive",[],[],lock,BRIDGE,33),("missed-sipi",[],["-DSMP_MISSED_SIPI"],lock,BRIDGE,35),
            ("bad-ap-id",[],["-DSMP_WRONG_AP_ID"],lock,BRIDGE,35),("no-ap-guard",["-DSMP_NO_AP_GUARD"],[],lock,BRIDGE,35),
            ("no-store",[],[],bad,BRIDGE,35),("wrong-extent",[],[],lock,o/"wrong.S",35),
            ("no-irq",[],["-DDEFAULT_NO_IRQ"],lock,BRIDGE,35),("wrong-irq-reply",[],["-DDEFAULT_IRQ_WRONG_REPLY"],lock,BRIDGE,35)]:
            d=o/label;d.mkdir();obs=d/"observer.o";worker=d/"worker.o";bridge=d/"bridge.o";g=d/"guest.elf";g32=d/"guest32.elf"
            run(d,"asm",["gcc","-c","-m64","-nostdlib","-fno-pie",*asmflags,"-o",obs,BOOT])
            run(d,"worker",["gcc","-std=gnu11","-c","-m64","-O2","-ffreestanding","-fno-pie","-fno-stack-protector","-mno-red-zone","-mno-sse","-mno-mmx","-Wall","-Wextra","-Werror",*cflags,"-o",worker,WORKER])
            run(d,"bridge",["gcc","-c","-m64","-nostdlib","-fno-pie","-o",bridge,bridge_src])
            # Link script identifies exact sole object names and validates stack ranges.
            for src,name in [(core,"kernel-renamed.o"),(lk,"lock-renamed.o")]:
                (d/name).write_bytes(src.read_bytes())
            run(d,"link",["ld","-nostdlib","-z","noexecstack","-z","max-page-size=0x1000","-T",LINKER,"-o",g,obs,worker,bridge,d/"kernel-renamed.o",d/"lock-renamed.o"])
            assert not run(d,"undefined",["nm","-u",g]).strip()
            el=elf(g.read_bytes());sy=el["symbols"];t=el["sections"][".text"]
            for prefix,target in [("acquire","default_pmm_serial_lock_f0"),("core","default_pmm_core_f0"),("release","default_pmm_serial_lock_f0"),("smp_native","f0")]:
                n="smp_native_call_site" if prefix=="smp_native" else "default_pmm_"+prefix+"_call"
                addr=sy[n]["value"];off=addr-t["address"];assert t["data"][off]==0xe8 and addr+5+struct.unpack_from("<i",t["data"],off+1)[0]==sy[target]["value"]
            assert t["data"].count(text(core))==1 and t["data"].count(text(lk))==1
            start=sy["default_core_text_start"]["value"];end=sy["default_core_text_end"]["value"]
            assert start==t["address"]+t["data"].find(text(core)) and end-start==len(text(core))
            def direct_call(source,dest,end_addr):
                addr=sy[source]["value"];buf=t["data"][addr-t["address"]:end_addr-t["address"]]
                found=[addr+i for i in range(len(buf)-4) if buf[i]==0xe8 and addr+i+5+struct.unpack_from("<i",buf,i+1)[0]==sy[dest]["value"]]
                assert len(found)==1,(source,dest,found)
                return found[0]
            irq_observer_site=direct_call("pit_interrupt","default_irq_observe",sy["asm_failure"]["value"])
            irq_native_site=direct_call("default_irq_observe","smp_native_call",sy["default_irq_observe"]["value"]+sy["default_irq_observe"]["size"])

            run(d,"elf32",["objcopy","-O","elf32-i386",g,g32]);assert text(g32)==text(g)
            for machine in ("pc","q35"):
                out=run(d,machine,[a.qemu,"-accel","tcg,thread=multi","-smp","2","-machine",machine,"-cpu","qemu64","-m","64","-nodefaults","-display","none","-serial","none","-monitor","none","-no-reboot","-device","isa-debug-exit,iobase=0xf4,iosize=0x04","-debugcon","stdio","-kernel",g32],expected=expected)
                output=out.decode("ascii");row=dict(label=label,machine=machine,exit=expected,output=output,elf=ident(g.read_bytes()),elf32=ident(g32.read_bytes()),original_text=ident(text(core)),owner_text=ident(text(lk)),core_interval=[start,end],irq_observer_call=irq_observer_site,irq_native_call=irq_native_site)
                if expected==33:
                    rows={n:int(v,16) for n,v in re.findall(r"^DEFAULTPMMIRQ:([A-Z_]+)=([0-9a-f]{16})$",output,re.M)}
                    assert output.count("DEFAULTPMMIRQ:PASS\n")==1 and "FAIL" not in output
                    assert rows["BSP_ID"]==0 and rows["AP_ID"]==0x100000001 and rows["CLAIMS"]==rows["RELEASES"]==rows["DOUBLE_FREE"]==128 and rows["ACCEPTED"]==389 and rows["PARTIAL_ROLLBACK"]==1 and rows["CHECKS"]==196
                    assert rows["IRQ_TOTAL"]>=rows["IRQ_CORE"]==rows["IRQ_BUSY"]>0
                    assert rows["ATTEMPTS"]==rows["ACCEPTED"]+rows["BUSY"] and rows["BUSY"]>0 and rows["BSP_LOW"]>0 and rows["AP_LOW"]>0
                    row["observations"]=rows
                else:
                    assert "DEFAULTPMMIRQ:FAIL\n" in output and "DEFAULTPMMIRQ:PASS" not in output
                    if label in ("missed-sipi","bad-ap-id"):assert ("ERROR=%016x"%(16 if label=="missed-sipi" else 3)) in output
                    # The dishonest acquisition can be caught by the nested IRQ
                    # owner check before the original wrapper release fails.
                    if label=="no-store":assert any("ERROR=%016x"%code in output for code in (62,90))
                    if label=="wrong-extent":assert "ERROR=%016x"%62 in output
                    if label in ("no-irq","wrong-irq-reply"):assert "ERROR=%016x"%(95 if label=="no-irq" else 91) in output
                receipt["runs"].append(row)
        assert qemu_qualification(a.qemu,a.qemu_binary)==q and kernel.validate_compiler(a.kernel_compiler_dir)==k
        receipt["status"]="PASS"
    finally:(o/"report.json").write_text(json.dumps(receipt,indent=2,sort_keys=True)+"\n")
    print(receipt["status"])
if __name__=="__main__":main()
