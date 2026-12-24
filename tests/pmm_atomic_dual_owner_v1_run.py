#!/usr/bin/env python3
"""Build and execute original/candidate/negative real ELF plus pthread stress."""
import argparse
import dataclasses
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import bootstrap_hia_kernel as kernel
import check_disk_init_boot_stack as stack
from virtio_blk_legacy_support import elf
SOURCE=ROOT/"src/pmm_atomic_dual_owner_v1.hepta"
ORIGINAL=ROOT/"src/pmm_dual_claim.hepta"
ABI=ROOT/"compatibility/native-pmm-atomic-dual-owner-v1-abi.json"
COMPARE=ROOT/"tests/pmm_atomic_dual_owner_v1_compare.py"
CONCURRENT=ROOT/"tests/pmm_atomic_dual_owner_v1_concurrent.c"
LEGACY=ROOT/"tests/test_pmm_dual_claim.py"
def ident(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def read(path):return ident(Path(path).read_bytes())
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--kernel-compiler-dir",type=Path,required=True);p.add_argument("--core-compiler",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args()
    out=a.output.resolve();assert out==a.output and not out.is_relative_to(ROOT);out.mkdir(parents=True,exist_ok=False)
    report={"schema":"heptakernel.pmm-atomic-dual-owner-v1-run.v1","status":"FAIL"}
    commands={}
    def run(label,argv,**kwargs):
        r=subprocess.run(list(map(str,argv)),cwd=ROOT,capture_output=True,timeout=180,**kwargs)
        (out/(label+".stdout")).write_bytes(r.stdout);(out/(label+".stderr")).write_bytes(r.stderr)
        commands[label]={"exit":r.returncode,"stdout":ident(r.stdout),"stderr":ident(r.stderr)}
        assert r.returncode==0,label
        return r.stdout
    try:
        kdir=a.kernel_compiler_dir.resolve(strict=True);kcompiler=kdir/"compiler-rebuilt-2"
        qualification=kernel.validate_compiler(kdir)
        core=a.core_compiler.resolve(strict=True)
        core_lock=json.loads((ROOT/"compatibility/hia-toolchain-lock.json").read_bytes())
        assert read(core)["sha256"]==core_lock["compiler_sha256"]
        raw=SOURCE.read_bytes();old=ORIGINAL.read_bytes()
        abi=json.loads(ABI.read_bytes())
        assert abi["source"]==SOURCE.relative_to(ROOT).as_posix() and abi["source_identity"]=={**ident(raw),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
        assert abi["owner_bytes"]==32 and abi["owner_alignment"]==8 and abi["cas_attempt_limit"]==256
        # The original is frozen; no use of a modified source as the reference.
        assert ident(old)["sha256"]=="5d38eea3df802427f3d802ef76e9baf432119ec8019dcbb46b976ac07edb243c"
        report.update(abi=read(ABI),kernel_qualification=qualification,core=read(core),source=ident(raw),original=ident(old),
                      harness_files={x.relative_to(ROOT).as_posix():read(x) for x in (COMPARE,CONCURRENT,LEGACY,ROOT/"tests/test_arena_router.py",Path(__file__).resolve())})
        tools={name:Path(shutil.which(name) or "").resolve(strict=True) for name in ("ld","nm","objdump","gcc")}
        report["tools"]={k:read(v) for k,v in tools.items()}
        def build(label,src,compiler):
            copies=[run(f"{label}-compile-{i}",[compiler],input=src,env={"PATH":""}) for i in range(2)]
            assert copies[0]==copies[1] and copies[0].startswith(b"\x7fELF")
            assert all(commands[f"{label}-compile-{i}"]["stderr"]["bytes"]==0 for i in range(2))
            obj=out/(label+".o");obj.write_bytes(copies[0])
            assert not run(label+"-undefined",[tools["nm"],"-u",obj]).strip()
            library=out/(label+".so");run(label+"-link",[tools["ld"],"-shared","-z","noexecstack","--no-undefined","-o",library,obj])
            po=elf(copies[0]);pl=elf(library.read_bytes());assert po["sections"][".text"]["data"]==pl["sections"][".text"]["data"]
            assert not any(v["size"] for v in po["sections"].values() if v["type"] in (4,9))
            assert not any(v["size"] for v in pl["sections"].values() if v["type"] in (4,9))
            return obj,library,po,{"object":read(obj),"library":read(library),"text":ident(po["sections"][".text"]["data"]),"identical_compiles":2}
        obj,lib,parsed,binding=build("candidate",raw,kcompiler)
        original_obj,original_lib,_,original_binding=build("original",old,core)
        report["candidate_binding"]=binding;report["original_binding"]=original_binding
        section=parsed["sections"][".text"];decoded=stack.decode(section["data"],section["address"],str(tools["objdump"]))
        modeled=dict(decoded);sites=[]
        for address,ins in decoded.items():
            if ins.operation=="lock":
                assert ins.raw==bytes.fromhex("f0480fb10a") and ins.operands=="cmpxchg QWORD PTR [rdx],rcx"
                modeled[address]=dataclasses.replace(ins,operation="nop",operands="");sites.append(address)
        assert len(sites)==raw.count(b"x86.atomic.cmpxchg64(")==5
        symbols={name:row["value"] for name,row in parsed["symbols"].items()}
        analyzer=stack.Analyzer(modeled,[(section["address"],section["address"]+section["size"])],symbols,-1,65536)
        bound=analyzer.function(symbols["f0"]);assert bound["return_sites"] and not analyzer.handoff_sites
        required=3*(bound["bytes"]+8)+4096;assert required<=65536
        report["stack"]={"complete_native_bound":bound["bytes"],"required":required,"capacity":65536,"atomic_sites":sites,"exact_atomic_encoding":"f0480fb10a","kernel_stack_deployment_qualified":False}
        run("original-regression",[sys.executable,"-B",LEGACY,original_lib,"--object",original_obj,"--report",out/"original-regression.json"])
        report["original_regression"]=json.loads((out/"original-regression.json").read_bytes())
        run("sequential",[sys.executable,"-I","-S","-B",COMPARE,"--native",lib,"--original",original_lib,"--output",out/"sequential"])
        report["sequential"]=json.loads((out/"sequential/summary.json").read_bytes())
        exe=out/"pthread-monitor";run("pthread-compile",[tools["gcc"],"-std=gnu11","-O2","-pthread","-Wall","-Wextra","-Werror",CONCURRENT,"-o",exe,"-ldl"])
        report["pthread_monitor"]=read(exe)
        report["concurrent"]=[]
        for i in range(3):
            report["concurrent"].append(json.loads(run(f"pthread-{i}",[exe,lib])))
        old_cas=b"x86.atomic.cmpxchg64(po,pold,wanted)";assert raw.count(old_cas)==1
        changed=raw.replace(old_cas,b"x86.atomic.cmpxchg64(po,pold,pold)")
        _,bad_lib,_,bad_binding=build("no-store",changed,kcompiler)
        assert bad_binding["text"]!=binding["text"]
        run("no-store-differential",[sys.executable,"-I","-S","-B",COMPARE,"--native",bad_lib,"--original",original_lib,"--output",out/"negative","--negative"])
        report["negative"]={"source":ident(changed),"binding":bad_binding,"differential":json.loads((out/"negative/summary.json").read_bytes())}
        assert SOURCE.read_bytes()==raw and ORIGINAL.read_bytes()==old and kernel.validate_compiler(kdir)==qualification
        report["status"]="PASS"
    finally:
        report["commands"]=commands;report["full_linux_acceptance"]="HOLD";report["default_runtime_integrated"]=False
        (out/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print(json.dumps({"status":report["status"],"differential":report["sequential"]["atomic_native_differential_calls"],"concurrent_calls":[x["actual_calls"] for x in report["concurrent"]],"negative":report["negative"]["differential"]["status"],"full_linux_acceptance":"HOLD"}))
if __name__=="__main__":main()
