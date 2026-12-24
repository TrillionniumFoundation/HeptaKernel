#!/usr/bin/env python3
"""Qualification for the actual caller/credential HIA native composition."""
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
import author_pmm_atomic_dual_lease_v1 as author
ABI=ROOT/"compatibility/native-pmm-atomic-dual-lease-v1-abi.json"
LIFECYCLE=ROOT/"tests/pmm_atomic_dual_lease_v1_lifecycle.py"
CONCURRENT=ROOT/"tests/pmm_atomic_dual_lease_v1_concurrent.c"
def ident(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def read(path):return ident(Path(path).read_bytes())
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--kernel-compiler-dir",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args()
    out=a.output.resolve();assert out==a.output and not out.is_relative_to(ROOT);out.mkdir(parents=True,exist_ok=False)
    report={"schema":"heptakernel.pmm-atomic-dual-lease-v1-native-run.v1","status":"FAIL"};commands={}
    def run(label,argv,**kwargs):
        r=subprocess.run(list(map(str,argv)),cwd=ROOT,capture_output=True,timeout=180,**kwargs)
        (out/(label+".stdout")).write_bytes(r.stdout);(out/(label+".stderr")).write_bytes(r.stderr)
        commands[label]={"exit":r.returncode,"stdout":ident(r.stdout),"stderr":ident(r.stderr)}
        assert r.returncode==0,label
        return r.stdout
    try:
        kdir=a.kernel_compiler_dir.resolve(strict=True);compiler=kdir/"compiler-rebuilt-2";qualification=kernel.validate_compiler(kdir)
        raw=author.assemble();assert raw==author.SOURCE.read_bytes();orig=author.CORE.read_bytes()
        abi=json.loads(ABI.read_bytes());assert abi["source_sha256"]==ident(raw)["sha256"] and abi["envelope_bytes"]==176
        report.update(qualification=qualification,source=ident(raw),retained_original_source=ident(orig),exact_source_inverse=True,abi=read(ABI),
                      source_inputs={x.relative_to(ROOT).as_posix():read(x) for x in (author.WRAPPER,Path(author.__file__),LIFECYCLE,CONCURRENT,Path(__file__).resolve())})
        tools={n:Path(shutil.which(n) or "").resolve(strict=True) for n in ("ld","nm","objdump","gcc")};report["tools"]={k:read(v) for k,v in tools.items()}
        def build(label,payload):
            copies=[run(f"{label}-compile-{i}",[compiler],input=payload,env={"PATH":""}) for i in range(2)]
            assert copies[0]==copies[1] and copies[0].startswith(b"\x7fELF")
            assert all(commands[f"{label}-compile-{i}"]["stderr"]["bytes"]==0 for i in range(2))
            obj=out/(label+".o");obj.write_bytes(copies[0]);assert not run(label+"-undefined",[tools["nm"],"-u",obj]).strip()
            lib=out/(label+".so");run(label+"-link",[tools["ld"],"-shared","-z","noexecstack","--no-undefined","-o",lib,obj])
            po=elf(copies[0]);pl=elf(lib.read_bytes())
            assert po["sections"][".text"]["data"]==pl["sections"][".text"]["data"]
            assert not any(v["size"] for x in (po,pl) for v in x["sections"].values() if v["type"] in (4,9))
            return lib,po,{"object":read(obj),"library":read(lib),"text":ident(po["sections"][".text"]["data"]),"identical_compiles":2}
        lib,parsed,binding=build("lease",raw);core,original,core_binding=build("core",orig)
        report["lease_binding"]=binding;report["core_binding"]=core_binding
        prior_text=original["sections"][".text"]["data"][:original["symbols"]["f0"]["value"]]
        text=parsed["sections"][".text"];assert text["data"].count(prior_text)==1
        report["complete_core_internal_text"]={**ident(prior_text),"offset_in_composed_object":text["data"].index(prior_text),"exact_equal":True}
        decoded=stack.decode(text["data"],text["address"],str(tools["objdump"]));modeled=dict(decoded);sites=[]
        for address,ins in decoded.items():
            if ins.operation=="lock":
                assert ins.raw==bytes.fromhex("f0480fb10a") and ins.operands=="cmpxchg QWORD PTR [rdx],rcx"
                modeled[address]=dataclasses.replace(ins,operation="nop",operands="");sites.append(address)
        assert len(sites)==raw.count(b"x86.atomic.cmpxchg64(")==9
        symbols={name:row["value"] for name,row in parsed["symbols"].items()}
        analyzer=stack.Analyzer(modeled,[(text["address"],text["address"]+text["size"])],symbols,-1,65536)
        b=analyzer.function(symbols["f0"]);assert b["return_sites"] and not analyzer.handoff_sites
        required=3*(b["bytes"]+8)+4096;assert required<=65536
        report["stack"]={"complete_native_bound":b["bytes"],"required":required,"capacity":65536,"atomic_sites":sites,"exact_atomic_encoding":"f0480fb10a","kernel_stack_deployment_qualified":False}
        run("lifecycle",[sys.executable,"-I","-S","-B",LIFECYCLE,"--candidate",lib,"--core",core,"--output",out/"lifecycle"])
        report["lifecycle"]=json.loads((out/"lifecycle/summary.json").read_bytes())
        exe=out/"pthread-monitor";run("pthread-build",[tools["gcc"],"-std=gnu11","-O2","-pthread","-Wall","-Wextra","-Werror",CONCURRENT,"-o",exe,"-ldl"])
        report["pthread_monitor"]=read(exe);report["concurrent"]=[]
        for i in range(3):report["concurrent"].append(json.loads(run(f"pthread-{i}",[exe,lib])))
        report["negative"]={}
        for name,old,new in (("no-store",b"x86.atomic.cmpxchg64(ptr,expected,desired)",b"x86.atomic.cmpxchg64(ptr,expected,expected)"),
                             ("stale-release",b"branch match core_release(zo,za,zt,zc,zslot) locked_credential(zo)",b"jump core_release(zo,za,zt,zc,zslot)")):
            assert raw.count(old)==1;changed=raw.replace(old,new)
            negative,neg_obj,neg_binding=build(name,changed);assert neg_binding["text"]!=binding["text"] and neg_obj["sections"][".text"]["data"].count(prior_text)==1
            run(name+"-control",[sys.executable,"-I","-S","-B",LIFECYCLE,"--candidate",negative,"--core",core,"--output",out/name,"--negative",name])
            report["negative"][name]={"source":ident(changed),"binding":neg_binding,"result":json.loads((out/name/"summary.json").read_bytes())}
        assert author.assemble()==raw and author.SOURCE.read_bytes()==raw and kernel.validate_compiler(kdir)==qualification
        report["status"]="PASS"
    finally:
        report["commands"]=commands;report["full_linux_acceptance"]="HOLD";report["default_runtime_integrated"]=False
        (out/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print(json.dumps({"status":report["status"],"lifecycle":report["lifecycle"]["actual_calls"],"concurrent":[x["actual_calls"] for x in report["concurrent"]],"negatives":list(report["negative"]),"full_linux_acceptance":"HOLD"}))
if __name__=="__main__":main()
