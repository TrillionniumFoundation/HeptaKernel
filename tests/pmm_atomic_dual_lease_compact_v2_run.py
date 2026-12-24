#!/usr/bin/env python3
"""Exact native compact lease baseline, unchanged controls and physical stack fixture."""
import argparse
import dataclasses
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import time
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import bootstrap_hia_kernel as kernel
import check_disk_init_boot_stack as stack
from virtio_blk_legacy_support import elf
import author_pmm_atomic_dual_lease_compact_v2 as author
from author_pmm_atomic_dual_lease_v1 import CORE
ABI=ROOT/"compatibility/native-pmm-atomic-dual-lease-compact-v2-abi.json"
COMPARE=ROOT/"tests/pmm_atomic_dual_lease_compact_v2_compare.py"
EXHAUSTIVE=ROOT/"tests/pmm_atomic_dual_lease_compact_v2_exhaustive.py"
LIFE=ROOT/"tests/pmm_atomic_dual_lease_v1_lifecycle.py"
MONITOR=ROOT/"tests/pmm_atomic_dual_lease_v1_concurrent.c"
def ident(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def read(path):return ident(Path(path).read_bytes())
def guarded_monitor():
    raw=MONITOR.read_text()
    replacements=[
      ('static void *worker(void *arg){','''static void *worker(void *arg){
    pthread_attr_t live_attr;size_t actual_size,actual_guard;void *actual_stack;
    assert(!pthread_getattr_np(pthread_self(),&live_attr));
    assert(!pthread_attr_getstack(&live_attr,&actual_stack,&actual_size));
    assert(!pthread_attr_getguardsize(&live_attr,&actual_guard));
    assert(actual_size==16384&&actual_guard>=4096);
    assert(!pthread_attr_destroy(&live_attr));
    volatile unsigned char reserve[4096];
    for(size_t p=0;p<sizeof(reserve);p++)reserve[p]=(unsigned char)(p^0x5a);
'''),
      ('    return NULL;\n}', '    for(size_t p=0;p<sizeof(reserve);p++)assert(reserve[p]==(unsigned char)(p^0x5a));\n    return NULL;\n}'),
      ('    for(size_t i=0;i<THREADS;i++)assert(!pthread_create(&t[i],NULL,worker,(void*)i));','''    pthread_attr_t attr;assert(!pthread_attr_init(&attr));
    assert(!pthread_attr_setstacksize(&attr,16384));assert(!pthread_attr_setguardsize(&attr,4096));
    for(size_t i=0;i<THREADS;i++)assert(!pthread_create(&t[i],&attr,worker,(void*)i));
    assert(!pthread_attr_destroy(&attr));''')]
    changed=raw
    for old,new in replacements:
        assert changed.count(old)==1;changed=changed.replace(old,new,1)
    inverse=changed
    for old,new in reversed(replacements):
        assert inverse.count(new)==1;inverse=inverse.replace(new,old,1)
    assert inverse==raw
    return changed.encode()
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--kernel-compiler-dir",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args()
    out=a.output.resolve();assert out==a.output and not out.is_relative_to(ROOT);out.mkdir(parents=True,exist_ok=False)
    report={"schema":"heptakernel.pmm-atomic-dual-lease-compact-v2-native-run.v1","status":"FAIL"};commands={}
    def run(label,argv,**kwargs):
        started=time.monotonic_ns();r=subprocess.run(list(map(str,argv)),cwd=ROOT,capture_output=True,timeout=180,**kwargs);elapsed=time.monotonic_ns()-started
        (out/(label+".stdout")).write_bytes(r.stdout);(out/(label+".stderr")).write_bytes(r.stderr)
        commands[label]={"exit":r.returncode,"elapsed_ns":elapsed,"stdout":ident(r.stdout),"stderr":ident(r.stderr)}
        assert r.returncode==0,label
        return r.stdout
    def measure(parsed,raw,decoder,capacity):
        text=parsed["sections"][".text"];decoded=stack.decode(text["data"],text["address"],str(decoder));modeled=dict(decoded);sites=[]
        for addr,ins in decoded.items():
            if ins.operation=="lock":
                assert ins.raw==bytes.fromhex("f0480fb10a") and ins.operands=="cmpxchg QWORD PTR [rdx],rcx"
                modeled[addr]=dataclasses.replace(ins,operation="nop",operands="");sites.append(addr)
        assert len(sites)==raw.count(b"x86.atomic.cmpxchg64(")
        symbols={name:row["value"] for name,row in parsed["symbols"].items()}
        a=stack.Analyzer(modeled,[(text["address"],text["address"]+text["size"])],symbols,-1,65536)
        b=a.function(symbols["f0"]);assert b["return_sites"] and not a.handoff_sites
        required=3*(b["bytes"]+8)+4096;assert required<=capacity
        return {"complete_native_bound":b["bytes"],"required":required,"capacity":capacity,"margin":capacity-required,"atomic_sites":sites,"chain":b["chain"],"exact_atomic_encoding":"f0480fb10a","kernel_interrupt_stack_qualified":False}
    try:
        kdir=a.kernel_compiler_dir.resolve(strict=True);compiler=kdir/"compiler-rebuilt-2";qualification=kernel.validate_compiler(kdir)
        raw=author.assemble();assert raw==author.SOURCE.read_bytes();old=author.PARENT.read_bytes();core_src=CORE.read_bytes()
        assert ident(core_src)["sha256"]=="86cca9dc0e5b28c6c2910a7f2e893b4d66fa98b11dc253e5bcf8ece3567044fb"
        abi=json.loads(ABI.read_bytes());assert abi["source_sha256"]==ident(raw)["sha256"] and abi["baseline_sha256"]==ident(old)["sha256"]
        report.update(qualification=qualification,source=ident(raw),baseline_source=ident(old),packed_core_source=ident(core_src),abi=read(ABI),
                      inputs={x.relative_to(ROOT).as_posix():read(x) for x in (author.TEMPLATE,Path(author.__file__),COMPARE,EXHAUSTIVE,LIFE,MONITOR,Path(__file__).resolve())},
                      original_machine_text_in_new_candidate_claimed=False)
        tools={n:Path(shutil.which(n) or "").resolve(strict=True) for n in ("ld","nm","objdump","gcc")}
        report["tools"]={k:read(v) for k,v in tools.items()}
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
        lib,parsed,binding=build("compact",raw);orig,orig_parsed,oldbinding=build("lease-v1",old);core,core_parsed,corebinding=build("packed-core",core_src)
        report["bindings"]={"compact":binding,"lease_v1":oldbinding,"packed_core":corebinding}
        prior_text=core_parsed["sections"][".text"]["data"][:core_parsed["symbols"]["f0"]["value"]];assert orig_parsed["sections"][".text"]["data"].count(prior_text)==1
        report["original_lease_preserves_core_internal_text"]={**ident(prior_text),"exact_equal":True}
        assert binding["text"]!=oldbinding["text"]
        report["stack"]={"compact":measure(parsed,raw,tools["objdump"],16384),"lease_v1":measure(orig_parsed,old,tools["objdump"],65536),"packed_core":measure(core_parsed,core_src,tools["objdump"],65536)}
        for label,script in (("lifecycle",COMPARE),("exhaustive",EXHAUSTIVE)):
            run(label,[sys.executable,"-I","-S","-B",script,"--candidate",lib,"--baseline",orig,"--core",core,"--output",out/label])
            report[label]=json.loads((out/label/"summary.json").read_bytes())
        exe=out/"pthread-monitor";run("pthread-build",[tools["gcc"],"-std=gnu11","-O2","-pthread","-Wall","-Wextra","-Werror",MONITOR,"-o",exe,"-ldl"])
        report["paired"]=[]
        for i,(name,payload) in enumerate((("baseline",orig),("compact",lib),("compact",lib),("baseline",orig))):
            label=f"paired-{i}-{name}";result=json.loads(run(label,[exe,payload]))
            report["paired"].append({"order":i,"route":name,"elapsed_ns":commands[label]["elapsed_ns"],"result":result})
        gsrc=out/"guarded-monitor.c";gsrc.write_bytes(guarded_monitor());gexe=out/"guarded-monitor"
        run("guarded-build",[tools["gcc"],"-std=gnu11","-O2","-pthread","-Wall","-Wextra","-Werror",gsrc,"-o",gexe,"-ldl"])
        report["guarded_stack"]={"source":read(gsrc),"monitor":read(gexe),"stack_bytes_asserted_each_worker":16384,"guard_bytes_min_asserted_each_worker":4096,"volatile_caller_reserve_checked_bytes_each_worker":4096,"source_inverse_exact":True,"results":[]}
        for i in range(2):report["guarded_stack"]["results"].append(json.loads(run(f"guarded-{i}",[gexe,lib])))
        report["negative"]={}
        mutations=(("no-store",b"x86.atomic.cmpxchg64(tptr,tz,tt)",b"x86.atomic.cmpxchg64(tptr,tz,tz)"),
                   ("stale-release",b"match:bool = compare.eq(actual,ct)",b"match:bool = compare.eq(actual,actual)"))
        for name,prev,new in mutations:
            assert raw.count(prev)==1;changed=raw.replace(prev,new);negative,_,binding_n=build(name,changed)
            assert binding_n["text"]!=binding["text"]
            run(name+"-control",[sys.executable,"-I","-S","-B",LIFE,"--candidate",negative,"--core",core,"--output",out/name,"--negative",name])
            report["negative"][name]={"source":ident(changed),"binding":binding_n,"result":json.loads((out/name/"summary.json").read_bytes())}
        assert author.assemble()==raw and author.SOURCE.read_bytes()==raw and kernel.validate_compiler(kdir)==qualification
        report["status"]="PASS"
    finally:
        report["commands"]=commands;report["default_runtime_integrated"]=False;report["full_linux_acceptance"]="HOLD"
        (out/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print(json.dumps({"status":report["status"],"stack":report["stack"]["compact"],"lifecycle":report["lifecycle"]["actual_calls"]["candidate_calls"],"exhaustive":report["exhaustive"]["candidate_calls"]["candidate_native_calls"],"paired":[x["result"]["actual_calls"] for x in report["paired"]],"guarded":[x["actual_calls"] for x in report["guarded_stack"]["results"]],"full_linux_acceptance":"HOLD"}))
if __name__=="__main__":main()
