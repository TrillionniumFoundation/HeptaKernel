#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native component campaign for the HIA fault-control capture helper.

The guest observer calls unchanged HIA code at CPL0 on a 16 KiB stack. The
campaign excludes architectural exception entry and default-runtime selection.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
HERE = Path(__file__).resolve().parent
SYMBOL = "native_disk_init_fault_controls"

def digest(data):
    return hashlib.sha256(data).hexdigest()

def run(out, label, argv, *, data=None, env=None, expected=0, timeout=60):
    argv = list(map(str, argv))
    p = subprocess.run(argv, input=data, capture_output=True, cwd=out,
                       env=env, timeout=timeout)
    (out/(label+".stdout")).write_bytes(p.stdout)
    (out/(label+".stderr")).write_bytes(p.stderr)
    (out/(label+".command.json")).write_text(json.dumps({
        "argv":argv,"returncode":p.returncode,"expected_returncode":expected,
        "empty_path":env=={"PATH":""}},indent=2)+"\n")
    if p.returncode != expected:
        raise RuntimeError(f"{label}: exit {p.returncode}, expected {expected}; see retained logs")
    return p

def text_bytes(out, obj, label):
    raw=out/(label+".text")
    run(out,label+"-text",["objcopy","-O","binary","--only-section=.text",obj,raw])
    return raw.read_bytes()

def alias(out, raw, label):
    obj=out/(label+".o")
    run(out,label+"-alias",["objcopy","--redefine-sym","f0="+SYMBOL,raw,obj])
    if run(out,label+"-undefined",["nm","-u",obj]).stdout.strip():
        raise RuntimeError("helper has undefined imports")
    symbols=run(out,label+"-symbols",["nm","-g","--defined-only",obj]).stdout
    if len(symbols.splitlines())!=1 or symbols.split()[-1].decode()!=SYMBOL:
        raise RuntimeError("wrong native alias")
    return obj

def build_guest(out, boot, helper, linker, label):
    arch=out/"capture-observer.o"
    if not arch.exists():
        run(out,"observer-assemble",["cc","-m64","-ffreestanding","-fno-pie","-c",boot,"-o",arch])
    elf,image=out/(label+".elf"),out/(label+".elf32")
    run(out,label+"-link",["ld","-m","elf_x86_64","-z","noexecstack","-T",linker,"-o",elf,arch,helper])
    run(out,label+"-multiboot",["objcopy","-O","elf32-i386",elf,image])
    if text_bytes(out,elf,label+"-64")!=text_bytes(out,image,label+"-32"):
        raise RuntimeError("ELF32 conversion changed loaded text")
    return image

def guest(out,qemu,image,machine,label,negative=False):
    debug=out/(label+".debug")
    argv=[qemu,"-machine",machine+",accel=tcg","-cpu","qemu64","-m","64M",
          "-smp","1","-nodefaults","-display","none","-serial","none",
          "-monitor","none","-no-reboot","-kernel",image,
          "-device","isa-debug-exit,iobase=0xf4,iosize=0x04",
          "-chardev","file,id=debug,path="+str(debug),
          "-device","isa-debugcon,iobase=0xe9,chardev=debug"]
    run(out,label,argv,expected=35 if negative else 33,timeout=30)
    expected=b"HKFAULT:FAIL\n" if negative else b"HKFAULT:PASS calls=66\n"
    if debug.read_bytes()!=expected:
        raise RuntimeError("exact guest observation mismatch: "+label)
    return {"machine":machine,"negative_control":negative,
            "native_capture_calls":0 if negative else 66,
            "image_sha256":digest(image.read_bytes()),
            "debug_sha256":digest(expected)}

def verify_saved(out):
    out=Path(out).resolve()
    r=json.loads((out/"report.json").read_text())
    if r.get("schema")!="heptakernel.fault-controls-native.v1" or r.get("status")!="PASS":
        raise RuntimeError("saved campaign did not pass")
    actual={str(p.relative_to(out)) for p in out.rglob("*")
            if p.is_file() and p!=out/"report.json"}
    if set(r["artifacts"])!=actual:
        raise RuntimeError("saved artifact inventory differs")
    for name,info in r["artifacts"].items():
        relative=Path(name)
        if relative.is_absolute() or ".." in relative.parts or str(relative)!=name:
            raise RuntimeError("artifact path leaves campaign")
        data=(out/name).read_bytes()
        if set(info)!={"bytes","sha256"} or len(data)!=info["bytes"] or digest(data)!=info["sha256"]:
            raise RuntimeError("saved artifact changed: "+name)
    if r["counts"]!={"host_refusal_calls":126,"guest_capture_calls":132,
                     "positive_native_calls":258,"positive_guest_boots":2,
                     "negative_guest_boots":2}:
        raise RuntimeError("saved domain differs")
    required={"fault-controls-1.o","fault-controls-2.o","fault-controls.o",
        "compile-1.stdout","compile-2.stdout","helper.text","original.text",
        "host-refusals.stdout","host-success-control.stderr",
        "inputs/src/disk_init_fault_controls.hepta",
        "inputs/tests/fixtures/disk_init_fault_controls_v1_cases.json"}
    required.update(label+suffix for label in ("capture-pc","capture-q35",
        "missing-store-pc","missing-store-q35")
        for suffix in (".debug",".command.json",".stdout",".stderr"))
    if not required<=actual:raise RuntimeError("saved required evidence is missing")
    raw=(out/"fault-controls-1.o").read_bytes()
    if any((out/name).read_bytes()!=raw for name in
           ("fault-controls-2.o","compile-1.stdout","compile-2.stdout")):
        raise RuntimeError("saved native compilations differ")
    if (r["object_reproducible"] is not True or digest(raw)!=r["raw_object_sha256"] or
        digest((out/"fault-controls.o").read_bytes())!=r["aliased_object_sha256"] or
        digest((out/"inputs/src/disk_init_fault_controls.hepta").read_bytes())!=r["source_sha256"] or
        r["real_alias"]!={"f0":SYMBOL} or
        (out/"helper.text").read_bytes()!=(out/"original.text").read_bytes()):
        raise RuntimeError("saved source/object binding differs")
    for n in (1,2):
        command=json.loads((out/f"compile-{n}.command.json").read_text())
        if (command["returncode"]!=0 or command["expected_returncode"]!=0 or
            command["empty_path"] is not True or (out/f"compile-{n}.stderr").read_bytes()):
            raise RuntimeError("saved compiler result differs")
    fixture=json.loads((out/"inputs/tests/fixtures/disk_init_fault_controls_v1_cases.json").read_text())
    rejected={}
    for row in fixture["cases"]:
        cap,low,top=values=tuple(map(int,row["input"]["arguments"]))
        admitted=(all(0<=v<(1<<64) for v in values) and not ((cap|low|top)&15)
                  and low>0 and top<=(1<<30) and top-low==16384 and cap==top-208)
        if not admitted:
            if row["id"] in rejected:raise RuntimeError("duplicate refusal fixture")
            rejected[row["id"]]=list(map(str,values))
    host=json.loads((out/"host-refusals.stdout").read_text())
    seen=set()
    for row in host["observations"]:
        if (row["id"] in seen or rejected.get(row["id"])!=row["arguments"] or
            row["return_u64"]!=str((1<<64)-22)):
            raise RuntimeError("saved refusal observation differs")
        seen.add(row["id"])
    if (seen!=set(rejected) or len(seen)!=125 or host["native_calls"]!=126 or
        host["status"]!="PASS" or host["mapped_buffer_unchanged"] is not True or
        host["mapped_refusal_return"]!=str((1<<64)-22)):
        raise RuntimeError("saved refusal matrix differs")
    for negative,rows,prefix,image in ((False,r["guests"],"capture","capture.elf32"),
        (True,r["guest_controls"],"missing-store","missing-store.elf32")):
        if len(rows)!=2 or {row["machine"] for row in rows}!={"pc","q35"}:
            raise RuntimeError("saved machine matrix differs")
        for row in rows:
            label=prefix+"-"+row["machine"]
            expected=b"HKFAULT:FAIL\n" if negative else b"HKFAULT:PASS calls=66\n"
            command=json.loads((out/(label+".command.json")).read_text());argv=command["argv"]
            code=35 if negative else 33
            if (command["returncode"]!=code or command["expected_returncode"]!=code or
                argv.count("-kernel")!=1 or argv.count("-machine")!=1 or
                Path(argv[argv.index("-kernel")+1]).name!=image or
                argv[argv.index("-machine")+1]!=row["machine"]+",accel=tcg" or
                row["negative_control"] is not negative or
                row["native_capture_calls"]!=(0 if negative else 66) or
                (out/(label+".debug")).read_bytes()!=expected or
                row["debug_sha256"]!=digest(expected) or
                row["image_sha256"]!=digest((out/image).read_bytes())):
                raise RuntimeError("saved guest/image observation differs")
    control=json.loads((out/"host-success-control.command.json").read_text())
    if (control["returncode"]!=1 or control["expected_returncode"]!=1 or
        b"wrong numeric refusal:" not in (out/"host-success-control.stderr").read_bytes() or
        r["host_success_control_detected"] is not True):
        raise RuntimeError("saved host control differs")
    return {"status":"PASS","saved_artifacts":len(r["artifacts"]),
            "native_execution_performed":False,"semantic_readback":True}

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root",type=Path,default=ROOT)
    ap.add_argument("--compiler-dir",type=Path)
    ap.add_argument("--output",type=Path,required=True)
    ap.add_argument("--qemu",default="qemu-system-x86_64")
    ap.add_argument("--verify-saved",action="store_true")
    args=ap.parse_args();root,out=args.root.resolve(),args.output.resolve()
    if args.verify_saved:
        print(json.dumps(verify_saved(out),sort_keys=True));return 0
    if args.compiler_dir is None:ap.error("--compiler-dir required")
    out.mkdir(parents=True,exist_ok=False)
    spec=importlib.util.spec_from_file_location("fault_controls_bootstrap",root/"tools/bootstrap_hia_kernel.py")
    bootstrap=importlib.util.module_from_spec(spec);spec.loader.exec_module(bootstrap)
    compiler_dir=args.compiler_dir.resolve()
    qualification=bootstrap.validate_compiler(compiler_dir)
    files={name:root/name for name in [
        "src/disk_init_fault_controls.hepta","compatibility/hia-kernel-toolchain-lock.json",
        "tools/bootstrap_hia_kernel.py","tests/fixtures/disk_init_fault_controls_v1_cases.json",
        "arch/x86_64/linker.ld"]}
    files.update({name:HERE/name.removeprefix("tests/") for name in [
        "tests/disk_init_fault_controls_native.py","tests/fixtures/fault_controls_capture_boot.S",
        "tests/fixtures/fault_controls_refusal_observer.py"]})
    sources={name:path.read_bytes() for name,path in files.items()}
    for name,data in sources.items():
        dest=out/"inputs"/name;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(data)
    source=sources["src/disk_init_fault_controls.hepta"]
    compiler=compiler_dir/"compiler-rebuilt-2";objects=[]
    for index in (1,2):
        p=run(out,f"compile-{index}",[compiler],data=source,env={"PATH":""})
        if p.stderr:raise RuntimeError("compiler wrote diagnostics")
        obj=out/f"fault-controls-{index}.o";obj.write_bytes(p.stdout);objects.append(obj)
    if objects[0].read_bytes()!=objects[1].read_bytes():raise RuntimeError("compilations differ")
    helper=alias(out,objects[0],"fault-controls")
    machine=text_bytes(out,helper,"helper")
    if machine!=text_bytes(out,objects[0],"original"):raise RuntimeError("alias changed code")
    run(out,"helper-disassembly",["objdump","-drwC",helper])
    run(out,"helper-elf",["readelf","-hSWrs",helper])
    reads=("0f20e0","0f20c0","0f20d8","0f20d0")
    positions=[machine.find(bytes.fromhex(op)) for op in reads]
    if (any(machine.count(bytes.fromhex(op))!=1 for op in reads)
            or positions!=sorted(positions) or machine.count(bytes.fromhex("8902"))!=8):
        raise RuntimeError("native CR/store lowering differs")
    lib=out/"fault-controls.so"
    run(out,"host-link",["ld","-shared","-z","noexecstack","-o",lib,helper])
    fixture=out/"inputs/tests/fixtures/disk_init_fault_controls_v1_cases.json"
    observer=out/"inputs/tests/fixtures/fault_controls_refusal_observer.py"
    p=run(out,"host-refusals",[sys.executable,"-I","-B",observer,lib,fixture])
    host=json.loads(p.stdout)
    if host.get("status")!="PASS" or host["native_calls"]!=126:raise RuntimeError("wrong host domain")
    stub=(b"hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\n"
          b"exports(f0)\nfn f0(v0:u64,v1:u64,v2:u64) -> (u64) effects() entry(b0)\n"
          b"block b0(v0:u64,v1:u64,v2:u64)\n  v3:u64 = const() {\"value\":0}\n"
          b"  ret(v3)\nend\n")
    (out/"always-success.hepta").write_bytes(stub)
    raw=out/"always-success-raw.o"
    raw.write_bytes(run(out,"compile-success-control",[compiler],data=stub,env={"PATH":""}).stdout)
    stub_obj=alias(out,raw,"always-success");stub_lib=out/"always-success.so"
    run(out,"host-control-link",["ld","-shared","-z","noexecstack","-o",stub_lib,stub_obj])
    p=run(out,"host-success-control",[sys.executable,"-I","-B",observer,stub_lib,fixture],expected=1)
    if b"wrong numeric refusal:" not in p.stderr:raise RuntimeError("unrelated host control failure")
    linker=out/"inputs/arch/x86_64/linker.ld"
    boot=out/"inputs/tests/fixtures/fault_controls_capture_boot.S"
    image=build_guest(out,boot,helper,linker,"capture")
    guests=[guest(out,args.qemu,image,m,"capture-"+m) for m in ("pc","q35")]
    omitted=machine.replace(bytes.fromhex("8902"),b"\x90\x90",1)
    if omitted==machine:raise RuntimeError("missing-store control unchanged")
    (out/"missing-store.text").write_bytes(omitted);bad=out/"missing-store.o"
    run(out,"missing-store-object",["objcopy","--update-section",
        ".text="+str(out/"missing-store.text"),helper,bad])
    if text_bytes(out,bad,"missing-store-readback")!=omitted:raise RuntimeError("mutation lost")
    bad_image=build_guest(out,boot,bad,linker,"missing-store")
    controls=[guest(out,args.qemu,bad_image,m,"missing-store-"+m,True) for m in ("pc","q35")]
    if bootstrap.validate_compiler(compiler_dir)!=qualification:raise RuntimeError("compiler changed")
    if any(p.read_bytes()!=sources[n] for n,p in files.items()):raise RuntimeError("source changed")
    artifacts={}
    for p in sorted(out.rglob("*")):
        if p.is_file():
            data=p.read_bytes();artifacts[str(p.relative_to(out))]={"bytes":len(data),"sha256":digest(data)}
    report={"schema":"heptakernel.fault-controls-native.v1","status":"PASS",
        "scope":"isolated HIA helper; no architectural exception or default-runtime qualification",
        "compiler_qualification":qualification,"source_sha256":digest(source),
        "raw_object_sha256":digest(objects[0].read_bytes()),
        "aliased_object_sha256":digest(helper.read_bytes()),"object_reproducible":True,
        "real_alias":{"f0":SYMBOL},"native_control_read_order":["cr4","cr0","cr3","cr2"],
        "native_control_read_offsets":positions,"native_dword_stores":8,
        "guests":guests,"guest_controls":controls,"host_success_control_detected":True,
        "counts":{"host_refusal_calls":126,"guest_capture_calls":132,"positive_native_calls":258,
                  "positive_guest_boots":2,"negative_guest_boots":2},"artifacts":artifacts}
    (out/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print(json.dumps({"status":"PASS","counts":report["counts"],
        "aliased_object_sha256":report["aliased_object_sha256"],
        "saved_readback":verify_saved(out)},sort_keys=True))
    return 0

if __name__=="__main__":
    raise SystemExit(main())
