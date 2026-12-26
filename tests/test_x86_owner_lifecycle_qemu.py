#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build and observe a separate sequential CPL0 owner-lifecycle campaign."""
from __future__ import annotations
import argparse,hashlib,importlib,json,os,re,shutil,socket,struct,subprocess,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions must remain enabled")
ROOT=Path(__file__).resolve().parents[1]
SCHEMA="heptakernel.owner-lifecycle-native.v1"


def require(ok,message):
    if not ok:raise ValueError(message)


def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())


def read(row):
    require(identity(row["path"])==row,"Artifact identity changed: "+row["path"])
    return Path(row["path"]).read_bytes()


def write(path,value):
    Path(path).write_text(json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+"\n")


def load(repository,support_root):
    sys.path[:0]=[str(ROOT/"tools"),str(support_root/"tools"),str(support_root/"tests"),
                  str(repository/"tools"),str(repository/"tests")]
    global cases,owner,elf,original,qmp,trace_support,runtime,evidence
    cases=importlib.import_module("x86_owner_lifecycle_cases")
    owner=importlib.import_module("build_x86_owner_current_frame_v1")
    elf=importlib.import_module("virtio_blk_legacy_support").elf
    original=importlib.import_module("test_x86_owner_current_frame_qemu");original.load(repository)
    qmp=importlib.import_module("runtime103_qmp_binding")
    trace_support=importlib.import_module("x86_owner_current_frame_guest_evidence")
    runtime=importlib.import_module("owner_qemu_runtime")
    evidence=importlib.import_module("x86_owner_lifecycle_evidence")


def source_inputs(repository):
    files=[Path(__file__),ROOT/"tools/x86_owner_lifecycle_cases.py",
        ROOT/"tools/x86_owner_lifecycle_reference.js",
        *(ROOT/"tests/fixtures"/name for name in ("x86_owner_lifecycle_boot.S",
          "x86_owner_lifecycle_observer.c","x86_owner_lifecycle.ld")),
        repository/"tools/spec_x86_owner_registration_lease_v1.js",
        repository/"tools/model_x86_owner_registration_lease_v1.js"]
    files.extend(Path(m.__file__) for m in (owner,original,qmp,trace_support,runtime,evidence))
    files.append(repository/"tests/virtio_blk_legacy_support.py")
    return {str(path.resolve()):identity(path) for path in files}


def execute(command,folder,label):
    process=subprocess.run(command,cwd=folder,capture_output=True,timeout=60)
    out,err=folder/(label+".stdout"),folder/(label+".stderr")
    out.write_bytes(process.stdout);err.write_bytes(process.stderr)
    record=dict(command=command,cwd=str(folder),returncode=process.returncode,stdout=identity(out),stderr=identity(err))
    write(folder/(label+".json"),record)
    require(process.returncode==0 and not process.stdout and not process.stderr,"Observer build failed: "+label)
    return record


def image_binding(guest,image,native):
    parsed,converted=elf(Path(guest).read_bytes()),elf(Path(image).read_bytes())
    require((parsed["kind"],parsed["bits"],converted["kind"],converted["bits"])==(2,64,2,32),"Guest ELF forms differ")
    alloc={name:row for name,row in parsed["sections"].items() if row["size"] and row["flags"]&2}
    other={name:row for name,row in converted["sections"].items() if row["size"] and row["flags"]&2}
    require(set(alloc)==set(other),"ELF32 allocated section inventory differs")
    for name,row in alloc.items():
        require(all(row[key]==other[name][key] for key in ("address","size","flags","type","data")),
                "ELF32 changed allocated bytes")
    syms={name:row["value"] for name,row in parsed["symbols"].items()}
    require(syms=={name:row["value"] for name,row in converted["symbols"].items()},"ELF32 symbol addresses differ")
    text=parsed["sections"][".text"];obj=owner.elf_object(read(native["object"]))
    nt=obj["sections"][".text"]["data"];exports={n:r for n,r in obj["symbols"].items() if r["info"]==18}
    offsets={syms[n]-r["value"] for n,r in exports.items()};require(len(offsets)==1,"Whole owner object export offsets differ")
    address=offsets.pop();offset=address-text["address"]
    require(offset>=0 and text["data"][offset:offset+len(nt)]==nt,"Whole qualified owner object is absent")
    require(len(exports)==12 and len(nt)==94510 and native["object"]["sha256"]==
        "605b390c472448427269ddbadef2db9af6b5eb355357ce02a04cca3816dbc19a","Another owner candidate was selected")
    require(syms["__kernel_start"]==0x100000 and syms["__kernel_end"]<0x1000000 and
        syms["__bss_end"]==syms["__kernel_end"] and
        syms["control_stack_top"]-syms["control_stack"]==65536,"Guest geometry differs")
    require(syms["__text_start"]==text["address"] and
            syms["__text_end"]-syms["__text_start"]==text["size"]<=cases.TEXT_CAPACITY,"Text snapshot capacity differs")
    loads=[r for r in parsed["segments"] if r["type"]==1]
    require(len(loads)==2 and all(r["physical"]==r["address"] for r in loads),"Physical load relation differs")
    def at(addr,size):
        sec=[r for r in alloc.values() if r["type"]!=8 and r["address"]<=addr and addr+size<=r["address"]+r["size"]]
        require(len(sec)==1,"Immutable symbol extent differs")
        return sec[0]["data"][addr-sec[0]["address"]:addr-sec[0]["address"]+size]
    geometry=list(struct.unpack("<10Q",at(syms["owner_lifecycle_geometry"],80)))
    require(geometry==[33056,32,144,176,224,16624,len(cases.cases()),len(cases.plans()),cases.RECORD_WORDS,cases.TEXT_CAPACITY],
            "Actual C layout differs from independently stated geometry")
    regions=(syms["owner_regions"],syms["owner_regions"]+len(cases.cases())*cases.REGION_BYTES)
    require(regions[1]<=syms["__bss_end"] and not(regions[0]<syms["control_stack_top"] and syms["control_stack"]<regions[1]),
            "Control stack overlaps owned fixture regions")
    require(at(syms["owner_lifecycle_indirect_call"],3)==b"\x41\xff\xd3" and
        syms["owner_lifecycle_call_return"]==syms["owner_lifecycle_indirect_call"]+3 and
        at(syms["owner_lifecycle_call_return"],3)==b"\xfa\x5d\xc3","Actual call/return wrapper differs")
    points={n:syms[n] for n in ("hia_owner_lease_initialize","hia_owner_lease_step",
                               "owner_lifecycle_call_return","owner_lifecycle_done","exception_stop")}
    return dict(symbols=syms,sections=[dict(name=n,address=r["address"],bytes=r["size"],type=r["type"],
        flags=r["flags"],sha256=hashlib.sha256(r["data"]).hexdigest()) for n,r in alloc.items()],
        native_object=native["object"],native_text_address=address,native_text_bytes=len(nt),
        native_text_sha256=hashlib.sha256(nt).hexdigest(),native_export_count=len(exports),
        geometry=geometry,points=points,whole_qualified_native_text_bound=True)


def build(repository,native_report,folder,tools):
    native=owner.verify(native_report)
    (folder/"owner_lifecycle_plan.h").write_text(cases.header())
    write(folder/"plan.json",dict(cases=cases.cases(),plans=cases.plans()))
    boot,observer,guest,image=[folder/name for name in ("boot.o","observer.o","guest.elf","guest32.elf")]
    commands=[
        [tools["gcc"]["path"],"-m64","-c","-nostdlib","-fno-pie",str(ROOT/"tests/fixtures/x86_owner_lifecycle_boot.S"),"-o",str(boot)],
        [tools["gcc"]["path"],"-m64","-c","-O1","-ffreestanding","-fno-builtin","-fno-stack-protector",
         "-fno-asynchronous-unwind-tables","-fno-unwind-tables","-fno-pie","-mno-red-zone","-mno-sse",
         "-mno-mmx","-msoft-float","-Wall","-Wextra","-Werror","-I",str(folder),
         str(ROOT/"tests/fixtures/x86_owner_lifecycle_observer.c"),"-o",str(observer)],
        [tools["ld"]["path"],"-nostdlib","-z","noexecstack","-z","max-page-size=0x1000","-T",
         str(ROOT/"tests/fixtures/x86_owner_lifecycle.ld"),"-o",str(guest),str(boot),str(observer),native["object"]["path"]],
        [tools["objcopy"]["path"],"-O","elf32-i386",str(guest),str(image)]]
    records=[execute(cmd,folder,"build-%d"%index) for index,cmd in enumerate(commands)]
    return dict(native_report=identity(native_report),native=native["object"],boot=identity(boot),observer=identity(observer),
        guest=identity(guest),image=identity(image),generated_header=identity(folder/"owner_lifecycle_plan.h"),
        plan=identity(folder/"plan.json"),commands=records,binding=image_binding(guest,image,native),
        new_hia_compiler_executions=0)


def qemu_command(machine,image,qemu,folder,points,fd):
    filters=",".join("0x%x+1"%v for _,v in sorted(points.items()))
    return [qemu,"-machine",machine,"-cpu","qemu64","-smp","1","-m","64M","-accel","tcg",
        "-display","none","-serial","none","-monitor","none","-no-reboot","-nodefaults","-no-user-config",
        "-device","isa-debug-exit,iobase=0xf4,iosize=0x04","-debugcon","file:"+str(folder/"debug.log"),
        "-global","isa-debugcon.iobase=0xe9","-kernel",image,"-chardev","socket,id=qmp,fd="+str(fd),
        "-mon","chardev=qmp,mode=control","-S","-d","int,exec,cpu,nochain","-dfilter",filters,
        "-D",str(folder/"hardware.log")]


def run_machine(machine,built,tools,folder,timeout=45):
    folder.mkdir();symbols=built["binding"]["symbols"];points=built["binding"]["points"]
    parent,child=socket.socketpair();process=monitor=None
    stdout=(folder/"qemu.stdout").open("wb");stderr=(folder/"qemu.stderr").open("wb")
    started=time.monotonic_ns();fd=child.fileno()
    command=qemu_command(machine,built["image"]["path"],tools["qemu"]["path"],folder,points,fd)
    result=dict(machine=machine,command=command,qmp_fd=fd,started_monotonic_ns=started,timeout_seconds=timeout)
    write(folder/"launch.json",result)
    try:
        process=subprocess.Popen(command,stdout=stdout,stderr=stderr,pass_fds=(fd,));child.close()
        monitor=original.QMP(parent,folder/"qmp.jsonl",folder/"qmp-wire.jsonl")
        monitor.command("stop");monitor.command("cont")
        deadline=time.monotonic()+timeout
        while time.monotonic()<deadline:
            require(process.poll() is None,"Lifecycle guest exited unexpectedly")
            debug=(folder/"debug.log").read_bytes() if (folder/"debug.log").exists() else b""
            require(b"F" not in debug,"Lifecycle observer encountered a fault")
            if debug==b"L":break
            require(not debug,"Unexpected lifecycle completion bytes")
            time.sleep(0.01)
        else:raise ValueError("Lifecycle guest did not complete before deadline")
        monitor.command("stop")
        cpu=monitor.human("info registers");status=monitor.command("query-status");pic=monitor.human("info pic")
        require(status["running"] is False and status["status"]=="paused","Guest did not stop")
        snapshot=dict(cpu_text=cpu,pic_text=pic,stopped_monotonic_ns=time.monotonic_ns(),dumps=[])
        snapshot["dumps"].append(monitor.dump(symbols["__kernel_start"],
            symbols["__kernel_end"]-symbols["__kernel_start"],folder/"physical-image.bin","complete-image"))
        result["snapshot"]=snapshot
        monitor.command("quit");result["returncode"]=process.wait(timeout=10)
        require(result["returncode"]==0,"QEMU quit failed")
    finally:
        if process is not None and process.poll() is None:
            process.terminate()
            try:process.wait(timeout=5)
            except subprocess.TimeoutExpired:process.kill();process.wait(timeout=5)
        result["process_returncode"]=process.returncode if process else None
        if monitor is not None:monitor.close()
        else:parent.close()
        child.close();stdout.close();stderr.close();result["finished_monotonic_ns"]=time.monotonic_ns()
        for name in ("qmp.jsonl","qmp-wire.jsonl","debug.log","hardware.log","qemu.stdout","qemu.stderr"):
            if (folder/name).exists():result[name]=identity(folder/name)
        write(folder/"machine.json",result)
    return result


def verify_build(built,repository,tools):
    read(built["native_report"]);native=owner.verify(built["native_report"]["path"])
    require(built["native"]==native["object"] and built["new_hia_compiler_executions"]==0,
            "Build replaced or recompiled the qualified owner object")
    for key in ("native","boot","observer","guest","image","generated_header","plan"):read(built[key])
    require(read(built["generated_header"]).decode()==cases.header() and
        qmp.strict_json(read(built["plan"]))==dict(cases=cases.cases(),plans=cases.plans()),
            "Generated observation plan differs")
    folder=Path(built["guest"]["path"]).parent
    commands=[
        [tools["gcc"]["path"],"-m64","-c","-nostdlib","-fno-pie",str(ROOT/"tests/fixtures/x86_owner_lifecycle_boot.S"),
         "-o",built["boot"]["path"]],
        [tools["gcc"]["path"],"-m64","-c","-O1","-ffreestanding","-fno-builtin","-fno-stack-protector",
         "-fno-asynchronous-unwind-tables","-fno-unwind-tables","-fno-pie","-mno-red-zone","-mno-sse",
         "-mno-mmx","-msoft-float","-Wall","-Wextra","-Werror","-I",str(folder),
         str(ROOT/"tests/fixtures/x86_owner_lifecycle_observer.c"),"-o",built["observer"]["path"]],
        [tools["ld"]["path"],"-nostdlib","-z","noexecstack","-z","max-page-size=0x1000","-T",
         str(ROOT/"tests/fixtures/x86_owner_lifecycle.ld"),"-o",built["guest"]["path"],
         built["boot"]["path"],built["observer"]["path"],native["object"]["path"]],
        [tools["objcopy"]["path"],"-O","elf32-i386",built["guest"]["path"],built["image"]["path"]]]
    require(len(built["commands"])==len(commands),"Build command inventory differs")
    for index,(row,command) in enumerate(zip(built["commands"],commands,strict=True)):
        require(row["command"]==command and row["cwd"]==str(folder) and row["returncode"]==0 and
            not read(row["stdout"]) and not read(row["stderr"]) and
            qmp.strict_json((folder/("build-%d.json"%index)).read_bytes())==row,"Saved build command differs")
    binding=image_binding(built["guest"]["path"],built["image"]["path"],native)
    require(binding==built["binding"],"Recomputed whole-image binding differs")
    return binding


def reference_input(machine,built):
    parsed=elf(read(built["guest"]));state=evidence.physical(machine,built["binding"],parsed["sections"])
    hardware={}
    baseline=state["baseline"]
    for mode in cases.MODE_CODES:
        hardware[mode]=dict(rflags=str((baseline[1]&~0x200)|(0x200 if mode=="if-enabled" else 0)),
            msr=str(baseline[7]&~0x800 if mode=="apic-disabled" else baseline[7]),apic_id="0")
    return dict(cases=cases.cases(),region_base=built["binding"]["symbols"]["owner_regions"],hardware=hardware)


def predict(repository,machine,built,tools,folder):
    supplied=reference_input(machine,built)
    input_path,output_path,error_path=folder/"reference-input.json",folder/"reference-output.json",folder/"reference.stderr"
    write(input_path,supplied)
    command=[tools["node"]["path"],str(ROOT/"tools/x86_owner_lifecycle_reference.js"),str(repository)]
    process=subprocess.run(command,input=input_path.read_bytes(),capture_output=True,timeout=30)
    output_path.write_bytes(process.stdout);error_path.write_bytes(process.stderr)
    result=dict(command=command,returncode=process.returncode,input=identity(input_path),
                output=identity(output_path),stderr=identity(error_path),native_executions=0)
    write(folder/"reference-command.json",result)
    require(process.returncode==0 and not process.stderr,"Independent specification execution failed")
    qmp.strict_json(process.stdout)
    return result


def verify_reference(row,repository,machine,built,tools):
    expected=reference_input(machine,built)
    require(qmp.strict_json(read(row["input"]))==expected and row["returncode"]==0 and
        row["native_executions"]==0 and not read(row["stderr"]),"Retained independent reference inputs differ")
    command=[tools["node"]["path"],str(ROOT/"tools/x86_owner_lifecycle_reference.js"),str(repository)]
    require(row["command"]==command,"Independent reference command differs")
    process=subprocess.run(command,input=read(row["input"]),capture_output=True,timeout=30)
    require(process.returncode==0 and not process.stderr and process.stdout==read(row["output"]),
            "Independent reference recomputation differs")
    return qmp.strict_json(process.stdout)


def machine_binding(machine,built,tools):
    require(set(machine)=={"machine","command","qmp_fd","started_monotonic_ns","timeout_seconds","snapshot",
        "returncode","process_returncode","finished_monotonic_ns","qmp.jsonl","qmp-wire.jsonl","debug.log",
        "hardware.log","qemu.stdout","qemu.stderr"},"Machine envelope inventory differs")
    folder=Path(machine["hardware.log"]["path"]).parent
    require(qmp.strict_json((folder/"machine.json").read_bytes())==machine,"Retained complete machine record differs")
    launch=qmp.strict_json((folder/"launch.json").read_bytes())
    require(set(launch)=={"machine","command","qmp_fd","started_monotonic_ns","timeout_seconds"} and
        all(machine[key]==value for key,value in launch.items()) and type(machine["qmp_fd"]) is int and
        machine["qmp_fd"]>=3,"Actual machine launch differs")
    require(machine["machine"] in ("pc","q35") and machine["returncode"]==machine["process_returncode"]==0 and
        0<machine["timeout_seconds"]<=180 and machine["command"]==qemu_command(machine["machine"],
        built["image"]["path"],tools["qemu"]["path"],folder,built["binding"]["points"],machine["qmp_fd"]),
        "Actual QEMU command or return status differs")
    return folder


def summary(observations):
    require(len(observations)==2 and [v["machine"] for v in observations]==["pc","q35"],"Board inventory differs")
    return dict(status="PASS",machines=["pc","q35"],actual_guest_boots=2,
        fresh_regions_per_machine=71,observer_actions_per_machine=169,native_calls_per_machine=134,
        actual_native_calls=sum(v["sequence"]["actual_native_calls"] for v in observations),
        successful_initializations=sum(v["sequence"]["successful_initializations"] for v in observations),
        successful_acquisitions=sum(v["sequence"]["successful_acquisitions"] for v in observations),
        successful_releases=sum(v["sequence"]["successful_releases"] for v in observations),
        native_refusals=sum(v["sequence"]["native_refusals"] for v in observations),
        actual_task_exit_witness=False,concurrent_or_smp_claim=False,physical_reclamation_claim=False,
        whole_qualified_object_used=True,full_width_returns_and_complete_regions_checked=True,
        default_runtime_promoted=False,full_linux_rewrite_status="HOLD",
        scope="Sequential CPL0 control-stack lifecycle with managed task stacks never entered")


def verify(value,*,reverify_runtime=True):
    report=qmp.strict_json(Path(value).read_bytes()) if isinstance(value,(str,Path)) else value
    require(report["schema"]==SCHEMA and report["status"]=="PASS","Expected completed lifecycle native report")
    repository=Path(report["repository"]).resolve()
    require(report["sources"]==source_inputs(repository),"Lifecycle evidence source identities changed")
    require(set(report["source_snapshots"])==set(report["sources"]),"Retained source inventory differs")
    for name,row in report["source_snapshots"].items():
        require(read(row)==read(report["sources"][name]),"Retained source snapshot differs")
    for row in report["tools"].values():read(row)
    read(report["qemu_qualification"])
    qualified=runtime.verify(report["qemu_qualification"]["path"]) if reverify_runtime else qmp.strict_json(read(report["qemu_qualification"]))
    require(report["tools"]["qemu"]==qualified["wrapper"] and report["tools"]["qemu_binary"]==qualified["binary"],
            "Another QEMU runtime was selected")
    built=report["build"];verify_build(built,repository,report["tools"])
    parsed=elf(read(built["guest"]));observations=[]
    require(len(report["machines"])==len(report["references"])==len(report["observations"])==2,"Campaign inventory differs")
    for machine,reference in zip(report["machines"],report["references"],strict=True):
        machine_binding(machine,built,report["tools"])
        prediction=verify_reference(reference,repository,machine,built,report["tools"])
        observations.append(evidence.verify_machine(machine,built["binding"],parsed["sections"],prediction))
    require(observations==report["observations"] and summary(observations)==report["summary"],
            "Recomputed native observations or scope differs")
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository",type=Path,required=True)
    parser.add_argument("--support-root",type=Path,required=True)
    parser.add_argument("--native-report",type=Path)
    parser.add_argument("--qemu-report",type=Path)
    parser.add_argument("--output",type=Path)
    parser.add_argument("--verify",type=Path)
    args=parser.parse_args();repository=args.repository.resolve();support=args.support_root.resolve()
    load(repository,support)
    if args.verify:
        report=verify(args.verify)
        print(json.dumps(dict(status="VERIFIED",report=identity(args.verify),summary=report["summary"],
            new_guest_executions=0,new_native_executions=0),sort_keys=True));return
    require(all((args.native_report,args.qemu_report,args.output)),"Build requires native, QEMU and output paths")
    folder=args.output.resolve();require(not folder.exists(),"Refusing to reuse an output directory");folder.mkdir(parents=True)
    report=dict(schema=SCHEMA,status="BUILDING",repository=str(repository),support_root=str(support),
        sources=source_inputs(repository),qemu_qualification=identity(args.qemu_report))
    source_folder=folder/"sources";source_folder.mkdir();report["source_snapshots"]={}
    for index,(name,row) in enumerate(sorted(report["sources"].items())):
        target=source_folder/("%02d-"%index+Path(name).name);target.write_bytes(read(row))
        report["source_snapshots"][name]=identity(target)
    report_path=folder/"report.json"
    try:
        qualified=runtime.verify(args.qemu_report)
        tools={name:identity(sys.executable if name=="python" else shutil.which(name))
               for name in ("gcc","ld","objcopy","node","python")}
        tools.update(qemu=qualified["wrapper"],qemu_binary=qualified["binary"]);report["tools"]=tools
        write(report_path,report)
        build_folder=folder/"build";build_folder.mkdir()
        report["build"]=build(repository,args.native_report.resolve(),build_folder,tools)
        report.update(status="RUNNING",machines=[],references=[],observations=[]);write(report_path,report)
        for board in ("pc","q35"):
            machine=run_machine(board,report["build"],tools,folder/board);report["machines"].append(machine)
            write(report_path,report)
            reference=predict(repository,machine,report["build"],tools,folder/board);report["references"].append(reference)
            prediction=qmp.strict_json(read(reference["output"]));parsed=elf(read(report["build"]["guest"]))
            report["observations"].append(evidence.verify_machine(machine,report["build"]["binding"],parsed["sections"],prediction))
            write(report_path,report)
        report["summary"]=summary(report["observations"]);report["status"]="PASS";write(report_path,report)
        verify(report,reverify_runtime=False)
        print(json.dumps(dict(status="PASS",report=identity(report_path),summary=report["summary"]),sort_keys=True))
    except BaseException as error:
        report.update(status="FAIL",error=type(error).__name__+": "+str(error))
        write(report_path,report);raise


if __name__=="__main__":main()


