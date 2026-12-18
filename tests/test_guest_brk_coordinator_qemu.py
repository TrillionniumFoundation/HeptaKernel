#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute four real physical HIA brk histories and reread complete evidence."""
from __future__ import annotations
import argparse,gzip,json,os,struct,subprocess,sys,time,traceback
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("brk guest qualification requires assertions")
sys.path.insert(0,str(Path(__file__).resolve().parent))
import disk_init_brk_coordinator_guest_support as support
SCHEMA="heptakernel.brk-coordinator-physical-guests.v1"
QEMU_WRAPPER_SHA256="ba9d5121c0ad3c35f9f19bbdf9af34c22cc12c69a97d1c7192c8c8ce1deeaea6"
QEMU_BINARY_SHA256="d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067"
identity,save,sha=support.identity,support.save,support.sha

def artifact_manifest(output):
    return {str(p.relative_to(output)):identity(p) for p in sorted(output.rglob("*"))
        if p.is_file() and p!=output/"report.json"}

def sources(native,reference):return {str(p):identity(p) for p in support.source_paths(native,reference)}

def freeze(output,rows):
    result={}
    for i,(name,row) in enumerate(sorted(rows.items())):
        path=output/"source-inputs"/(str(i).zfill(4)+"-"+Path(name).name)
        path.parent.mkdir(exist_ok=True);raw=Path(name).read_bytes()
        assert len(raw)==row["bytes"] and sha(raw)==row["sha256"]
        path.write_bytes(raw);result[name]=identity(path)
    return result

def qemu_identity(qemu):
    path=Path(qemu).resolve();launcher=identity(path)
    if launcher["sha256"]==QEMU_BINARY_SHA256:
        binary=path
    else:
        assert launcher["sha256"]==QEMU_WRAPPER_SHA256
        binary=path.parent/"usr/bin/qemu-system-x86_64"
    built=identity(binary)
    assert built["sha256"]==QEMU_BINARY_SHA256
    return dict(launcher=launcher,binary=built)

def arguments(qemu,board,image,trace):
    assert board in ("pc","q35")
    return [str(qemu),"-machine",board+",accel=tcg","-cpu","max","-m","128M","-smp","1",
        "-nodefaults","-display","none","-serial","none","-monitor","none","-no-reboot",
        "-kernel",str(image),"-device","isa-debug-exit,iobase=0xf4,iosize=0x04",
        "-debugcon","file:"+str(trace),"-global","isa-debugcon.iobase=0xe9"]

def rejected_controls(native,reference,program,raw):
    """Saved-trace reader controls; these are not extra guest executions."""
    records=support.parse_records(raw)
    growth=next(i for i,r in enumerate(records) if r["header"][2]==2 and r["header"][5]==support.HEAP+1)
    pf=next(i for i,r in enumerate(records) if r["header"][2]==3)
    owner=records[growth]["owner"];frame=support.u64(owner,8768)
    pool_at=growth*support.RECORD_BYTES+128+support.OWNER_BYTES+support.PAGING_BYTES+frame-support.POOL_BASE
    cases=[("missing-real-retired-page-fault",raw[:pf*support.RECORD_BYTES]+raw[(pf+1)*support.RECORD_BYTES:],dict(drop_record=pf))]
    for name,at in (("changed-cleared-physical-byte",pool_at),
        ("changed-heap-PTE",growth*support.RECORD_BYTES+128+support.OWNER_BYTES+20480+64),
        ("changed-official-heap-owner",growth*support.RECORD_BYTES+128+8768)):
        mutation=bytearray(raw);before=mutation[at];value=before^1;mutation[at]=value
        cases.append((name,bytes(mutation),dict(offset=at,old=before,new=value)))
    result=[]
    for name,mutated,change in cases:
        try:support.observe_bytes(native,reference,program,mutated)
        except (AssertionError,ValueError,KeyError,IndexError,struct.error) as error:
            result.append(dict(name=name,status="REJECTED",change=change,input_sha256=sha(mutated),error=repr(error)))
        else:raise AssertionError(("saved trace mutation accepted",name))
    assert len(result)==4
    return result

def verify_saved(path):
    path=Path(path).resolve();before=identity(path);report=json.loads(path.read_bytes())
    output=path.parent
    assert report["schema"]==SCHEMA and report["status"]=="PASS" and Path(report["output"])==output
    assert identity(report["native_report"]["path"])==report["native_report"]
    native,reference,built=support.load(report["native_report"]["path"])
    expected_sources=sources(native,reference)
    assert report["source_inputs"]==expected_sources
    assert set(report["source_snapshots"])==set(expected_sources)
    for i,(name,row) in enumerate(sorted(expected_sources.items())):
        expected_path=output/"source-inputs"/(str(i).zfill(4)+"-"+Path(name).name)
        assert report["source_snapshots"][name]==identity(expected_path)
        assert expected_path.read_bytes()==Path(name).read_bytes()
    qemu=Path(report["qemu"]["launcher"]["path"])
    assert report["qemu"]==qemu_identity(qemu)
    version=report["version_command"]
    assert version["argv"]==[str(qemu),"--version"] and version["returncode"]==0
    assert version["stdout"]==identity(output/"qemu-version.stdout") and version["stderr"]==identity(output/"qemu-version.stderr")
    assert (output/"qemu-version.stderr").read_bytes()==b"" and b"QEMU emulator version" in (output/"qemu-version.stdout").read_bytes()
    assert version["started_ns"]<=version["ended_ns"]
    assert set(report["programs"])==set(support.plans())
    programs={}
    for variant,row in report["programs"].items():
        saved=output/"programs"/variant/"build-report.json"
        assert row==identity(saved)
        program=json.loads(saved.read_bytes())
        assert Path(program["output"])==saved.parent and program["variant"]==variant
        programs[variant]=support.bind_program(native,reference,built,program)
    assert [(g["variant"],g["board"]) for g in report["guests"]]==[(v,b) for v in support.plans() for b in ("pc","q35")]
    counts=dict(guest_boots=0,real_ring3_syscalls=0,real_page_faults=0,physical_transactions=0,zeroed_pages=0,released_pages=0)
    last=version["ended_ns"]
    for guest in report["guests"]:
        variant,board=guest["variant"],guest["board"];directory=output/"guests"/(variant+"-"+board)
        assert guest["native_report"]==report["native_report"] and guest["program"]==report["programs"][variant]
        command=guest["command"]
        assert command==json.loads((directory/"command.json").read_bytes())
        assert command["argv"]==arguments(qemu,board,Path(programs[variant]["output"])/"guest32.elf",directory/"debugcon.bin")
        assert command["returncode"]==33 and last<=command["started_ns"]<=command["ended_ns"]
        last=command["ended_ns"]
        for key in ("stdout","stderr"):
            assert command[key]==identity(directory/("qemu."+key))
            assert (directory/("qemu."+key)).read_bytes()==b""
        assert guest["trace"]==identity(directory/"debugcon.bin")
        assert guest["trace_gzip"]==identity(directory/"debugcon.bin.gz")
        raw=(directory/"debugcon.bin").read_bytes()
        assert gzip.decompress((directory/"debugcon.bin.gz").read_bytes())==raw
        observed=support.observe_bytes(native,reference,programs[variant],raw)
        assert guest["observation"]==identity(directory/"observation.json")
        assert json.loads((directory/"observation.json").read_bytes())==observed
        assert guest["saved_trace_controls"]==identity(directory/"saved-trace-controls.json")
        assert json.loads((directory/"saved-trace-controls.json").read_bytes())==rejected_controls(native,reference,programs[variant],raw)
        counts["guest_boots"]+=1
        for name in counts:
            if name!="guest_boots":counts[name]+=observed[name]
    assert report["counts"]==counts==dict(guest_boots=4,real_ring3_syscalls=94,real_page_faults=8,
        physical_transactions=28,zeroed_pages=20,released_pages=16)
    assert report["scope"]==dict(physical_component_qualified=True,actual_ring3_HIA_execution=True,
        ordinary_native_objects=8,original_provider_objects_unchanged=True,host_privileged_calls=0,
        default_syscall_12_route=False,full_default_runtime_stack_proved=False,all_anonymous_consumers_v2=False,
        usercopy_v2=False,linux_brk_reference_executions=0,full_linux_acceptance="HOLD")
    assert report["artifacts"]==artifact_manifest(output)
    assert identity(path)==before and sources(native,reference)==expected_sources
    return report

def run(output,native_report,qemu):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status="RUNNING",output=str(output),started_ns=time.time_ns(),guests=[],programs={})
    try:
        native_report=Path(native_report).resolve();report["native_report"]=identity(native_report)
        native,reference,built=support.load(native_report)
        report["source_inputs"]=sources(native,reference);report["source_snapshots"]=freeze(output,report["source_inputs"])
        qemu=Path(qemu).resolve();report["qemu"]=qemu_identity(qemu)
        started=time.time_ns()
        with (output/"qemu-version.stdout").open("wb") as out,(output/"qemu-version.stderr").open("wb") as err:
            result=subprocess.run([str(qemu),"--version"],stdout=out,stderr=err,timeout=30)
        report["version_command"]=dict(argv=[str(qemu),"--version"],returncode=result.returncode,
            started_ns=started,ended_ns=time.time_ns(),stdout=identity(output/"qemu-version.stdout"),stderr=identity(output/"qemu-version.stderr"))
        assert result.returncode==0 and (output/"qemu-version.stderr").read_bytes()==b""
        for variant in support.plans():
            program=support.build(output/"programs"/variant,native,reference,built,variant)
            report["programs"][variant]=identity(Path(program["output"])/"build-report.json")
            for board in ("pc","q35"):
                directory=output/"guests"/(variant+"-"+board);directory.mkdir(parents=True,exist_ok=False)
                trace=directory/"debugcon.bin";argv=arguments(qemu,board,Path(program["output"])/"guest32.elf",trace)
                command=dict(argv=argv,started_ns=time.time_ns(),returncode=None)
                guest=dict(variant=variant,board=board,native_report=report["native_report"],program=report["programs"][variant],command=command)
                report["guests"].append(guest);save(output/"report.json",report)
                try:
                    with (directory/"qemu.stdout").open("wb") as out,(directory/"qemu.stderr").open("wb") as err:
                        result=subprocess.run(argv,stdout=out,stderr=err,timeout=180)
                    command["returncode"]=result.returncode
                finally:
                    command.update(ended_ns=time.time_ns(),stdout=identity(directory/"qemu.stdout"),stderr=identity(directory/"qemu.stderr"))
                    save(directory/"command.json",command)
                    if trace.is_file():
                        guest["trace"]=identity(trace);(directory/"debugcon.bin.gz").write_bytes(gzip.compress(trace.read_bytes(),mtime=0))
                        guest["trace_gzip"]=identity(directory/"debugcon.bin.gz")
                assert command["returncode"]==33,(variant,board,command["returncode"])
                assert (directory/"qemu.stdout").read_bytes()==(directory/"qemu.stderr").read_bytes()==b""
                observed=support.observe(native,reference,program,trace)
                save(directory/"observation.json",observed);guest["observation"]=identity(directory/"observation.json")
                controls=rejected_controls(native,reference,program,trace.read_bytes())
                save(directory/"saved-trace-controls.json",controls)
                guest["saved_trace_controls"]=identity(directory/"saved-trace-controls.json")
                print(json.dumps(dict(variant=variant,board=board,status="PASS",ring3_syscalls=observed["real_ring3_syscalls"],
                    physical_transactions=observed["physical_transactions"],real_page_faults=observed["real_page_faults"])),flush=True)
        report.update(status="PASS",counts=dict(guest_boots=4,real_ring3_syscalls=94,real_page_faults=8,
            physical_transactions=28,zeroed_pages=20,released_pages=16),
            scope=dict(physical_component_qualified=True,actual_ring3_HIA_execution=True,
                ordinary_native_objects=8,original_provider_objects_unchanged=True,host_privileged_calls=0,
                default_syscall_12_route=False,full_default_runtime_stack_proved=False,all_anonymous_consumers_v2=False,
                usercopy_v2=False,linux_brk_reference_executions=0,full_linux_acceptance="HOLD"))
        assert sources(native,reference)==report["source_inputs"] and identity(native_report)==report["native_report"]
        report["artifacts"]=artifact_manifest(output);save(output/"report.json",report)
        verify_saved(output/"report.json")
    except BaseException as error:
        report.update(status="FAIL",error=repr(error),traceback=traceback.format_exc());raise
    finally:
        report["ended_ns"]=time.time_ns();report["artifacts"]=artifact_manifest(output);save(output/"report.json",report)
    return report

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-report",type=Path);parser.add_argument("--qemu",type=Path)
    parser.add_argument("--output",type=Path);parser.add_argument("--verify-saved",type=Path)
    args=parser.parse_args()
    if args.verify_saved:report=verify_saved(args.verify_saved)
    else:
        assert args.native_report and args.qemu and args.output
        report=run(args.output,args.native_report,args.qemu)
    print(json.dumps(dict(status=report["status"],counts=report["counts"],default_syscall_12_route=False,
        full_linux_acceptance="HOLD"),sort_keys=True))
if __name__=="__main__":main()
