#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Corrupt copies of retained native lifecycle data; never run a guest."""
from __future__ import annotations
import argparse,copy,hashlib,importlib.util,json,re,struct,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]


def load_driver(repository,support):
    spec=importlib.util.spec_from_file_location("lifecycle_driver",ROOT/"tests/test_x86_owner_lifecycle_qemu.py")
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);module.load(repository,support)
    return module


def write(path,value):Path(path).write_text(json.dumps(value,sort_keys=True,indent=2)+"\n")


def copied_machine(driver,original,folder):
    folder.mkdir();machine=copy.deepcopy(original)
    original_dump=machine["snapshot"]["dumps"][0]["file"]["path"]
    dump=folder/"physical-image.bin";dump.write_bytes(driver.read(machine["snapshot"]["dumps"][0]["file"]))
    machine["snapshot"]["dumps"][0]["file"]=driver.identity(dump)
    for name in ("qmp.jsonl","qmp-wire.jsonl","debug.log","hardware.log","qemu.stdout","qemu.stderr"):
        raw=driver.read(machine[name])
        if name in ("qmp.jsonl","qmp-wire.jsonl"):
            raw=raw.replace(original_dump.encode(),str(dump).encode())
        target=folder/name;target.write_bytes(raw);machine[name]=driver.identity(target)
    # Copied records are synthetic reader inputs. The path substitution binds
    # the same dump-command chronology to the copy; it grants no new boot credit.
    write(folder/"copied-machine.json",machine)
    return machine


def patch_word(driver,machine,symbols,address,value):
    row=machine["snapshot"]["dumps"][0]["file"];raw=bytearray(driver.read(row))
    offset=address-symbols["__kernel_start"]
    if not 0<=offset<=len(raw)-8:raise ValueError("Control mutation is outside its retained image")
    struct.pack_into("<Q",raw,offset,value)
    Path(row["path"]).write_bytes(raw);machine["snapshot"]["dumps"][0]["file"]=driver.identity(row["path"])


def flip_byte(driver,machine,symbols,address):
    row=machine["snapshot"]["dumps"][0]["file"];raw=bytearray(driver.read(row))
    offset=address-symbols["__kernel_start"]
    if not 0<=offset<len(raw):raise ValueError("Control mutation is outside its retained image")
    raw[offset]^=1;Path(row["path"]).write_bytes(raw)
    machine["snapshot"]["dumps"][0]["file"]=driver.identity(row["path"])


def replace_return_cpu(driver,machine,entry,value):
    row=machine["hardware.log"];raw=driver.read(row).decode();offset=entry["returned"]["log_offset"]
    end=raw.find("\nTrace ",offset+1)
    if end<0:end=len(raw)
    block=raw[offset:end]
    changed,count=re.subn(r"\bRAX=[0-9a-f]{16}\b","RAX=%016x"%value,block,count=1,flags=re.I)
    driver.require(count==1,"Control could not find actual return RAX")
    Path(row["path"]).write_text(raw[:offset]+changed+raw[end:]);machine["hardware.log"]=driver.identity(row["path"])


def run(driver,report,folder):
    driver.require(not folder.exists(),"Refusing to reuse control output")
    folder.mkdir(parents=True);built=report["build"];symbols=built["binding"]["symbols"]
    parsed=driver.elf(driver.read(built["guest"]));original=report["machines"][0]
    prediction=driver.qmp.strict_json(driver.read(report["references"][0]["output"]))
    original_result=driver.evidence.verify_machine(original,built["binding"],parsed["sections"],prediction)
    driver.require(original_result==report["observations"][0],"Original genuine saved observations differ")
    observations=report["observations"][0]["execution"]["calls"]
    by_ordinal={row["ordinal"]:row for row in observations}
    plans=driver.cases.plans();regions=driver.cases.cases()
    high=next(p for p in plans if p["kind"]=="call" and p["export"]==21 and
        p["label"]=="native-f21" and p["arguments"][1]["value"]==str((1<<32)+2))
    release=next(p for p in plans if p["kind"]=="call" and p["export"]==21 and
        p["arguments"][1]["value"]=="3" and p["arguments"][2]["value"]=="1" and
        p["label"]=="native-f21")
    refusal=next(p for p in plans if p["kind"]=="call" and p["label"]=="duplicate-acquire")
    def record_address(plan,word):return symbols["owner_lifecycle_records"]+(plan["ordinal"]*104+word)*8
    controls=[
        ("full-width-return-copy","Full RAX or native call/return stack relation differs"),
        ("full-width-return-and-trace","Full native RAX differs from independent prediction"),
        ("successful-epoch-poststate","Actual state differs from independent predicted state"),
        ("refusal-registration-write","Actual state differs from independent predicted state"),
        ("outside-core-canary","Complete final region, raw frame or canary differs"),
        ("original-task-frame","Complete original region or raw task frame differs"),
        ("owned-stack-context","Recorded context left the control stack"),
        ("release-if-enabled","Recorded actual IF/DF differs"),
        ("release-timer-unmasked","Local APIC is not masked, unarmed and quiet"),
        ("release-pending-isr","Local APIC ISR or IRR contains an outstanding vector"),
        ("whole-loaded-owner-text","Stopped executable text differs from the linked image"),
        ("entry-text-snapshot","Whole executable text changed or snapshot padding differs"),
        ("missing-native-return","Actual native call/return trace inventory differs"),
    ]
    baseline=copied_machine(driver,original,folder/"copied-positive")
    driver.evidence.verify_machine(baseline,built["binding"],parsed["sections"],prediction)
    results=[]
    for name,message in controls:
        out=folder/name;machine=copied_machine(driver,original,out)
        if name in ("full-width-return-copy","full-width-return-and-trace"):
            patch_word(driver,machine,symbols,record_address(high,38),3)
            if name.endswith("and-trace"):replace_return_cpu(driver,machine,by_ordinal[high["ordinal"]],3)
        elif name=="successful-epoch-poststate":
            patch_word(driver,machine,symbols,record_address(high,34),3)
        elif name=="refusal-registration-write":
            flip_byte(driver,machine,symbols,record_address(refusal,24))
        elif name=="outside-core-canary":
            flip_byte(driver,machine,symbols,symbols["owner_regions"])
        elif name=="original-task-frame":
            flip_byte(driver,machine,symbols,symbols["owner_initial"]+driver.cases.OFFSETS["t0"]-160)
        elif name=="owned-stack-context":
            patch_word(driver,machine,symbols,record_address(release,39),
                symbols["owner_regions"]+driver.cases.OFFSETS["t0"])
        elif name=="release-if-enabled":
            row=machine["snapshot"]["dumps"][0]["file"];raw=driver.read(row)
            addr=record_address(release,40);value=struct.unpack_from("<Q",raw,addr-symbols["__kernel_start"])[0]
            patch_word(driver,machine,symbols,addr,value|0x200)
        elif name=="release-timer-unmasked":
            patch_word(driver,machine,symbols,record_address(release,49),0x51)
        elif name=="release-pending-isr":
            patch_word(driver,machine,symbols,record_address(release,54),1)
        elif name=="whole-loaded-owner-text":
            flip_byte(driver,machine,symbols,built["binding"]["native_text_address"])
        elif name=="entry-text-snapshot":
            flip_byte(driver,machine,symbols,symbols["owner_lifecycle_text_before"])
        elif name=="missing-native-return":
            row=machine["hardware.log"];raw=driver.read(row).decode()
            offset=by_ordinal[release["ordinal"]]["returned"]["log_offset"]
            end=raw.find("\nTrace ",offset+1)
            driver.require(end>=0,"Missing trace block successor for mutation")
            Path(row["path"]).write_text(raw[:offset]+raw[end+1:]);machine["hardware.log"]=driver.identity(row["path"])
        write(out/"copied-machine.json",machine)
        try:driver.evidence.verify_machine(machine,built["binding"],parsed["sections"],prediction)
        except ValueError as error:
            driver.require(message in str(error),"Control failed at unintended boundary: "+name+": "+str(error))
            results.append(dict(name=name,status="REJECTED",reason=str(error),
                copied_machine=driver.identity(out/"copied-machine.json"),
                identity_hashes_recomputed_after_corruption=True,actual_guest_executions=0))
        else:raise ValueError("Mutated evidence was accepted: "+name)
    driver.require(driver.evidence.verify_machine(original,built["binding"],parsed["sections"],prediction)==original_result,
                   "Controls changed original genuine evidence")
    result=dict(schema="heptakernel.owner-lifecycle-saved-controls.v1",status="PASS",
        source=driver.identity(__file__),reader=driver.identity(driver.evidence.__file__),
        original_report_canonical_json_sha256=hashlib.sha256(json.dumps(report,sort_keys=True).encode()).hexdigest(),
        original_positive=True,copied_positive=True,negative_controls=len(results),controls=results,
        original_evidence_unchanged=True,new_guest_executions=0,new_native_executions=0,
        scope="Synthetic mutations of copied genuine observations test the saved evidence reader")
    write(folder/"report.json",result);return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository",type=Path,required=True);parser.add_argument("--support-root",type=Path,required=True)
    parser.add_argument("--report",type=Path,required=True);parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args();driver=load_driver(args.repository.resolve(),args.support_root.resolve())
    report=driver.qmp.strict_json(args.report.read_bytes())
    result=run(driver,report,args.output.resolve())
    print(json.dumps(dict(status=result["status"],controls=result["negative_controls"],
        report=driver.identity(args.output/"report.json"),new_guest_executions=0),sort_keys=True))


if __name__=="__main__":main()

