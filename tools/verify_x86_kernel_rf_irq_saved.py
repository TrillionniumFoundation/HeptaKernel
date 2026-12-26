#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Revalidate saved complete kernel-RF observations without executing a guest."""
from __future__ import annotations
import argparse,hashlib,importlib,json,struct,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions must remain enabled")


def require(ok,message):
    if not ok:raise ValueError(message)


def sha(raw):return hashlib.sha256(raw).hexdigest()


def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))


def read_json(path):
    def pairs(items):
        result={}
        for key,value in items:
            require(key not in result,"Repeated JSON field: "+key);result[key]=value
        return result
    return json.loads(Path(path).read_bytes(),object_pairs_hook=pairs)


def same(a,b):return json.dumps(a,sort_keys=True)==json.dumps(b,sort_keys=True)


def verify(report_path,compiler_dir,root,qemu):
    report_path,compiler_dir,root,qemu=[Path(p).resolve() for p in (report_path,compiler_dir,root,qemu)]
    sys.path[:0]=[str(root/"tests"),str(root),str(root/"tools")]
    original=importlib.import_module("test_x86_kernel_rf_irq")
    builder=importlib.import_module("build_x86_owner_current_frame_v1")
    require(original.ROOT.resolve()==root,"Original RF observer loaded another repository")
    report=read_json(report_path);folder=report_path.parent
    require(report["schema"]=="heptakernel.kernel-rf-contract.v1" and report["status"]=="PASS" and
            report["subset"] is False,"Expected complete successful RF contract campaign")
    require(report["synthetic_hardware_frames"] is True and
        report["external_irq_delivery_proved_by_this_campaign"] is False and
        report["capture_stack_mapped_exclusive_lower_half_required"] is True and
        report["initial_null_noncanonical_capture_stack_proved_safe"] is False and
        report["full_linux_acceptance"]=="HOLD","Unsupported RF campaign scope")
    require(original.validate_compiler(compiler_dir)==report["compiler"],"RF compiler qualification changed")
    qualification=read_json(compiler_dir/"report.json")["kernel_rf"]
    mandatory={original.FIXTURE,original.LINKER,original.SOURCE,"tests/test_x86_kernel_rf_irq.py",
        "tests/test_guest_native_syscall_setup.py","tests/test_x86_user_frame_return.py",
        "tools/bootstrap_hia_kernel_rf.py","tools/hia_kernel_rf_overlay.py",
        "compatibility/hia-kernel-rf-toolchain-lock.json","compatibility/hia-kernel-toolchain-lock.json"}
    require(mandatory<=set(report["inputs"]),"RF campaign source inventory is incomplete")
    for name,wanted in report["inputs"].items():
        path=(root/name).resolve()
        require(path.is_relative_to(root) and sha(path.read_bytes())==wanted,"RF source changed: "+name)
    source=(root/original.SOURCE).read_bytes()
    require((folder/"native/source.hepta").read_bytes()==source and sha(source)==qualification["source_sha256"],
            "Retained original RF source changed")
    corpus=original.cases();rows=report["cases"]
    require([(r["case"],r["board"]) for r in rows]==[(n,b) for n in corpus for b in ("pc","q35")] and
            len(rows)==344,"Exact complete RF case/board inventory differs")
    files={};images={};subject=None
    def read(path):
        path=Path(path).resolve();raw=path.read_bytes();files[str(path)]=identity(path);return raw
    for row in rows:
        name,board=row["case"],row["board"];case=corpus[name];directory=folder/name;image=row["image"]
        if subject is None:
            subject=image["native_object"]
            raw,aliased=read(subject["raw_object"]),read(subject["object"])
            before,after=builder.elf_object(raw),builder.elf_object(aliased)
            text=before["sections"][".text"]["data"]
            require(sha(raw)==subject["raw_object_sha256"]==qualification["elf_sha256"] and
                sha(aliased)==subject["object_sha256"] and text==after["sections"][".text"]["data"] and
                sha(text)==subject["native_text_sha256"]==qualification["text_sha256"] and
                len(text)==subject["native_text_size"]==586 and subject["entry_offset"]==24 and
                subject["source_sha256"]==sha(source) and subject["empty_path_identical_compiles"]==2 and
                subject["symbol"]=="native_kernel_rf_irq","RF complete source/object identity differs")
            require(before["symbols"]["f0"]==after["symbols"]["native_kernel_rf_irq"] and
                    before["symbols"]["f0"]["size"]==562,"RF alias or export extent differs")
            for obj,export in ((before,"f0"),(after,"native_kernel_rf_irq")):
                require({n for n,s in obj["symbols"].items() if s["info"]>>4 in (1,2)}=={export} and
                    not any(s["section"]==0 for s in obj["symbols"].values()) and
                    not any(s["size"] for s in obj["sections"].values() if s["type"] in (4,9)) and
                    not any(s["size"] for n,s in obj["sections"].items() if n!=".text" and s["flags"]&2),
                    "RF object imports, relocations or allocated state changed")
        require(image["native_object"]==subject,"RF cases selected different native objects")
        if name not in images:
            require(image["defines"]==case["defines"] and
                image["assembly_iret_sites"]==image["assembly_sysret_sites"]==0,
                "Fixture defines or terminal ownership changed")
            require(Path(image["elf"]).resolve()==directory/"kernel.elf" and
                Path(image["image"]).resolve()==directory/"multiboot.elf","Case executable paths differ")
            require(sha(read(image["elf"]))==image["elf_sha256"] and
                sha(read(image["image"]))==image["image_sha256"] and
                sha(read(directory/"observer.o"))==image["boot_object_sha256"],"Case executable changed")
            require(original.bind(Path(image["elf"]),Path(image["image"]),
                {"native_kernel_rf_irq":subject})==image["symbols"],"Whole linked native binding changed")
            images[name]=image
        else:require(image==images[name],"PC/Q35 executable binding differs")
        debug,trace=directory/(board+".frames"),directory/(board+".trace")
        process=read_json(directory/(board+".process.json"));read(directory/(board+".process.json"))
        command=[str(qemu),"-accel","tcg","-machine",board,"-cpu","qemu64","-m","64",
            "-nodefaults","-display","none","-serial","none","-monitor","none","-no-reboot",
            "-device","isa-debug-exit,iobase=0xf4,iosize=0x04","-debugcon","file:"+str(debug),
            "-kernel",image["image"],"-d","int","-D",str(trace)]
        require(process["command"]==command and process["returncode"]==33,"Saved guest command differs")
        require(sha(read(directory/(board+".stdout")))==process["stdout_sha256"] and
            sha(read(directory/(board+".stderr")))==process["stderr_sha256"],"Guest process logs changed")
        data,trace_data=read(debug),read(trace)
        require(data[:5]==b"KR01T" and len(data)==1030 and data[-1:]==b"T","Complete raw RF receipt differs")
        words=struct.unpack("<128Q",data[5:-1])
        meta,frame,shadow,selected,selected_shadow,captured,callback=(
            words[:8],words[8:28],words[28:48],words[48:68],words[68:88],words[88:108],words[108:128])
        require(frame==shadow and selected==selected_shadow and frame[:15]==original.CANARIES,
                "Original/selected frame stability or native capture differs")
        events=original.hardware_events(trace_data.decode());require(len(events)==1,"RF hardware census differs")
        event=events[0]
        require((meta[0],meta[1])==(event["vector"],event["error"]) and
            captured[15:17]==(event["rip"],event["cs"]) and
            captured[:15]==tuple(event["registers"][r] for r in original.REGISTERS) and
            captured[18]==event["registers"]["rsp"] and
            (captured[17]^event["rflags"])&~0x10000==0 and event["cpl"]==0,
            "RF frame is not bound to the actual hardware event")
        called=0 if case.get("guard","").startswith(("pre-","descriptor-","callback-")) else 1
        require(meta[3]==called and meta[7]==0 and callback==(frame if called else (0,)*20),
                "Native callback count, direction state or authentic frame differs")

        if case["kind"]=="guard":
            ip=image["symbols"]["native_kernel_rf_irq"]+qualification["guard_offsets"][case["guard"]]-subject["entry_offset"]
            require(event["vector"]==6 and event["rip"]==ip,"Exact native guard refusal differs")
        else:
            target=selected if case["defines"].get("KR_SELECTED") else frame
            symbol="selected_completed" if case["defines"].get("KR_SELECTED") else "completed";vector=6
            if case["kind"]=="rf-negative":symbol,vector="resumed",1
            require((event["vector"],event["rip"])==(vector,image["symbols"][symbol]) and
                captured[:15]==target[:15] and captured[18:]==target[18:] and
                captured[16]==target[16] and (captured[17]^target[17])&~0x10000==0,
                "RF restoration or real breakpoint control differs")
        observed=dict(case=name,board=board,status="PASS",kind=case["kind"],guard=case.get("guard"),
            image=image,returncode=33,metadata=meta,original=frame,selected=selected,captured=captured,
            hardware_event=event,frame_receipt_sha256=sha(data),trace_sha256=sha(trace_data),raw_bytes=len(data))
        require(same(observed,row),"Saved RF row differs from raw observations")
    counts={kind:sum(r["kind"]==kind for r in rows) for kind in ("positive","guard","rf-negative")}
    guards=sorted({r["guard"] for r in rows if r["guard"]})
    omitted=sorted(set(qualification["guard_offsets"])-set(guards))
    require(counts==report["counts"]==dict(positive=18,guard=324,**{"rf-negative":2}) and
        guards==report["exercised_guards"] and omitted==report["not_exercised_guards"]==
        ["pre-frame-canonical","pre-frame-end","pre-frame-null"],"RF coverage changed")
    return dict(schema="heptakernel.kernel-rf-saved-readback.v1",status="VERIFIED",
        report=identity(report_path),compiler_qualification=report["compiler"],counts=counts,
        original_guest_executions_revalidated=344,new_native_executions=0,new_guest_executions=0,
        exercised_guards=guards,not_exercised_guards=omitted,immutable_native_text_bytes=586,
        verified_file_count=len(files),files=files,reader=identity(__file__),
        external_irq_delivery_proved=False,synthetic_hardware_frames=True,full_linux_acceptance="HOLD")


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root",type=Path,default=Path(__file__).resolve().parents[1])
    parser.add_argument("--compiler-dir",type=Path,required=True)
    parser.add_argument("--report",type=Path,required=True)
    parser.add_argument("--qemu",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args(argv);require(not args.output.exists(),"Use a new saved-readback output")
    value=verify(args.report,args.compiler_dir,args.root,args.qemu)
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(json.dumps(value,sort_keys=True,indent=2)+"\n")
    print(json.dumps({key:value[key] for key in ("status","original_guest_executions_revalidated",
        "new_native_executions","new_guest_executions","verified_file_count","counts")},sort_keys=True))


if __name__=="__main__":main()

