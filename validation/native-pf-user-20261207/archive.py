#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Archive existing PF evidence only; never run a compiler, guest or test.

Only file reads, hashes, compression, archive readback and evidence documents
are performed. Historical reports and implementation files remain untouched.
"""
from __future__ import annotations
import argparse
import difflib
import gzip
import hashlib
import io
import json
from pathlib import Path
import stat
import tarfile

ROOT=Path(__file__).resolve().parents[2]
PRODUCTION=("tools/hia_pf_user_overlay.py","tools/bootstrap_hia_pf_user.py",
            "compatibility/hia-pf-user-toolchain-lock.json","src/x86_native_pf_user.hepta",
            "src/x86_pf_demand_zero.hepta","tools/author_pf_demand_zero.py",
            "tests/build_pf_user_compiler_control.py")
DIAGNOSTIC=("tests/fixtures/x86_pf_user.S","tests/test_x86_pf_user.py")
CURRENT=(*PRODUCTION,*DIAGNOSTIC,"tools/pf_user.mk","docs/native-pf-user.md")


def digest(data):return hashlib.sha256(data).hexdigest()


def write_json(path,value):
    raw=(json.dumps(value,indent=2,sort_keys=True)+"\n").encode()
    path.write_bytes(raw)
    assert path.read_bytes()==raw


def gzip_original(source,target):
    raw=source.read_bytes();target.write_bytes(gzip.compress(raw,mtime=0))
    assert gzip.decompress(target.read_bytes())==raw


def compressed_json(path,value):
    raw=(json.dumps(value,indent=2,sort_keys=True)+"\n").encode()
    path.write_bytes(gzip.compress(raw,mtime=0))
    assert gzip.decompress(path.read_bytes())==raw


def freeze_receipt(directory):
    report=json.loads((directory/"report.json").read_text())
    for name,expected in report["source_inputs"].items():
        assert digest((directory/"inputs"/name).read_bytes())==expected,(directory,name)
    return report


def archive(path,roots,extras):
    files={}
    for prefix,root,role in roots:
        assert root.is_dir()
        for source in sorted(root.rglob("*")):
            assert not source.is_symlink(),source
            if source.is_file():files[prefix+"/"+str(source.relative_to(root))]=(source,role)
    for member,source,role in extras:
        assert member not in files and source.is_file() and not source.is_symlink()
        files[member]=(source,role)
    manifest=[]
    with tarfile.open(path,"w:xz",preset=6) as retained:
        for name,(source,role) in sorted(files.items()):
            raw=source.read_bytes();mode=stat.S_IMODE(source.stat().st_mode)
            row=dict(path=name,bytes=len(raw),sha256=digest(raw),mode=mode,origin=str(source.resolve()),role=role)
            manifest.append(row)
            info=tarfile.TarInfo(name);info.size=len(raw);info.mode=mode;info.mtime=0
            retained.addfile(info,io.BytesIO(raw))
    with tarfile.open(path,"r:xz") as retained:
        assert retained.getnames()==[row["path"] for row in manifest]
        for row in manifest:
            member=retained.getmember(row["path"])
            assert member.isfile() and member.size==row["bytes"] and member.mode==row["mode"]
            raw=retained.extractfile(member).read()
            assert len(raw)==row["bytes"] and digest(raw)==row["sha256"]
            assert raw==files[row["path"]][0].read_bytes(),row["path"]
    return manifest


def raw_processes(directory,report):
    counts={};rows=[]
    for group in ("cases","controls","exploratory_failures"):
        for row in report.get(group,[]):
            path=directory/row["name"];board=row["board"]
            process=json.loads((path/(board+".process.json")).read_text())
            assert process["exit"]==33 and not process["timeout"]
            for suffix in ("frames","trace","process.json","stdout","stderr"):
                assert (path/(board+"."+suffix)).is_file()
            for suffix,key in (("frames","frames_sha256"),("trace","trace_sha256")):
                if key in row:assert digest((path/(board+"."+suffix)).read_bytes())==row[key]
            counts[row["status"]]=counts.get(row["status"],0)+1
            rows.append(dict(name=row["name"],board=board,group=group,status=row["status"],
                exit_code=33,timeout=False,qualified_credit=group!="exploratory_failures" and row["status"] in ("PASS","DETECTED"),
                architectural_expected_error=row.get("architectural_expected_error"),actual_error=row.get("actual_error")))
    return dict(processes=len(rows),status_counts=counts,rows=rows)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace",type=Path,required=True)
    parser.add_argument("--output",type=Path,default=Path(__file__).resolve().parent)
    args=parser.parse_args();workspace=args.workspace.resolve();out=args.output.resolve()
    out.mkdir(parents=True,exist_ok=True)
    assert not (out/"originals.tar.xz").exists(),"Do not overwrite an evidence archive"
    work=workspace/"pf-user-work";toolchains=workspace/"toolchains"
    dev1,dev2,walk=(work/name for name in ("campaign-dev1","campaign-dev2","walk-dev1"))
    receipts={"dev1":freeze_receipt(dev1),"dev2":freeze_receipt(dev2),"pfe02_single_pc":freeze_receipt(walk)}
    a,b,c=(receipts[name] for name in ("dev1","dev2","pfe02_single_pc"))
    assert a["status"]=="FAIL" and len(a["cases"])==32
    assert sum(row["status"]=="PASS" for row in a["cases"])==30
    assert sum(row["status"]=="FAIL" for row in a["cases"])==2
    assert b["status"]=="PASS" and len(b["cases"])==30 and all(row["status"]=="PASS" for row in b["cases"])
    assert len(b["controls"])==16 and all(row["status"]=="DETECTED" for row in b["controls"])
    assert len(b["exploratory_failures"])==2
    assert all(row["status"]=="FAIL" and row["actual_error"]==12 and row["architectural_expected_error"]==13
               and row["qualified_credit"] is False and row["failure_exactly_correlated"] for row in b["exploratory_failures"])
    assert c["status"]=="PASS" and len(c["cases"])==1 and not c["controls"]
    assert (c["cases"][0]["name"],c["cases"][0]["board"],c["cases"][0]["status"])==("read-write","pc","PASS")
    process_reports={"dev1":raw_processes(dev1,a),"dev2":raw_processes(dev2,b),"pfe02_single_pc":raw_processes(walk,c)}
    release=toolchains/"pf-user-compiler-final"
    release_report=json.loads((release/"report.json").read_text())
    release_receipt=json.loads((release/"pf-user-bootstrap-report.json").read_text())
    lock=json.loads((ROOT/"compatibility/hia-pf-user-toolchain-lock.json").read_text())
    assert release_report["status"]==release_receipt["status"]=="PASS"
    assert release_report["native_generations"]==3 and release_report["empty_path_rebuilds"]==2
    assert len(release_report["pf_user"]["refusals"])==48
    assert len(release_report["pf_user"]["old_profile_byte_identical_objects"])==8
    assert digest((release/"candidate.hepta").read_bytes())==lock["compiler_source_sha256"]
    for name in ("compiler","compiler-rebuilt-1","compiler-rebuilt-2"):
        assert digest((release/name).read_bytes())==lock["compiler_sha256"]
    for i in (1,2,3):assert digest((release/f"B{i}.image.bin").read_bytes())==lock["B1_B2_B3_sha256"]
    versions={"production":{},"diagnostic":{},"current_source_snapshot":{}}
    for name in PRODUCTION:
        data=(ROOT/name).read_bytes();current=digest(data)
        recorded={key:receipt["source_inputs"][name] for key,receipt in receipts.items()}
        assert set(recorded.values())=={current},name
        versions["production"][name]=dict(sha256=current,bytes=len(data),recorded_sha256=recorded,unchanged=True)
    extras=[]
    for name in CURRENT:
        source=ROOT/name;raw=source.read_bytes()
        versions["current_source_snapshot"][name]=dict(bytes=len(raw),sha256=digest(raw),
            matches_walk_input=c["source_inputs"].get(name)==digest(raw))
        extras.append(("current-source-snapshot/"+name,source,"current source; no full current-diagnostic qualification"))
    for name in DIAGNOSTIC:
        values={}
        for label,directory in (("dev1_failed",dev1),("pfe01_dev2",dev2),("pfe02_single_pc",walk)):
            source=directory/"inputs"/name;raw=source.read_bytes()
            member="diagnostic-versions/"+label+"/"+name
            values[label]=dict(bytes=len(raw),sha256=digest(raw),archive_member=member)
            extras.append((member,source,"unaltered executed diagnostic source"))
        current=(ROOT/name).read_bytes()
        assert current==(walk/"inputs"/name).read_bytes()
        values["current_sha256"]=digest(current)
        versions["diagnostic"][name]=values
    for filename,name in (("fixture-pfe01-to-pfe02.diff",DIAGNOSTIC[0]),("checker-dev2-to-pfe02.diff",DIAGNOSTIC[1])):
        old=(dev2/"inputs"/name).read_text().splitlines(keepends=True)
        new=(walk/"inputs"/name).read_text().splitlines(keepends=True)
        delta="".join(difflib.unified_diff(old,new,fromfile="pfe01-dev2/"+name,tofile="pfe02-single-pc/"+name))
        (out/filename).write_text(delta)
        extras.append(("custody/"+filename,out/filename,"diagnostic-only source difference"))
    versions["diagnostic_changes"]=dict(
        fixture=["PFE01 66277-byte observer format becomes PFE02 66349 bytes.",
                 "Adds 72-byte observation of actual four-level walk, CR3, linear address, PTE address, fault instruction bytes, CPUID physical-address width.",
                 "Page-fault HIA entry and callback are unchanged."],
        checker=["Decodes PFE02 and compares complete new walk observations.","Retains observer disassembly and linked user-code bytes.",
                 "Pins the actual QEMU ELF and includes Makefile in input snapshots.",
                 "Requires exact correlation of exploratory FAIL records; no acceptance credit.",
                 "Removes an unused callback mutation helper; no runtime HIA source changes."])
    write_json(out/"source-versions.json",versions)
    extras.append(("custody/source-versions.json",out/"source-versions.json","source identity and evidence-version classification"))
    extras.append(("custody/archive.py",Path(__file__).resolve(),"non-executing evidence custodian"))
    roots=[("qualified-pfe01-dev2",dev2,"46 qualified checks and 2 explicitly unqualified architectural FAIL records"),
           ("failed-pfe01-dev1",dev1,"complete original FAIL campaign; no additional final qualification credit"),
           ("single-pc-pfe02-walk-dev1",walk,"one PC development result only; no complete PFE02 qualification"),
           ("release-bootstrap",release,"release-lock-checked native bootstrap originals"),
           ("development-bootstrap",toolchains/"pf-user-compiler-dev1","initial qualification-only bootstrap originals")]
    for name in ("callback-dev1","objects-dev1","guest-dev1"):
        roots.append(("development-pilot/"+name,work/name,"initial development material; no additional qualification credit"))
    extras.append(("development-pilot/fixture-dev1.o",work/"fixture-dev1.o","initial development observer object"))
    for name,label in (("pf-user-compiler-final","release-bootstrap"),("pf-user-compiler-dev1","development-bootstrap")):
        extras.append((label+".stdout.log",toolchains/(name+".bootstrap.log"),"existing bootstrap stdout log"))
    archive_path=out/"originals.tar.xz"
    manifest=archive(archive_path,roots,extras)
    compressed_json(out/"manifest.json.gz",manifest)
    for name,directory in (("dev1-report",dev1),("dev2-report",dev2),("pfe02-single-pc-report",walk),
                           ("release-bootstrap-report",release)):
        gzip_original(directory/"report.json",out/(name+".json.gz"))
    gzip_original(release/"pf-user-bootstrap-report.json",out/"release-bootstrap-receipt.json.gz")
    summary=dict(schema="heptakernel.native-pf-user-evidence-custody.v1",custody_status="PASS",
        status="PFE01_QUALIFIED_CURRENT_PFE02_INCOMPLETE",full_linux_acceptance="HOLD",
        archival_only=True,new_guest_executions=0,new_compiler_executions=0,implementation_modified_by_archival=False,
        artifact_files=len(manifest),payload_bytes=sum(row["bytes"] for row in manifest),
        archive_bytes=archive_path.stat().st_size,archive_sha256=digest(archive_path.read_bytes()),
        every_payload_size_sha256_and_live_original_readback_verified=True,
        all_executed_source_snapshots_match_original_reports=True,
        pfe01_dev2=dict(status="PASS",normal_and_refusal_checks=30,compiler_defect_detections=16,qualified_checks=46,
            actual_vm_executions=48,unqualified_architectural_failures=2,source_inputs=len(b["source_inputs"]),
            report_sha256=digest((dev2/"report.json").read_bytes()),process_receipt=process_reports["dev2"]),
        original_dev1=dict(status="FAIL",pass_checks=30,fail_checks=2,additional_final_credit=False,
            report_sha256=digest((dev1/"report.json").read_bytes()),process_receipt=process_reports["dev1"]),
        current_pfe02=dict(status="INCOMPLETE",executed_cases=[dict(name="read-write",board="pc",status="PASS")],
            complete_two_board_campaign_executed=False,compiler_controls_executed=False,
            reserved_pte_new_walk_observations_executed=False,source_inputs=len(c["source_inputs"]),
            report_sha256=digest((walk/"report.json").read_bytes()),process_receipt=process_reports["pfe02_single_pc"]),
        reserved_pte=dict(status="FAIL",architectural_expected_error=13,observed_pfe01_error=12,qualified_credit=False,
            pfe01_raw_cr2_error_cr3_leaf_tables_and_trace_retained=True,pfe02_reserved_four_level_walk_available=False,
            proven_root_cause_attribution=False),
        release_bootstrap=dict(status="PASS",native_generations=3,empty_path_rebuilds=2,profile_refusals=48,
            unchanged_original_profile_objects=8,compiler_sha256=lock["compiler_sha256"],
            report_sha256=digest((release/"report.json").read_bytes()),
            receipt_sha256=digest((release/"pf-user-bootstrap-report.json").read_bytes())),
        source_versions_sha256=digest((out/"source-versions.json").read_bytes()),production_hia_unchanged=True,
        raw_stack_mapping_precondition=True,nested_fault_nmi_smp_qualified=False,general_vm_qualified=False,
        return_instant_rf_directly_measured=False,physical_hardware_qualified=False,
        unexecuted=["Complete current PFE02 PC/Q35 normal/refusal campaign.",
                    "Current PFE02 eight compiler controls on PC/Q35.",
                    "Current PFE02 reserved-PTE observations, including all four paging levels, instruction bytes and CPUID width.",
                    "Main Make/CI PF integration campaign; root owns that integration."])
    write_json(out/"summary.json",summary)
    print(json.dumps({key:summary[key] for key in ("custody_status","status","artifact_files","payload_bytes","archive_bytes","archive_sha256")}))


if __name__=="__main__":main()
