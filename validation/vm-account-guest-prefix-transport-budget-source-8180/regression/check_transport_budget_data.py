#!/usr/bin/env python3
"""Authored-data transport tests only. No actual guest or campaign is admitted."""
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import sys
import tarfile
import tempfile
import time

BASE = Path("/tmp/heptakernel-8180-guest-prefix-transport-budget-repair-01")
SOURCE = BASE / "source/transport_vm_account_guest_prefix.py.in"
EXPECTED = "d2e2ae1dff549b1d1b5d8b3046eecb9bcaffde98"
OUTPUT = BASE / "data-tests-01"


def ident(raw):
    return {"bytes":len(raw), "sha256":hashlib.sha256(raw).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}


events = []
def no_execution(event, args):
    if event.startswith(("subprocess.", "os.exec", "os.spawn", "socket.")) or event == "os.system":
        events.append(event)
        raise RuntimeError("data-only test forbids process or network activity: " + event)
sys.addaudithook(no_execution)


def need(value, message):
    if not value:
        raise AssertionError(message)


def callback(root, log):
    setup = root / "setup"
    setup.mkdir(exist_ok=True)
    def budget(*, pending_bytes=0):
        roots = {"task":str(root),"checkout":str(SOURCE.parent.resolve()),"setup":str(setup)}
        inventory = {}
        for folder in roots.values():
            for path in Path(folder).rglob("*"):
                value = path.lstat()
                if stat.S_ISREG(value.st_mode):
                    inventory[str(path)] = {"bytes":value.st_size,"mode":stat.S_IMODE(value.st_mode)}
                elif not stat.S_ISDIR(value.st_mode):
                    raise ValueError("synthetic budget refuses special paths")
        size = sum(row["bytes"] for row in inventory.values())
        report = {"roots":roots,"inventory":inventory,"physical_files":len(inventory),
                  "maximum_total_bytes":128*1024*1024,"physical_bytes":size,
                  "pending_output_bytes":pending_bytes,"total_with_pending":size+pending_bytes}
        log.append(report)
        return report
    return budget


def fixture(root):
    values = {"prefixes/00/a.bin":bytes(range(256))+b"end",
              "prefixes/00/nested/large.bin":b"original captured bytes\n"*4000,
              "prefixes/00/empty.bin":b""}
    for name, raw in values.items():
        path = root / name
        path.parent.mkdir(parents=True,exist_ok=True)
        path.write_bytes(raw)
        path.chmod(0o500 if name.endswith("a.bin") else 0o600)
    return values


def archive(ns, root, log):
    return ns["archive_prefix"](root,"prefixes/00","archives/00.tar.gz","archives/00.json",
                                global_budget=callback(root,log))


def packed_rows(entries, *, uid=0, mtime=0, special=None):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer,mode="w",format=tarfile.USTAR_FORMAT) as out:
        for name, data in entries:
            item = tarfile.TarInfo(name)
            item.size,item.mode,item.uid,item.gid,item.mtime = len(data),0o600,uid,0,mtime
            if special is not None:
                item.type= special
                item.size=0
                item.linkname="elsewhere"
            out.addfile(item,io.BytesIO(data) if item.size else None)
    return gzip.compress(buffer.getvalue(),mtime=0)


def main():
    OUTPUT.mkdir(parents=True,exist_ok=False)
    raw=SOURCE.read_bytes()
    need(ident(raw)["git_blob"]==EXPECTED,"whole frozen candidate before any loading")
    namespace={"__name__":"_authored_transport_data","__file__":str(SOURCE),"__package__":None}
    exec(compile(raw,str(SOURCE),"exec",dont_inherit=True),namespace)
    need(namespace["ACTUAL_BINDING"] is None,"actual gate remains unbound")
    began=time.monotonic()
    cases=[]
    def run(label, expected_rejection, action):
        with tempfile.TemporaryDirectory(prefix="case-",dir=OUTPUT) as where:
            root=Path(where).resolve()
            try:
                details=action(root)
                observed="accept"
                error=None
            except BaseException as exc:
                details=None
                observed="reject"
                error={"type":type(exc).__name__,"message":str(exc)}
            expected="reject" if expected_rejection else "accept"
            cases.append({"case":label,"expected":expected,"observed":observed,
                          "status":"PASS" if expected==observed else "FAIL",
                          "error":error,"details":details})

    def cycle(root):
        wanted=fixture(root);log=[];bundle=archive(namespace,root,log)
        need(all((root/k).read_bytes()==v for k,v in wanted.items()),"archive keeps raw files")
        retained={k:(root/bundle[k]["path"]).read_bytes() for k in ("archive","manifest")}
        release=namespace["release_prefix"](root,bundle,global_budget=callback(root,log))
        need(not (root/"prefixes/00").exists() and release["guest_result_changed"] is False,"only redundant raw removed")
        restored=namespace["materialize_prefix"](root,bundle,global_budget=callback(root,log))
        need(all((root/k).read_bytes()==v for k,v in wanted.items()),"whole bytes restored")
        need(stat.S_IMODE((root/"prefixes/00/a.bin").stat().st_mode)==0o500,"mode restored")
        namespace["release_prefix"](root,bundle,global_budget=callback(root,log))
        need(all((root/bundle[k]["path"]).read_bytes()==v for k,v in retained.items()),"persistent originals survive twice")
        need(any(r["pending_output_bytes"]==65536 for r in log),"multi-chunk raw writes budgeted before each chunk")
        return {"original_files":3,"original_bytes":sum(map(len,wanted.values())),
                "budget_callbacks":len(log),"restored":restored,"original_archive":bundle["archive"]}
    run("positive-multi-chunk-archive-release-materialize-release",False,cycle)

    def corruption(root,which):
        wanted=fixture(root);log=[];bundle=archive(namespace,root,log)
        if which=="raw":
            (root/"prefixes/00/nested/large.bin").write_bytes(b"changed")
        elif which=="extra":
            (root/"prefixes/00/extra.bin").write_bytes(b"unrecorded")
        elif which=="mode":
            (root/"prefixes/00/a.bin").chmod(0o600)
        else:
            path=root/bundle[which]["path"];content=bytearray(path.read_bytes());content[-1]^=1;path.write_bytes(content)
        before={p.relative_to(root).as_posix():p.read_bytes() for p in (root/"prefixes/00").rglob("*") if p.is_file()}
        rejected=False
        try:
            namespace["release_prefix"](root,bundle,global_budget=callback(root,log))
        except (ValueError,KeyError,UnicodeError):
            rejected=True
        need(rejected,"release must reject changed evidence")
        after={p.relative_to(root).as_posix():p.read_bytes() for p in (root/"prefixes/00").rglob("*") if p.is_file()}
        need(before==after,"rejection must preserve every raw file")
        return {"refused_release":True,"retained_raw_files":len(after)}
    for which in ("raw","extra","mode","archive","manifest"):
        run("preserve-raw-after-"+which+"-tamper",False,lambda root,which=which:corruption(root,which))

    def budget_reject(root):
        wanted=fixture(root);called=[]
        honest=callback(root,called)
        remaining=128*1024*1024-honest()["physical_bytes"]
        # Sparse authored filler counts real logical file sizes without reading
        # or allocating a128MiB buffer. No actual capture budget is claimed.
        ordinal=0
        while remaining:
            size=min(64*1024*1024,remaining)
            path=root/"setup"/("authored-sparse-"+str(ordinal)+".bin")
            with path.open("xb") as stream:
                stream.truncate(size)
            path.chmod(0o600)
            remaining-=size;ordinal+=1
        need(honest()["physical_bytes"]==128*1024*1024,"complete synthetic aggregate exactly at cap")
        rejected=False
        try:
            namespace["archive_prefix"](root,"prefixes/00","archives/00.tar.gz","archives/00.json",
                                        global_budget=honest)
        except ValueError:
            rejected=True
        need(rejected and any(row["pending_output_bytes"] for row in called),
             "whole aggregate refusal before first output")
        need(not (root/"archives").exists() and all((root/k).read_bytes()==v for k,v in wanted.items()),
             "budget refusal preserves original raw")
        return {"whole_budget_refused":True,"authored_sparse_files":ordinal}
    run("aggregate-budget-refuses-before-any-persistent-output",False,budget_reject)

    def duplicate_output(root):
        fixture(root);log=[];first=archive(namespace,root,log)
        original=(root/first["archive"]["path"]).read_bytes()
        rejected=False
        try:
            archive(namespace,root,log)
        except ValueError:
            rejected=True
        need(rejected and (root/first["archive"]["path"]).read_bytes()==original,"existing bundle cannot be overwritten")
        return {"original_bundle_unchanged":True}
    run("existing-original-bundle-never-overwritten",False,duplicate_output)

    def existing_prefix(root):
        fixture(root);log=[];bundle=archive(namespace,root,log)
        namespace["materialize_prefix"](root,bundle,global_budget=callback(root,log))
    run("materialization-refuses-existing-prefix",True,existing_prefix)
    run("required-whole-budget-callback",True,lambda root:namespace["archive_prefix"](root,"prefixes/00","a.gz","a.json"))
    run("persistent-bundle-inside-raw-prefix-refused",True,
        lambda root:namespace["checked_layout"]("prefixes/00","prefixes/00/a.gz","archives/a.json"))
    run("noncanonical-parent-escape-refused",True,lambda root:namespace["relative"]("../outside"))

    def budget_contract_reject(root, kind, message):
        wanted=fixture(root);log=[];honest=callback(root,log)
        def bad(*,pending_bytes=0):
            row=honest(pending_bytes=pending_bytes)
            if kind=="outside-task":
                other=root/"unrelated-task";other.mkdir(exist_ok=True)
                row["roots"]["task"]=str(other)
            elif kind=="missing-roots":
                row.pop("roots")
            elif kind=="missing-raw":
                row["inventory"].pop(str(root/"prefixes/00/a.bin"))
            elif kind=="missing-source":
                row["inventory"].pop(str(SOURCE))
            elif kind=="wrong-source-mode":
                row["inventory"][str(SOURCE)]["mode"]^=0o100
            elif kind=="wrong-raw-mode":
                row["inventory"][str(root/"prefixes/00/a.bin")]["mode"]^=0o200
            elif kind=="wrong-raw-size":
                row["inventory"][str(root/"prefixes/00/a.bin")]["bytes"]+=1
            if "inventory" in row:
                row["physical_files"]=len(row["inventory"])
                row["physical_bytes"]=sum(x["bytes"] for x in row["inventory"].values())
                row["total_with_pending"]=row["physical_bytes"]+pending_bytes
            if kind=="wrong-file-count":
                row["physical_files"]+=1
            elif kind=="wrong-sum":
                row["physical_bytes"]+=1
                row["total_with_pending"]+=1
            elif kind=="wrong-pending":
                row["pending_output_bytes"]+=1
                row["total_with_pending"]+=1
            elif kind=="wrong-limit":
                row["maximum_total_bytes"]+=1
            return row
        caught=None
        try:
            namespace["archive_prefix"](root,"prefixes/00","archives/00.tar.gz","archives/00.json",
                                        global_budget=bad)
        except ValueError as error:
            caught=str(error)
        need(caught is not None and message in caught,"expected local budget rejection: "+kind)
        need(not (root/"archives").exists() and
             all((root/name).read_bytes()==raw for name,raw in wanted.items()),
             "budget contract refusal preserves all raw evidence")
        return {"rejected_before_persistent_output":True,"reason":caught,"raw_files_preserved":3}
    for kind,message in (
        ("outside-task","campaign is inside"),
        ("missing-roots","complete canonical workflow roots"),
        ("missing-raw","every actual campaign and source path"),
        ("missing-source","every actual campaign and source path"),
        ("wrong-source-mode","every actual campaign and source path"),
        ("wrong-raw-mode","every actual campaign and source path"),
        ("wrong-raw-size","every actual campaign and source path"),
        ("wrong-file-count","original whole physical budget"),
        ("wrong-sum","original whole physical budget"),
        ("wrong-pending","original whole physical budget"),
        ("wrong-limit","original whole physical budget")):
        run("budget-contract-"+kind,False,
            lambda root,kind=kind,message=message:budget_contract_reject(root,kind,message))

    ordinary=packed_rows([("prefixes/00/a.bin",b"abc")])
    broken_crc=bytearray(ordinary);broken_crc[-8]^=1
    bad_cases={
        "gzip-truncated":ordinary[:-1],
        "gzip-crc":bytes(broken_crc),
        "gzip-extra-member":ordinary+ordinary,
        "gzip-trailing-data":ordinary+b"x",
        "archive-traversal":packed_rows([("../outside",b"x")]),
        "duplicate-member":packed_rows([("prefixes/00/a.bin",b"a"),("prefixes/00/a.bin",b"b")]),
        "symlink-member":packed_rows([("prefixes/00/link",b"")],special=tarfile.SYMTYPE),
        "hardlink-member":packed_rows([("prefixes/00/link",b"")],special=tarfile.LNKTYPE),
        "nonzero-uid":packed_rows([("prefixes/00/a",b"x")],uid=1),
        "nonzero-mtime":packed_rows([("prefixes/00/a",b"x")],mtime=1),
        "member97":packed_rows([("prefixes/00/"+str(n),b"") for n in range(97)]),
    }
    wrong_padding=bytearray(gzip.decompress(ordinary));wrong_padding[515]=1
    bad_cases["nonzero-member-padding"]=gzip.compress(bytes(wrong_padding),mtime=0)
    wrong_header=bytearray(gzip.decompress(ordinary));wrong_header[0]^=1
    bad_cases["header-checksum"]=gzip.compress(bytes(wrong_header),mtime=0)
    for label, data in bad_cases.items():
        run(label,True,lambda root,data=data:namespace["decode_archive"](data))

    def symlink_case(root):
        fixture(root)
        outside=root/"outside.bin";outside.write_bytes(b"untouched")
        (root/"prefixes/00/link").symlink_to(outside)
        namespace["inventory"](root,"prefixes/00")
    run("raw-tree-symlink-refused",True,symlink_case)
    need(SOURCE.read_bytes()==raw,"frozen candidate unchanged after data tests")
    report={"schema":"heptakernel.vm-account-prefix-transport-authored-data-tests.v1",
            "status":"PASS" if all(x["status"]=="PASS" for x in cases) else "FAIL",
            "source":ident(raw),"method":ident(Path(__file__).read_bytes()),
            "cases":cases,"case_count":len(cases),
            "elapsed_seconds":time.monotonic()-began,
            "actual_guest":0,"actual_prefix_capture":0,"actual_HIA":0,
            "actual_workflow_budget_acceptance":None,"synthetic_budget_callbacks_only":True,
            "forbidden_process_or_network_attempts":events,"ACTUAL_BINDING":None}
    (OUTPUT/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print(json.dumps({"status":report["status"],"cases":len(cases),"failed":[x["case"] for x in cases if x["status"]!="PASS"],
                      "report":ident((OUTPUT/"report.json").read_bytes())},sort_keys=True))
    return 0 if report["status"]=="PASS" and not events else 1


if __name__=="__main__":
    raise SystemExit(main())
