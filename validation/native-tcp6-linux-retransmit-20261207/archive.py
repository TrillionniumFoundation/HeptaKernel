#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Retain and read back the complete selector/Linux execution evidence."""
from __future__ import annotations
import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tarfile


def digest(data):
    return hashlib.sha256(data).hexdigest()


def compressed_json(path, value):
    raw=(json.dumps(value,indent=2,sort_keys=True)+"\n").encode()
    path.write_bytes(gzip.compress(raw,mtime=0))
    assert gzip.decompress(path.read_bytes())==raw


def archive(path, roots, extras=()):
    files={}
    for prefix,root in roots:
        for source in sorted(root.rglob("*")):
            assert not source.is_symlink()
            if source.is_file():files[prefix+"/"+str(source.relative_to(root))]=source
    files.update(extras)
    manifest=[]
    with tarfile.open(path,"w:xz",preset=6) as output:
        for name,source in sorted(files.items()):
            raw=source.read_bytes()
            row=dict(path=name,bytes=len(raw),sha256=digest(raw));manifest.append(row)
            info=tarfile.TarInfo(name);info.size=len(raw);info.mode=0o644;info.mtime=0
            output.addfile(info,io.BytesIO(raw))
    with tarfile.open(path,"r:xz") as retained:
        assert retained.getnames()==[row["path"] for row in manifest]
        for row in manifest:
            raw=retained.extractfile(row["path"]).read()
            assert len(raw)==row["bytes"] and digest(raw)==row["sha256"]
            assert raw==files[row["path"]].read_bytes()
    return manifest


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--selector",type=Path,required=True);parser.add_argument("--linux",type=Path,required=True)
    parser.add_argument("--make-log",type=Path,required=True);parser.add_argument("--development-root",type=Path,required=True)
    parser.add_argument("--failed-final-selector",type=Path,required=True)
    parser.add_argument("--failed-final-linux",type=Path,required=True)
    parser.add_argument("--failed-final-make-log",type=Path,required=True)
    parser.add_argument("--output",type=Path,default=Path(__file__).resolve().parent)
    args=parser.parse_args();out=args.output.resolve();out.mkdir(parents=True,exist_ok=True)
    selector=json.loads((args.selector/"report.json").read_text())
    linux=json.loads((args.linux/"report.json").read_text())
    assert selector["status"]==linux["status"]=="PASS"
    assert len(selector["cases"])==79 and len(selector["controls"])==5 and len(selector["protected_page_cases"])==6
    assert {(row["scenario"],row["board"]) for row in linux["runs"]}=={
        (scenario,board) for scenario in ("syn-loss","data-fin-loss") for board in ("pc","q35")}
    assert all(row["status"]=="PASS" for row in linux["runs"])
    repo=Path(__file__).resolve().parents[2]
    for receipt,key in ((selector,"inputs"),(linux,"source_inputs")):
        assert all(digest((repo/name).read_bytes())==value for name,value in receipt[key].items())
    for root,receipt,key in ((args.selector,selector,"inputs"),(args.linux,linux,"source_inputs")):
        assert all(digest((root/"inputs"/name).read_bytes())==value for name,value in receipt[key].items())
    original=out/"originals.tar.xz"
    make_log=args.make_log.resolve()
    manifest=archive(original,[("selector-final",args.selector.resolve()),("linux-final",args.linux.resolve())],
                     [("make.stdout.log",make_log),("make.command.json",make_log.with_suffix(".command.json")),
                      ("make.process.json",make_log.with_suffix(".process.json"))])
    compressed_json(out/"manifest.json.gz",manifest)
    for name,root in (("selector",args.selector),("linux",args.linux)):
        raw=(root/"report.json").read_bytes();path=out/(name+"-report.json.gz")
        path.write_bytes(gzip.compress(raw,mtime=0));assert gzip.decompress(path.read_bytes())==raw
    development=[];notes=[]
    reasons={"tcp6-linux-dev1":"Initial VM experiment before explicit startup ordering and full inspector; no final acceptance credit.",
             "tcp6-linux-dev2":"One-board SYN-loss development run, superseded by final four-pair campaign.",
             "tcp6-linux-dev3":"Retained ENOSPC failure; incomplete VM execution receipt and no acceptance credit.",
             "tcp6-linux-dev4":"One-board data/FIN-loss development run, superseded by final four-pair campaign.",
             "tcp6-linux-selector-dev1":"Selector development before the six real protected-page cases.",
             "tcp6-linux-selector-dev2":"Selector development including protected pages, before final Make/CI/input snapshot."}
    for name,reason in reasons.items():
        root=args.development_root/name
        assert root.is_dir()
        development.append((name,root))
        report=root/"report.json"
        status=json.loads(report.read_text())["status"] if report.is_file() else "DEVELOPMENT"
        notes.append(dict(campaign=name,status=status,reason=reason,final_pass_credit=False))
    failed_selector=json.loads((args.failed_final_selector/"report.json").read_text())
    failed_linux=json.loads((args.failed_final_linux/"report.json").read_text())
    failed_make=args.failed_final_make_log.resolve()
    assert failed_selector["status"]=="PASS" and failed_linux["status"]=="FAIL"
    assert any(row.get("status")=="FAIL" and "prior RX-driven delivery" in row.get("error","") for row in failed_linux["runs"])
    for prefix,root,receipt,key in (("failed-first-final-selector",args.failed_final_selector,failed_selector,"inputs"),
                                    ("failed-first-final-linux",args.failed_final_linux,failed_linux,"source_inputs")):
        assert all(digest((root/"inputs"/name).read_bytes())==value for name,value in receipt[key].items())
        development.append((prefix,root.resolve()))
        notes.append(dict(campaign=prefix,status=receipt["status"],final_pass_credit=False,
                          reason="First complete Make campaign retained intact; PC SYN recovery failed the strict causal gate under the two-SYN-ACK policy."))
    dev_archive=out/"development-originals.tar.xz"
    dev_manifest=archive(dev_archive,development,
                         [("failed-first-final.make.stdout.log",failed_make),
                          ("failed-first-final.make.command.json",failed_make.with_suffix(".command.json")),
                          ("failed-first-final.make.process.json",failed_make.with_suffix(".process.json"))])
    compressed_json(out/"development-manifest.json.gz",dev_manifest)
    runs=[]
    for row in linux["runs"]:
        runs.append({key:row[key] for key in ("scenario","board","exits","seconds","selected_rx","all_tx","tracked_tx",
            "stateless_or_ack_tx","automatic_retransmissions","timer_calls","drop_counts","drop_rule","loss_causality","startup")})
        runs[-1]["pit_irqs"]=row["clock"]["irqs"]
    summary=dict(schema="heptakernel.native-tcp6-linux-retransmission-receipt.v1",status="PASS",full_linux_acceptance="HOLD",
        repository_head_at_archival=subprocess.check_output(["git","rev-parse","HEAD"],cwd=repo,text=True).strip(),
        archive_bytes=original.stat().st_size,archive_sha256=digest(original.read_bytes()),artifact_files=len(manifest),
        archive_readback_verified=True,source_inputs_reread_unchanged=True,
        selector_cases=79,selector_compiled_controls=5,selector_protected_page_calls=6,
        linux_pairs=4,guest_executions=8,linux_echoed_bytes_per_pair=1095,linux_eof_requested_bytes=512,
        all_tx=sum(row["all_tx"] for row in runs),tracked_tx=sum(row["tracked_tx"] for row in runs),
        stateless_or_ack_tx=sum(row["stateless_or_ack_tx"] for row in runs),
        automatic_retransmissions=sum(row["automatic_retransmissions"] for row in runs),
        actual_pit_irqs=sum(row["pit_irqs"] for row in runs),
        explicit_discarded_original_frames=sum(sum(row["drop_counts"].values()) for row in runs),
        linux_runs=runs,selector_inputs=len(selector["inputs"]),linux_inputs=len(linux["source_inputs"]),
        host_packet_synthesis=False,host_packet_throttling=False,host_timeout_computation=False,
        linux_start_after_native_ready=True,nic_completion_polling=True,delayed_dd_ack_race_qualified=False,
        syn_loss_field_selective=True,arbitrary_loss_pattern_qualified=False,
        hepta_socket_syscall_abi=False,physical_hardware_qualified=False,timeout_pass_credit=False,
        development=dict(archive_bytes=dev_archive.stat().st_size,archive_sha256=digest(dev_archive.read_bytes()),
                         artifact_files=len(dev_manifest),archive_readback_verified=True,campaigns=notes))
    (out/"summary.json").write_text(json.dumps(summary,indent=2,sort_keys=True)+"\n")
    print(json.dumps({key:summary[key] for key in ("status","artifact_files","linux_pairs","guest_executions",
        "actual_pit_irqs","all_tx","automatic_retransmissions","archive_sha256")}))


if __name__=="__main__":main()
