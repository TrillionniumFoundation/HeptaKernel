#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the isolated bitmap/anonymous guest and retain complete original output.

This standard-library-only runner accepts a hash-bound local ELF and QEMU binary.
It records execution without declaring semantic acceptance. The independent
reader must qualify each complete saved trace against the source models.
"""
from __future__ import annotations
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time
if sys.flags.optimize or not __debug__:
    raise SystemExit("Guest runner requires assertions")
SCHEMA="heptakernel.disk-init-bitmap-anon-guest-execution.v2"
MATRIX=[(board,memory) for board in ("pc","q35") for memory in (8,16,32,64)]

def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())

def save(path,value):
    Path(path).write_text(json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+"\n")

def qemu_argv(qemu,image,board,memory):
    assert (board,memory) in MATRIX
    return [str(qemu),"-machine",board,"-accel","tcg","-cpu","qemu64","-smp","1",
        "-m",str(memory),"-nodefaults","-display","none","-serial","none","-monitor","none",
        "-no-reboot","-kernel",str(image),"-debugcon","stdio",
        "-global","isa-debugcon.iobase=0xe9","-device","isa-debug-exit,iobase=0xf4,iosize=0x04"]

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image",required=True,type=Path)
    parser.add_argument("--image-sha256",required=True)
    parser.add_argument("--build-report-sha256",required=True)
    parser.add_argument("--output",required=True,type=Path)
    parser.add_argument("--qemu",required=True,type=Path)
    parser.add_argument("--case",action="append",help="one known board:memory case; repeat for a subset")
    args=parser.parse_args()
    image,qemu=args.image.resolve(),args.qemu.resolve()
    image_id,qemu_id=identity(image),identity(qemu)
    assert image_id["sha256"]==args.image_sha256
    assert image.read_bytes()[:5]==b"\x7fELF\x01" and qemu.read_bytes()[:4]==b"\x7fELF"
    assert len(args.build_report_sha256)==64 and set(args.build_report_sha256)<=set("0123456789abcdef")
    matrix=MATRIX if args.case is None else [(value.split(":")[0],int(value.split(":")[1])) for value in args.case]
    assert matrix and len(matrix)==len(set(matrix)) and set(matrix)<=set(MATRIX)
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    runner_source=Path(__file__).resolve().read_bytes()
    (output/"runner-source.py").write_bytes(runner_source)
    runner_id=identity(__file__)
    assert runner_id["sha256"]==hashlib.sha256(runner_source).hexdigest(),"runner source changed during snapshot"
    report=dict(schema=SCHEMA,status="FAIL",output=str(output),image=image_id,qemu=qemu_id,
        build_report_sha256=args.build_report_sha256,runner=runner_id,matrix=matrix,runs=[],
        complete_semantic_replay_required=True,semantic_qualification=False,
        default_runtime_installed=False,full_linux_acceptance="HOLD",
        actual_cpl3_syscall_instructions=0,guest_mode="single BSP CPL0 native entry calls")
    save(output/"report.json",report)
    try:
        version=subprocess.run([str(qemu),"--version"],capture_output=True,timeout=15)
        (output/"qemu-version.stdout").write_bytes(version.stdout)
        (output/"qemu-version.stderr").write_bytes(version.stderr)
        assert version.returncode==0 and version.stdout and not version.stderr
        report["qemu_version"]=dict(argv=[str(qemu),"--version"],returncode=version.returncode,
            stdout=identity(output/"qemu-version.stdout"),stderr=identity(output/"qemu-version.stderr"))
        for board,memory in matrix:
            label=f"{board}-{memory}"
            argv=qemu_argv(qemu,image,board,memory)
            declaration=dict(argv=argv,timeout_seconds=180,image=image_id,qemu=qemu_id)
            save(output/(label+".command.json"),declaration)
            start=time.monotonic()
            with (output/(label+".stdout")).open("wb") as stdout,(output/(label+".stderr")).open("wb") as stderr:
                result=subprocess.run(argv,stdout=stdout,stderr=stderr,timeout=180)
            raw=(output/(label+".stdout")).read_bytes()
            (output/(label+".stdout.gz")).write_bytes(gzip.compress(raw,compresslevel=9,mtime=0))
            row=dict(label=label,board=board,memory_mib=memory,returncode=result.returncode,
                elapsed_seconds=time.monotonic()-start,command=declaration,
                stdout=identity(output/(label+".stdout")),stderr=identity(output/(label+".stderr")),
                compressed_stdout=identity(output/(label+".stdout.gz")))
            save(output/(label+".result.json"),row);report["runs"].append(row)
            save(output/"report.json",report)
            print(json.dumps(dict(label=label,returncode=result.returncode,stdout_bytes=len(raw))),flush=True)
            assert result.returncode==33 and row["stderr"]["bytes"]==0,(label,result.returncode)
            assert raw.startswith(b"HKANON02") and raw[-16:]==b"HKDONE01"+bytes([255])*8,"complete observer stream"
        assert identity(image)==image_id and identity(qemu)==qemu_id and identity(__file__)==runner_id,"execution inputs changed"
        report.update(status="EXECUTED",guest_boots=len(report["runs"]))
    except BaseException as error:
        report["error"]=repr(error);raise
    finally:save(output/"report.json",report)
    print(json.dumps(dict(status=report["status"],guest_boots=report["guest_boots"],semantic_qualification=False)))
if __name__=="__main__":main()
