#!/usr/bin/env python3
"""Run only the frozen source author's AST check and write/check reproduction."""
from __future__ import annotations
import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys

AUTHOR_SHA = "328137680f12c716e674f25df31166ba094ed4d53dd336a2e5f4fbdd885e0998"
AUTHOR_BLOB = "f8faa97e9d457c9afe346bf3c22a593d0d4521db"

EXPECTED_INPUTS = json.loads(r'''
[
  {
    "path": "src/linux_vm_stat_account_shadow_disabled.hepta",
    "bytes": 8233,
    "sha256": "008795431cf95ea72ed6593e4ef73a40805849218c5a06ac6d128018ea7a4a27",
    "git_blob_sha": "9bdf4fe6f3b9682cf3186bc9d574a6fb99109449"
  },
  {
    "path": "src/linux_vm_stat_account_shadow_enabled.hepta",
    "bytes": 8242,
    "sha256": "04b701c1706e4d9c6d1f4dd13aa827ae747a81446b18d6af0465bcdc94cb826f",
    "git_blob_sha": "f22a6887e224d9533dc6829eac1f2ec20e4dfbae"
  },
  {
    "path": "compatibility/linux-vm-stat-account-shadow-disabled-abi.json",
    "bytes": 11108,
    "sha256": "525e1ba79480b278ec970e46d505309615f5f8075e81eb3347c598b01eb4010e",
    "git_blob_sha": "17fd98a13d3d8f032fc805628865ce0e6bf64daf"
  },
  {
    "path": "compatibility/linux-vm-stat-account-shadow-disabled-source-proof.json",
    "bytes": 9331,
    "sha256": "b6b69a1ac5dd5adece4fb485c0eeb5f0e870e5078719c514887efac2d3b6ab6a",
    "git_blob_sha": "44d409526721dbba86b761758732675919c45040"
  },
  {
    "path": "compatibility/linux-vm-stat-account-shadow-enabled-abi.json",
    "bytes": 11125,
    "sha256": "48be44fe1ceaf845ae6b9f244dffbe2b193371ed7fcfd76c1715308bb4a5d46e",
    "git_blob_sha": "79bcad075a754cc63177126fe401d8d1b78c10cc"
  },
  {
    "path": "compatibility/linux-vm-stat-account-shadow-enabled-source-proof.json",
    "bytes": 9338,
    "sha256": "313507f31472f359c2077472e7a389d404d033c69c5f77d5c1db2e573e145cff",
    "git_blob_sha": "376609c97cc0ece0e70222e983948e6fdf8e1970"
  },
  {
    "path": "docs/linux-vm-stat-account-snapshots.md",
    "bytes": 7833,
    "sha256": "bf162cbad6aa83ebb09cfd43bf21f7850dc9c258495b34733732a5ba06c56ff5",
    "git_blob_sha": "bcc3fdfb4cc6ad084fafc5db6fcd8847de004006"
  },
  {
    "path": "validation/linux-vm-stat-account-source-8180/input-manifest.json",
    "bytes": 15560,
    "sha256": "6f846d1c73ade0c26f7288a213febaa8c2e2e8d23288c09cb5d783f8bdaf0794",
    "git_blob_sha": "ac469bb6cb3b97e151b85aaff2ae5d59f9a35114"
  },
  {
    "path": "tools/author_linux_vm_stat_account.py",
    "bytes": 68944,
    "sha256": "328137680f12c716e674f25df31166ba094ed4d53dd336a2e5f4fbdd885e0998",
    "git_blob_sha": "f8faa97e9d457c9afe346bf3c22a593d0d4521db"
  },
  {
    "path": "validation/linux-vm-stat-account-source-8180/static-inspector.js",
    "bytes": 9446,
    "sha256": "7c9fb4557ad77193bee87381ec2039b4f703a1b7f8512e20b7cf6a42d21199f0",
    "git_blob_sha": "eaf3ad48639173d1bae3eb3783ed12c6e0e15811"
  },
  {
    "path": "validation/linux-vm-stat-account-source-8180/static-source-receipt.json",
    "bytes": 97901,
    "sha256": "da5a6cfd0ec6f43208ad04bb54dddf44c3fb6ca7477c77a45ac6c0582fc13e9c",
    "git_blob_sha": "f22f0410e68d779ba160c25dd8da641ccdf4d498"
  },
  {
    "path": "validation/linux-vm-mapping-class-source-8180/inputs/linux/mm/vma.h",
    "bytes": 27806,
    "sha256": "3ec00c6d083d7968d23a5e7801953e161feb3d679c78f74598a7ce3b5c1bac8b",
    "git_blob_sha": "36973abaa015a8747001e7b55930f444019c4d3b"
  },
  {
    "path": "validation/linux-vm-mapping-class-source-8180/inputs/linux/include/linux/mm.h",
    "bytes": 172434,
    "sha256": "c294397b9973040f9431604ad4088c957ac7101c777a8e4be91d0ea3f2a37e80",
    "git_blob_sha": "dd09c438fa23ec8d3980ece2e8d833a3c5598f48"
  },
  {
    "path": "validation/linux-vm-mapping-class-source-8180/inputs/linux/include/linux/mm_types.h",
    "bytes": 65335,
    "sha256": "3f3687985aff94dfa0301edc45158905d13944bed310f3697e65ed61848f0e99",
    "git_blob_sha": "f3e5a2fadbe5b78e61d7fe47392919eac0b1e7bf"
  },
  {
    "path": "validation/linux-vm-mapping-class-source-8180/inputs/linux/arch/x86/include/uapi/asm/bitsperlong.h",
    "bytes": 321,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
    "git_blob_sha": "5d72c84588388793d0d54a21b8252c48af3347d6"
  },
  {
    "path": "validation/linux-vm-mapping-class-source-8180/inputs/linux/arch/x86/Kconfig",
    "bytes": 105882,
    "sha256": "936da05210edf71a42bfb22ff0b7db793f90439f14e8002667e1dddbd69b6a7d",
    "git_blob_sha": "15fd9ec5ecacb76a6dce6a99aaf0808c2e23ff63"
  },
  {
    "path": "validation/linux-vm-mapping-class-source-8180/inputs/linux/arch/parisc/Kconfig",
    "bytes": 9949,
    "sha256": "734e2323f351c60d72ee2d23cc63c046296123019d1399c41b917d8728d1cc22",
    "git_blob_sha": "d3afac2f0d9be9ed99407373dd8281067465d890"
  },
  {
    "path": "validation/linux-vm-mapping-class-source-8180/inputs/linux/mm/mmap.c",
    "bytes": 51299,
    "sha256": "8e51fb1c10fee6943c9edc26b72952137b4098b00cc050ea1e6ade6e27197feb",
    "git_blob_sha": "4bf26b0f1e6e36dc089cfa8abd90b015a943fd77"
  },
  {
    "path": "validation/linux-vm-mapping-class-source-8180/inputs/linux/include/linux/bits.h",
    "bytes": 2901,
    "sha256": "6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c",
    "git_blob_sha": "b7509f15718e620d5508040e84c456c9ce96618f"
  },
  {
    "path": "validation/linux-vm-mapping-class-source-8180/inputs/linux/include/vdso/bits.h",
    "bytes": 209,
    "sha256": "ef5190bae70874421bd1cd564885f483787203cb65485af5104d57991238538b",
    "git_blob_sha": "388b212088ea6a38383918d9d46b82321b11c3d3"
  },
  {
    "path": "validation/linux-vm-mapping-class-source-8180/inputs/linux/include/vdso/const.h",
    "bytes": 196,
    "sha256": "063bec23979bceeb3207d1778776bd86eb44d0f5dd6e30b2b4c39cedc2e32490",
    "git_blob_sha": "94b385ad438d3c0e1f120c89a9147cdbac1166b3"
  },
  {
    "path": "validation/linux-vm-mapping-class-source-8180/inputs/linux/include/uapi/linux/const.h",
    "bytes": 2185,
    "sha256": "806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855",
    "git_blob_sha": "565f309b9df8b158b8c5f91ccec25b55e957480d"
  },
  {
    "path": "validation/linux-vm-mapping-class-source-8180/inputs/hepta/tools/generate_hia_selfhost.py",
    "bytes": 86483,
    "sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0",
    "git_blob_sha": "5a509c2592420c6fcb869be2dc41da2e1630a419"
  },
  {
    "path": "validation/linux-vm-mapping-class-source-8180/inputs/hepta/tools/hia_selfhost_exports.py",
    "bytes": 6932,
    "sha256": "d429d405c30cdfda9c9ed8141591c9803cf2a5670459d7eecf34e85230537382",
    "git_blob_sha": "59d0e454e7c562d962b821b5417b03de64dfaa0b"
  },
  {
    "path": "validation/linux-vm-stat-account-source-8180/inputs/heptakernel/src/disk_init_data_rlimit_snapshot.hepta",
    "bytes": 11830,
    "sha256": "58c4dcf6b7065334667b771da213e9be1ebccc1bac2ae7536209bfcac19feaf7",
    "git_blob_sha": "5f0de1dd78f4189aa21054321212dd1a2181a488"
  },
  {
    "path": "validation/linux-vm-stat-account-source-8180/inputs/heptakernel/compatibility/disk-init-data-rlimit-snapshot-abi.json",
    "bytes": 11904,
    "sha256": "71420ae434d27ca3e7520e59eacf85d8e44041b6a810bafd33f309110724fd48",
    "git_blob_sha": "fd32fc684927f44c08c29aff6b9c3d4f0e9ca898"
  },
  {
    "path": "validation/linux-vm-stat-account-source-8180/inputs/heptakernel/compatibility/hia-link-views-toolchain-lock.json",
    "bytes": 2823,
    "sha256": "2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67",
    "git_blob_sha": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e"
  },
  {
    "path": "validation/linux-vm-stat-account-source-8180/inputs/heptakernel/src/linux_is_data_mapping.hepta",
    "bytes": 556,
    "sha256": "0035958517dbc1456240abb30e64b2ef2fd1fbfc4d19223605539300308ce9bd",
    "git_blob_sha": "56e752e1c854af541b8b8b32c72fe4201ca36f2b"
  },
  {
    "path": "validation/linux-vm-stat-account-source-8180/inputs/heptakernel/compatibility/linux-is-data-mapping-abi.json",
    "bytes": 7959,
    "sha256": "c66a2175104b0aa4b080c2a67b7ca30a8b4af71417c6bf9b802b7d1a7a0d3280",
    "git_blob_sha": "483fcf245c474b732e6cf3868c88d92e51351df8"
  },
  {
    "path": "validation/linux-vm-stat-account-source-8180/inputs/heptakernel/compatibility/linux-is-data-mapping-static-proof.json",
    "bytes": 6768,
    "sha256": "4ed623dd98451480f20ed3c2fd3dd18ef097e66a69de4730d443b1b4f6ddddf7",
    "git_blob_sha": "a66ea7ad62dc7d7e8c82b79b83c18237871a2570"
  },
  {
    "path": "validation/linux-vm-stat-account-source-8180/inputs/heptakernel/src/linux_is_exec_mapping.hepta",
    "bytes": 556,
    "sha256": "84a6244487c4e2f8be5f535cae4102093779e8fa568128abbd462607c08e401f",
    "git_blob_sha": "021beac506326b19fb8aad18e655533b4a21ac70"
  },
  {
    "path": "validation/linux-vm-stat-account-source-8180/inputs/heptakernel/compatibility/linux-is-exec-mapping-abi.json",
    "bytes": 7952,
    "sha256": "5eb3192a1142353b1abff3a36f191cb0b32773487dd45e67f3eb736102a504bf",
    "git_blob_sha": "16cd7edee65ce313240bdccae214443130993ef6"
  },
  {
    "path": "validation/linux-vm-stat-account-source-8180/inputs/heptakernel/compatibility/linux-is-exec-mapping-static-proof.json",
    "bytes": 6764,
    "sha256": "d9d416d295a502c2d1e9e93b77b65f13d9f1547193eab7bb54909191a178ef22",
    "git_blob_sha": "4eab540deba6dd40c722f7e8eb03fd636ea4c223"
  }
]
''')


def need(ok, message):
    if not ok:
        raise ValueError(message)

def identity(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
            "git_blob_sha":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}

def encoded(value):
    return (json.dumps(value,sort_keys=True,indent=2)+"\n").encode()

def regular(path):
    need(stat.S_ISREG(path.lstat().st_mode) and not path.is_symlink(),"not regular")
    return path.read_bytes()

def save(path, raw):
    made=False
    try:
        with path.open("xb") as stream:
            made=True
            need(stream.write(raw)==len(raw),"short write")
        path.chmod(0o600)
        need(regular(path)==raw,"output readback")
    except BaseException:
        if made:
            path.unlink(missing_ok=True)
        raise

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--source-root",type=Path,required=True)
    ap.add_argument("--output",type=Path,required=True)
    args=ap.parse_args()
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
         and not sys.flags.optimize and __debug__,"run Python with -I -S -B")
    root=args.source_root.resolve(strict=True)
    need(not args.output.exists(),"fresh output required")
    args.output.mkdir(parents=True)
    output=args.output.resolve(strict=True)
    own=regular(Path(__file__).resolve(strict=True))
    commands=[]
    retained={}
    source_bytes={}
    result={"schema":"heptakernel.linux-vm-stat-account-author-check.v1",
            "status":"STARTED","python":sys.version,"commands":commands,
            "scope":"Python source-author AST and deterministic generation only.",
            "HIA_source_interpreter_calls":0,"native_compiler_invocations":0,
            "linker_invocations":0,"native_subject_entries":0,"provider_entries":0,
            "native_library_loads":0,"guest_executions":0,"runtime_activation":False}
    failed=None
    try:
        for row in EXPECTED_INPUTS:
            path=root/row["path"]
            raw=regular(path)
            need(identity(raw)=={k:row[k] for k in ("bytes","sha256","git_blob_sha")},
                 "frozen input changed: "+row["path"])
            source_bytes[row["path"]]=raw
        need(len(source_bytes)==33,"complete fixed material set")
        author=root/"tools/author_linux_vm_stat_account.py"
        author_raw=source_bytes["tools/author_linux_vm_stat_account.py"]
        need(identity(author_raw)["sha256"]==AUTHOR_SHA and
             identity(author_raw)["git_blob_sha"]==AUTHOR_BLOB,"exact frozen author")
        tree=ast.parse(author_raw,filename=str(author))
        ast_raw=ast.dump(tree,annotate_fields=True,include_attributes=False).encode()
        ast_report={"schema":"heptakernel.linux-vm-stat-account-author-ast.v1",
                    "status":"PASS","author":identity(author_raw),"python":sys.version,
                    "AST_dump_sha256":hashlib.sha256(ast_raw).hexdigest(),
                    "AST_nodes":sum(1 for _ in ast.walk(tree)),
                    "top_level_functions":[n.name for n in tree.body if isinstance(n,ast.FunctionDef)],
                    "author_executions_in_this_AST_step":0,
                    "HIA_or_native_entries":0}
        save(output/"ast.json",encoded(ast_report))
        for mode in ("write","check"):
            report_path=output/(mode+".json")
            argv=[sys.executable,"-I","-S","-B",str(author),
                  "--root",str(root),"--output-root",str(output/"generated"),
                  "--report",str(report_path)]
            if mode=="check":
                argv.append("--check")
            need(regular(author)==author_raw,"author changed before source-only call")
            command={"mode":mode,"argv":argv,"cwd":str(output),
                     "environment":{"PATH":"","LC_ALL":"C"},
                     "started":False,"timeout_seconds":60}
            commands.append(command)
            stdout=output/(mode+".stdout")
            stderr=output/(mode+".stderr")
            with stdout.open("xb") as out,stderr.open("xb") as err:
                process=subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=out,stderr=err,
                                         cwd=output,env=command["environment"],close_fds=True)
                command["started"]=True
                command["pid"]=process.pid
                try:
                    process.wait(timeout=60)
                except BaseException:
                    process.kill()
                    process.wait()
                    raise
                finally:
                    command["exit_code"]=process.returncode
            stdout.chmod(0o600)
            stderr.chmod(0o600)
            out_raw,err_raw=regular(stdout),regular(stderr)
            command["stdout"]=identity(out_raw)
            command["stderr"]=identity(err_raw)
            need(command["exit_code"]==0 and err_raw==b"","source author failed")
            report_raw=regular(report_path)
            need(out_raw==report_raw,"author stdout/report exact bytes differ")
            report=json.loads(report_raw)
            need(report["status"]=="PASS" and report["mode"]==mode.upper(),
                 "author receipt status/mode")
            need(report["author"]==identity(author_raw),"receipt author identity")
            need(report["generated_file_count"]==8 and report["input_count"]==22,
                 "author inventory counts")
            for k in ("source_interpreter_calls","compiler_invocations","linker_invocations",
                      "native_library_loads","subject_entries","provider_entries","guest_executions"):
                need(report[k]==0,"unexpected component execution claim")
            command["report"]=identity(report_raw)
            for row in report["generated_files"]:
                current=regular(output/"generated"/row["path"])
                need(current==source_bytes[row["path"]],"generated original bytes differ")
            for path in (stdout,stderr,report_path):
                retained[str(path.relative_to(output))]=identity(regular(path))
        for relative,raw in source_bytes.items():
            need(regular(root/relative)==raw,"input final readback changed")
        need(regular(Path(__file__).resolve(strict=True))==own,"runner changed")
        for relative,wanted in retained.items():
            need(identity(regular(output/relative))==wanted,"saved stream/report changed")
        for row in EXPECTED_INPUTS:
            if row["path"].startswith(("src/","compatibility/","docs/")) or row["path"].endswith("/input-manifest.json"):
                candidate=output/"generated"/row["path"]
                if candidate.exists():
                    need(regular(candidate)==source_bytes[row["path"]],"final generated bytes changed")
        result.update(status="PASS",author=identity(author_raw),runner=identity(own),
                      input_files=EXPECTED_INPUTS,input_count=33,
                      input_bytes=sum(len(x) for x in source_bytes.values()),
                      author_processes_started=2,Python_AST_parses=1,
                      generated_product_files=8,
                      all_generated_files_equal_original_frozen_bytes=True,
                      all_inputs_and_retained_outputs_final_byte_readback=True,
                      AST_receipt=identity(regular(output/"ast.json")),
                      retained_files=retained)
    except BaseException as exc:
        failed=exc
        result.update(status="FAIL",error_type=type(exc).__name__,error=str(exc))
    save(output/"report.json",encoded(result))
    if failed is not None:
        raise failed
    print(json.dumps({"status":"PASS","report":identity(regular(output/"report.json")),
                      "author_processes":2,"AST_parses":1,"HIA_calls":0,
                      "native_compiler_calls":0},sort_keys=True))

if __name__=="__main__":
    main()
