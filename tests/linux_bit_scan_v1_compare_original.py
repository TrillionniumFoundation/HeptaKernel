#!/usr/bin/env python3
"""Compare all actual HIA observations to a separately compiled locked Linux oracle."""
from __future__ import annotations
import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
from collections import Counter

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tests"))
import linux_time64_native as native
import linux_bit_scan_v1_cases as cases
import linux_bit_scan_v1_reference as reference

LOCK=ROOT/"compatibility/native-linux-bit-scan-v1-linux-source-lock.json"
ORACLE=ROOT/"tests/linux_bit_scan_v1_linux_oracle.c"
SHIM=ROOT/"tests/fixtures/linux_bit_scan_v1_oracle/asm/types.h"

def sha(path):
    raw=Path(path).read_bytes()
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}

def checked_linux():
    lock=json.loads(LOCK.read_bytes())
    assert lock["commit"]=="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
    for row in lock["files"]:
        p=ROOT/row["local_path"]
        assert p.resolve()==p and p.is_file() and not p.is_symlink()
        raw=p.read_bytes()
        assert sha(p)=={"bytes":row["bytes"],"sha256":row["sha256"]}
        assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==row["git_blob"]
    return lock

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host-report",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    native.COMPONENTS["bit_scan"]="linux_bit_scan_v1"
    host=args.host_report.resolve(strict=True)
    # Reuse the existing strict saved replay (no native or decoder call).
    replay=native.verify_host(host)
    report=json.loads(host.read_bytes())
    assert report["component"]=="bit_scan" and report["status"]=="PASS"
    assert report["alignments"]==[0]
    raw_native=host.parent/"observations.jsonl"
    rows=[json.loads(line) for line in raw_native.read_text().splitlines()]
    expected=list(cases.selected_cases())
    assert len(rows)==len(expected)==replay["rechecked_calls"]
    lock=checked_linux()
    out=args.output.resolve()
    out.mkdir(parents=True,exist_ok=False)
    cc=Path(shutil.which("gcc") or "").resolve()
    assert cc.is_file()
    shared=out/"original_linux_bit_scan.so"
    cmd=[str(cc),"-std=gnu11","-O2","-fPIC","-shared","-Wall","-Wextra","-Werror",
         "-I",str(ROOT),"-I",str(SHIM.parents[1]),str(ORACLE),"-o",str(shared)]
    r=subprocess.run(cmd,capture_output=True,timeout=120,check=False)
    (out/"compiler.stdout").write_bytes(r.stdout);(out/"compiler.stderr").write_bytes(r.stderr)
    assert r.returncode==0 and not r.stderr
    library=ctypes.CDLL(str(shared))
    funcs={}
    for name in reference.EXPORTS:
        f=getattr(library,name);f.argtypes=[ctypes.c_uint64];f.restype=ctypes.c_uint64
        funcs[name]=f
    counts=Counter();digest=hashlib.sha256()
    result_data=out/"original_vs_hia.jsonl"
    with result_data.open("x") as stream:
        for obs,case in zip(rows,expected):
            assert obs["id"]==case["id"] and obs["entry"]==case["entry"]
            value=case["args"][0]
            assert obs["arguments"]==[{"word":value}]
            original=int(funcs[case["entry"]](value))
            python_expected=reference.evaluate(case["entry"],value)
            assert original==obs["result"]==python_expected,case["id"]
            data={"id":case["id"],"entry":case["entry"],"word":value,
                  "linux_original":original,"hia_native":obs["result"],"python_reference":python_expected}
            line=json.dumps(data,sort_keys=True,separators=(",",":"))+"\n"
            stream.write(line);digest.update(line.encode())
            counts[case["entry"]]+=1
    checked_linux()
    assert digest.hexdigest()==sha(result_data)["sha256"]
    result={"schema":"heptakernel.bit-scan-linux-native-differential.v1","status":"PASS",
            "pinned_linux_commit":lock["commit"],"native_host_report":sha(host),
            "native_observations":sha(raw_native),"original_compiler":sha(cc),
            "original_oracle_source":sha(ORACLE),"original_type_shim":sha(SHIM),
            "original_oracle_library":sha(shared),"original_compile_exit":r.returncode,
            "original_calls":len(expected),"native_calls_already_observed":len(rows),
            "new_hia_calls_in_this_crosscheck":0,"counts_by_export":dict(counts),
            "comparison_rows":sha(result_data),"exact_word_mismatches":0,
            "saved_native_replay_calls":replay["rechecked_calls"],
            "default_runtime_integrated":False,"full_linux_acceptance":"HOLD"}
    (out/"summary.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    print(json.dumps(result,sort_keys=True))

if __name__=="__main__":
    main()
