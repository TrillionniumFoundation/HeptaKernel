#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the terminal boot producer and its typed continuation without executing privileged code."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_bootflow as flow
from disk_init_boot_observe import require, run, digest


def suite(output, compiler):
    compiler = compiler.resolve(strict=True)
    contract = flow.contract
    require(digest(compiler) == contract.TAIL_COMPILER, "wrong boot tail compiler")
    data = flow.source(True, True, tail=True)
    raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
    require(raw == run(compiler, input=data, cwd=output, env={"PATH": ""}) and
            digest(compiler) == contract.TAIL_COMPILER, "unstable terminal boot output")
    observed = contract.inspect_object(raw, vector=True, pair=True, tail=True)
    code = contract.elf(raw)["sections"][".text"]["data"]
    require(code[0x147d:] == contract.tail_wrapper() and
            [row["target"] for row in observed["relocations"]] ==
            [contract.EARLY, contract.ENTRY, contract.IMAGE, contract.STOP] and
            observed["relocations"][-1]["offset"] == 0x15a1,
            "boot tail or provider sequence differs")
    stop = contract.STOP.encode()
    tail = b"tailto " + stop + b"\n"
    target = b"mutbuf,mutbuf,u64,u64) -> () effects(privilege,read,write,trap)"
    tests = [
        (tail, b""), (tail, tail * 2), (tail, b"tailto " + contract.ENTRY.encode() + b"\n"),
        (target, target.replace(b"()", b"(u64)")), (target, target.replace(b"u64", b"u32")),
        (target, target.replace(b"mutbuf", b"readbuf", 1)), (target, target.replace(b"privilege,", b"")),
        (target, target.replace(b",trap", b"")), (target, target.replace(b",write", b"")),
        (b"-> (u64,u64)", b"-> (u64)"), (b"ret(reason,tag)", b"ret(reason)"),
        (b"  ret(reason,tag)", b'  _ = call(reason,tag) {"function":"' + stop + b'"}\n  ret(reason,tag)'),
    ]
    tests.extend((stop, stop[:i] + b"x" + stop[i + 1:]) for i in range(len(stop)))
    refused = [flow.source(True, True), flow.source(True)]
    for old, new in tests:
        require(old in data and old != new, "missing compiler probe")
        refused.append(data.replace(old, new))
    for i, changed in enumerate(refused):
        result = subprocess.run([compiler], cwd=output, input=changed, env={"PATH": ""},
                                capture_output=True, timeout=60)
        require(result.returncode and not result.stdout, f"invalid continuation accepted at {i}")
    return dict(status="PASS", object_sha256=contract.TAIL_OBJECT, refusals=len(refused),
                external_calls=3, external_tail_jumps=1, privileged_host_executions=0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--boottail-compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(suite(Path(tmp), args.boottail_compiler), sort_keys=True))
