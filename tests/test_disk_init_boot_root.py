#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the long-mode entry producer and its typed continuation without executing privileged code."""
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
    require(digest(compiler) == contract.ROOT_COMPILER, "wrong direct entry compiler")
    data = flow.source(True, True, tail=True, root=True)
    raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
    require(raw == run(compiler, input=data, cwd=output, env={"PATH": ""}) and
            digest(compiler) == contract.ROOT_COMPILER, "unstable terminal boot output")
    observed = contract.inspect_object(raw, vector=True, pair=True, tail=True, root=True)
    code = contract.elf(raw)["sections"][".text"]["data"]
    require(code[0x147d:] == contract.tail_wrapper(root=True) and
            [row["target"] for row in observed["relocations"]] ==
            [contract.EARLY, contract.ENTRY, contract.IMAGE, contract.STOP] and
            observed["relocations"][-1]["offset"] == 0x15bf,
            "long entry or provider sequence differs")
    stop = contract.STOP.encode()
    tail = b"tailto " + stop + b"\n"
    target = b"mutbuf,mutbuf,u64,u64) -> () effects(privilege,read,write,trap)"
    entry = b"bootroot(16,4444160,4195008,192)\n"
    tests = [
        (entry, b""), (entry, entry * 2), (entry, entry.replace(b"(", b" (")),
        (entry, entry.replace(b",192", b"")), (entry, entry.replace(b",192", b",192,0")),
        (entry, entry.replace(b",192", b",4294967488")),
        (tail, b""), (tail, tail * 2), (tail, b"tailto " + contract.ENTRY.encode() + b"\n"),
        (target, target.replace(b"()", b"(u64)")), (target, target.replace(b"u64", b"u32")),
        (target, target.replace(b"mutbuf", b"readbuf", 1)), (target, target.replace(b"privilege,", b"")),
        (target, target.replace(b",trap", b"")), (target, target.replace(b",write", b"")),
        (b"-> (u64,u64)", b"-> (u64)"), (b"ret(reason,tag)", b"ret(reason)"),
        (b"  ret(reason,tag)", b'  _ = call(reason,tag) {"function":"' + stop + b'"}\n  ret(reason,tag)'),
    ]
    tests.extend((stop, stop[:i] + b"x" + stop[i + 1:]) for i in range(len(stop)))
    for i, value in enumerate(entry):
        if value in b"0123456789":
            tests.append((entry, entry[:i] + bytes([value ^ 1]) + entry[i+1:]))
    refused = [flow.source(True, True, tail=True), flow.source(True, True), flow.source(True)]
    for old, new in tests:
        require(old in data and old != new, "missing compiler probe")
        refused.append(data.replace(old, new))
    for i, changed in enumerate(refused):
        result = subprocess.run([compiler], cwd=output, input=changed, env={"PATH": ""},
                                capture_output=True, timeout=60)
        require(result.returncode and not result.stdout, f"invalid continuation accepted at {i}")
    offset = raw.index(code)
    changes = 0
    for i in range(0x147d, len(code)):
        altered = bytearray(raw)
        altered[offset + i] ^= 1
        try:
            contract.inspect_object(bytes(altered), vector=True, pair=True, tail=True, root=True)
        except ValueError:
            changes += 1
        else:
            raise AssertionError(f"changed wrapper at {i:#x} accepted")
    return dict(status="PASS", object_sha256=contract.ROOT_OBJECT, refusals=len(refused), altered_bytes=changes,
                external_calls=3, external_tail_jumps=1, privileged_host_executions=0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bootroot-compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(suite(Path(tmp), args.bootroot_compiler), sort_keys=True))
