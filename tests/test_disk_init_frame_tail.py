#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile and inspect the inherited callback return and typed error transfer."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import disk_init_callback_frame as frame
from disk_init_boot_observe import require, run, digest


def suite(output, compiler):
    compiler = compiler.resolve(strict=True)
    contract = frame.contract
    require(digest(compiler) == contract.TAIL_COMPILER, "wrong frame transfer compiler")
    options = dict(observe=True, vector=True, pair=True, direct=True, halt=True)
    data = frame.owner_source(**options, tail=True)
    raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
    require(raw == run(compiler, input=data, cwd=output, env={"PATH": ""}) and
            digest(compiler) == contract.TAIL_COMPILER, "unstable frame transfer output")
    observed = contract.inspect_object(raw, **options, tail=True)
    code = contract.elf(raw)["sections"][".text"]["data"]
    require(code[contract.HALT_OFFSET:] == contract.tail_wrapper() and
            code[contract.HALT_INSTRUCTION:contract.HALT_INSTRUCTION + 4] == bytes.fromhex("fa f4 eb fd") and
            observed["relocations"] == [dict(target=contract.OBSERVER, offset=0x4fa),
                                        dict(target=contract.BRIDGE, offset=0x7ab),
                                        dict(target=contract.EXIT, offset=0x8d6),
                                        dict(target=contract.STOP, offset=0xe2c, kind="tail")],
            "frame transfer or provider sequence differs")
    stop = contract.STOP.encode()
    guard = b"failto " + stop + b"\n"
    target = b"mutbuf,mutbuf,u64,u64) -> () effects(privilege,read,write,trap)"
    tests = [
        (guard, b""), (guard, guard * 2), (guard, b"failto " + contract.OBSERVER.encode() + b"\n"),
        (target, target.replace(b"()", b"(u64)")), (target, target.replace(b"u64", b"u32")),
        (target, target.replace(b"mutbuf", b"readbuf", 1)), (target, target.replace(b"privilege,", b"")),
        (target, target.replace(b",trap", b"")), (target, target.replace(b",write", b"")),
        (b"-> (u64,u64)", b"-> (u64)"), (b"ret(recovery,code)", b"ret(recovery)"),
        (b"  ret(recovery,code)", b'  _ = call(recovery,code) {"function":"' + stop + b'"}\n  ret(recovery,code)'),
        (b"trap halt", b"trap invalid"), (b"failto ", b"tailto "),
    ]
    tests.extend((stop, stop[:i] + b"x" + stop[i + 1:]) for i in range(len(stop)))
    refused = [frame.owner_source(**options)]
    for old, new in tests:
        require(old in data and old != new, "missing compiler probe")
        refused.append(data.replace(old, new))
    for i, changed in enumerate(refused):
        result = subprocess.run([compiler], cwd=output, input=changed, env={"PATH": ""},
                                capture_output=True, timeout=60)
        require(result.returncode and not result.stdout, f"invalid frame transfer accepted at {i}")
    return dict(status="PASS", object_sha256=contract.TAIL_OBJECT, refusals=len(refused),
                external_calls=3, external_tail_jumps=1, privileged_host_executions=0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--frametail-compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(suite(Path(tmp), args.frametail_compiler), sort_keys=True))
