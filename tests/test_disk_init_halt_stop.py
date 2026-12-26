#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile the no-return stop ABI and reject incompatible programs without executing it."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import disk_init_faultcall as owner
from disk_init_boot_observe import require


def suite(directory, compiler):
    obj = owner.compile_owner(directory, compiler, vector=True, halt=True)
    raw = obj.read_bytes()
    contract = owner.contract
    admitted = contract.inspect_object(raw, vector=True, halt=True)
    parsed = contract.elf(raw)
    code = parsed["sections"][".text"]["data"]
    require(parsed["symbols"][contract.SYMBOL]["value"] == contract.PRIVATE_OFFSET and
            code[contract.PRIVATE_OFFSET:] == contract.transfer_wrapper() and
            code[contract.HALT_OFFSET:contract.HALT_OFFSET + 4] == bytes.fromhex("fa f4 eb fd") and
            [row["target"] for row in admitted["relocations"]] == [contract.CAPTURE, contract.REPORT],
            "tail export or terminal differs")
    data = owner.source(True, halt=True)
    substitutions = [
        (b"trap halt", b"ret()"),
        (b"trap halt", b"trap halted"),
        (b"ret(valid)", b"trap halt"),
        (b"-> () effects", b"-> (u64) effects"),
        (b"observation:mutbuf,status:u64", b"observation:readbuf,status:u64"),
        (b"status:u64,returned:u64) -> ()", b"status:u32,returned:u64) -> ()"),
        (b"returned:u64) -> ()", b"returned:u32) -> ()"),
        (b"-> () effects(privilege,read,write,trap)", b"-> () effects(read,write,trap)"),
        (b"-> () effects(privilege,read,write,trap)", b"-> () effects(privilege,read,write)"),
    ]
    for name in (contract.CAPTURE, contract.REPORT):
        encoded = name.encode()
        substitutions.extend((encoded, encoded[:i] + b"x" + encoded[i + 1:]) for i in range(len(encoded)))
    refused = [owner.source(True), owner.source(False)]
    for old, new in substitutions:
        require(old in data and new != old, "invalid rejection probe")
        refused.append(data.replace(old, new))
    for index, changed in enumerate(refused):
        result = subprocess.run([compiler.resolve()], input=changed, cwd=directory, env={"PATH": ""},
                                capture_output=True, timeout=60)
        require(result.returncode != 0 and not result.stdout, f"accepted stop program {index}")
    return dict(status="PASS", object_sha256=sha256(raw).hexdigest(), refusals=len(refused),
                exported_result_count=0, return_addresses=0, privileged_host_executions=0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--haltstop-compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(suite(Path(tmp), args.haltstop_compiler), sort_keys=True))
