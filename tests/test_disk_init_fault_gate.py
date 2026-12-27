#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile the IST1 contract and reject incorrect input geometry."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import disk_init_faultcall as stop
from disk_init_boot_observe import require, run, digest


def suite(output, compiler):
    contract = stop.contract
    compiler = compiler.resolve(strict=True)
    require(digest(compiler) == contract.GATE_COMPILER, "wrong fault gate compiler")
    source = stop.source(True, halt=True, gate=True)
    raw = run(compiler, input=source, cwd=output, env={"PATH": ""})
    require(raw == run(compiler, input=source, cwd=output, env={"PATH": ""}) and
            digest(compiler) == contract.GATE_COMPILER, "fault gate reproduction differs")
    observed = contract.inspect_object(raw, vector=True, halt=True, gate=True)
    parsed = contract.elf(raw)
    code = parsed["sections"][".text"]
    start = contract.PRIVATE_OFFSET
    require(parsed["symbols"][contract.SYMBOL]["value"] == start and
            code["data"][start:] == contract.transfer_wrapper(gate=True) and
            observed["relocations"] == [dict(target=contract.CAPTURE, offset=0x38e),
                                        dict(target=contract.REPORT, offset=0xa79)],
            "fault gate export or imports changed")
    arguments = [0x441000, 56, 0x400070, 512, 0x4c14a0, 16]

    def gate(values):
        return ("istgate(" + ",".join(map(str, values)) + ")\n").encode()

    declaration = gate(arguments)
    require(source.count(declaration) == 1, "unexpected IST1 declaration")
    refused = [stop.source(True, halt=True), source.replace(declaration, b""),
               source.replace(declaration, declaration * 2),
               source.replace(declaration, gate(arguments + [0])),
               source.replace(declaration, gate(arguments[:-1])),
               source.replace(b"trap halt", b"ret()"),
               source.replace(b"-> () effects", b"-> (u64) effects"),
               source.replace(b"effects(privilege,read,write,trap) entry(start)",
                              b"effects(read,write,trap) entry(start)", 1)]
    for index, value in enumerate(arguments):
        for changed in (0, value - 8, value + 8, value ^ (1 << 32), (1 << 64) - 1):
            values = arguments.copy()
            values[index] = changed
            refused.append(source.replace(declaration, gate(values)))
    for i, candidate in enumerate(refused):
        require(candidate != source, "empty compiler probe")
        trial = subprocess.run([compiler], input=candidate, capture_output=True, timeout=60,
                               cwd=output, env={"PATH": ""})
        require(trial.returncode and not trial.stdout, f"invalid IST1 contract accepted at {i}")
    rejected = 0
    for i in range(contract.GATE_SIZE):
        changed = bytearray(raw)
        changed[code["offset"] + start + i] ^= 1
        try:
            contract.inspect_object(bytes(changed), vector=True, halt=True, gate=True)
        except ValueError:
            rejected += 1
    require(rejected == contract.GATE_SIZE, "gate mutation survived")
    return dict(status="PASS", object_sha256=contract.GATE_OBJECT, refusals=len(refused),
                changed_gate_bytes=rejected, private_provider_calls=2, privileged_host_executions=0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--faultgate-compiler", required=True, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temporary:
        print(json.dumps(suite(Path(temporary), args.faultgate_compiler), sort_keys=True))
