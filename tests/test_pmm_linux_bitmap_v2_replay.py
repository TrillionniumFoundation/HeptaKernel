#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Refusal controls for the actual-return PMM guest evidence reader."""
from __future__ import annotations
import argparse
import copy
import ctypes
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import test_pmm_linux_bitmap_v2_qemu as campaign
import pmm_linux_bitmap_v2_trace as trace


def run(build_directory, execution_directory):
    build = trace.read_json((build_directory / "report.json").read_bytes())
    execution = trace.read_json((execution_directory / "report.json").read_bytes())
    def forbidden(*args, **kwargs):
        raise RuntimeError("Saved replay attempted to compile, load, or call a subject")
    campaign.native.build = forbidden
    campaign.native.Loaded = forbidden
    ctypes.CDLL = forbidden
    passed = campaign.replay(build, execution_directory)
    controls = []
    def reject(label, function):
        try:
            function()
        except (AssertionError, ValueError, KeyError, FileNotFoundError, TypeError) as error:
            controls.append(dict(name=label, status="REFUSED", error=type(error).__name__))
        else:
            raise AssertionError("Evidence reader accepted control: " + label)
    reject("duplicate-json-key", lambda: trace.read_json('{"status":"FAIL","status":"PASS"}'))
    reject("nonfinite-json-number", lambda: trace.read_json('{"count":NaN}'))
    for field in ("source_inputs", "artifacts", "builds", "images"):
        changed = copy.deepcopy(build)
        changed[field] = [] if field == "images" else {}
        reject("missing-build-" + field, lambda changed=changed: campaign.verify_build(changed))
    for field in ("artifacts", "prelink"):
        changed = copy.deepcopy(build["builds"]["native"])
        changed[field] = {}
        reject("missing-native-" + field, lambda changed=changed: campaign.bound_native_build(
            changed, build_directory / "native-build", campaign.SOURCE))
    for label, mutate in (
        ("missing-guest-runs", lambda value: value.update(runs=[])),
        ("duplicate-machine", lambda value: value["runs"][1].update(machine="pc", memory="32M")),
        ("wrong-qemu-command", lambda value: value["runs"][0]["command"].__setitem__(4, "host")),
        ("aliased-stdout", lambda value: value["runs"][0]["stdout"].update(
            path=value["runs"][1]["stdout"]["path"])),
        ("invented-call-count", lambda value: value.update(positive_allocator_calls=461)),
        ("boolean-call-count", lambda value: value.update(positive_allocator_calls=True)),
        ("invented-physical-count", lambda value: value.update(positive_page_verifications=507)),
        ("changed-qemu-identity", lambda value: value["qemu"].update(sha256="0" * 64)),
        ("changed-launcher-length", lambda value: value["launcher"].update(bytes=1)),
        ("missing-negative-boot", lambda value: value["runs"].pop()),
        ("false-default-adoption", lambda value: value.update(default_kernel_installed=True)),
    ):
        changed = copy.deepcopy(execution); mutate(changed)
        reject(label, lambda changed=changed: campaign.verify_execution(build, execution_directory, changed))
    raw = (execution_directory / "native-pc.stdout").read_bytes()
    width = 1 + 16 + 32 + 24 + len(trace.original.make_cases()[0]) + len(trace.GUARDS)
    mutations = {
        "missing-e820": raw[1:],
        "truncated-return": raw[:100],
        "extra-trailer-byte": raw + b"\x00",
        "dropped-return": raw[:1] + raw[1+width:],
        "reordered-returns": raw[:1] + raw[1+width:1+2*width] + raw[1:1+width] + raw[1+2*width:],
        "wrong-success-marker": raw[:-1] + b"R",
    }
    for name, offset in (("changed-status", 10), ("changed-request", 18), ("changed-reply", 50),
                         ("changed-state", 74), ("changed-guard", width - 1)):
        changed = bytearray(raw); changed[offset] ^= 1
        mutations[name] = bytes(changed)
    for label, changed in mutations.items():
        reject(label, lambda changed=changed: trace.verify(changed, "native"))
    changed = bytearray(raw[:1+width]); changed[18] ^= 1
    changed = bytes(changed) + b"F" + struct.pack("<2Q", 30, 0)
    reject("interval-control-unrelated-request-failure",
           lambda: trace.verify(changed, "skips-interval-validation-detected"))
    for variant in ("physical-corruption-detected", "reuse-skipped-fill-detected"):
        raw = (execution_directory / (variant + "-pc.stdout")).read_bytes()
        changed = raw[:-16] + struct.pack("<Q", 250) + raw[-8:]
        reject(variant + "-exception", lambda changed=changed, variant=variant: trace.verify(changed, variant))
        changed = raw[:-16] + struct.pack("<Q", 90) + raw[-8:]
        reject(variant + "-observer-state-failure",
               lambda changed=changed, variant=variant: trace.verify(changed, variant))
        changed = raw[:-8] + struct.pack("<Q", struct.unpack("<Q", raw[-8:])[0] - 1)
        reject(variant + "-wrong-lifetime", lambda changed=changed, variant=variant: trace.verify(changed, variant))
    return dict(status="PASS", baseline=passed, refusal_controls=controls, refusal_count=len(controls),
                new_guest_boots=0, new_subject_compiles=0, new_subject_calls=0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--execution", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    result = run(args.build.resolve(), args.execution.resolve())
    text = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(text)
    print(json.dumps({key: result[key] for key in ("status", "refusal_count", "new_guest_boots", "new_subject_calls")}))


if __name__ == "__main__":
    main()
