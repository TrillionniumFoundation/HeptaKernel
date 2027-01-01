#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check saved times observations with loading/compilation blocked."""
from __future__ import annotations
import argparse
import contextlib
import copy
import ctypes
import json
import os
from pathlib import Path
import sys
from unittest import mock
if sys.flags.optimize or not __debug__:
    raise SystemExit("Saved times qualification requires assertions")
sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_task_times_values_v1_native as subject
native = subject.native

def deny(*args, **kwargs):
    raise AssertionError("Saved replay attempted target execution or compilation")

def check(report_path, output):
    report_path, output = Path(report_path).resolve(), Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    original = report_path.read_bytes()
    report = json.loads(original)
    decoder = Path(report["build"]["stack"]["decoder"]["path"]).resolve()
    processes = []
    def audit(event, args):
        if event == "ctypes.dlopen" or event in ("os.fork", "os.forkpty", "os.exec"):
            deny()
        if event == "subprocess.Popen":
            executable, argv = args[:2]
            assert Path(executable).resolve() == decoder, ("Non-decoder subprocess", argv)
            processes.append(list(argv))
    sys.addaudithook(audit)
    with contextlib.ExitStack() as blocked:
        for target, name in ((ctypes, "CDLL"), (subject, "load"), (subject, "invoke"),
                             (subject, "protected_call"), (native, "build"),
                             (native.linking.strict, "compile_twice"), (native.linking, "admit_and_link")):
            blocked.enter_context(mock.patch.object(target, name, deny))
        receipt = subject.replay(report_path)
        assert receipt["new_subject_calls"] == receipt["new_library_loads"] == receipt["new_compiler_invocations"] == 0
        ordinary = [json.loads(line) for line in Path(report["observed"]["path"]).read_bytes().splitlines()]
        retained = json.loads(Path(report["retained"]["path"]).read_bytes())
        protected = json.loads(Path(report["protected"]["path"]).read_bytes())
        controls = json.loads(Path(report["controls"]["path"]).read_bytes())
        candidates = []
        wrong = copy.deepcopy(ordinary)
        wrong[0]["observed_status"] = str(1 << 32)
        candidates.append(("full-width-status", "observed", wrong))
        wrong = copy.deepcopy(ordinary)
        raw = bytearray.fromhex(wrong[0]["observed_hex"]); raw[32] ^= 1
        wrong[0]["observed_hex"] = raw.hex()
        candidates.append(("clock-byte", "observed", wrong))
        wrong = copy.deepcopy(ordinary)
        raw = bytearray.fromhex(wrong[0]["after_envelopes"][0]); raw[subject.GUARD + 8] ^= 1
        wrong[0]["after_envelopes"][0] = raw.hex()
        candidates.append(("readonly-envelope", "observed", wrong))
        candidates.append(("missing-observation", "observed", ordinary[:-1]))
        wrong = copy.deepcopy(retained)
        wrong[1]["prior_hex"] = ordinary[0]["prior_hex"]
        candidates.append(("retained-continuity", "retained", wrong))
        wrong = copy.deepcopy(protected)
        wrong[0]["edge"] = "tail"
        candidates.append(("protected-edge", "protected", wrong))
        wrong = copy.deepcopy(controls)
        wrong["provider-full-width-refusal"]["observations"][0]["observed_status"] = "0"
        candidates.append(("provider-status-truncation", "controls", wrong))
        wrong = copy.deepcopy(report["build"])
        wrong["graph"]["prelink"]["code"] = 1
        candidates.append(("failed-admission-code", "build", wrong))
        refusals = []
        for label, field, value in candidates:
            directory = output / label
            directory.mkdir()
            changed = copy.deepcopy(report)
            data = ((b"".join((json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n").encode()
                              for row in value)) if field == "observed" else
                    (json.dumps(value, indent=2, sort_keys=True) + "\n").encode())
            sidecar = directory / ("observed.jsonl" if field == "observed" else field + ".json")
            sidecar.write_bytes(data)
            if field == "build":
                changed[field] = value
            else:
                changed[field] = native.identity(sidecar)
            candidate = directory / "report.json"
            native.write_json(candidate, changed)
            try:
                subject.replay(candidate)
            except AssertionError:
                refusals.append(label)
            else:
                raise AssertionError("Altered saved observations accepted: " + label)
        assert len(refusals) == len(candidates) == 8
        assert report_path.read_bytes() == original
        for field in ("plan", "observed", "retained", "protected", "controls"):
            assert native.identity(report[field]["path"]) == report[field]
    result = dict(schema="heptakernel.task-times-values-v1.saved-controls.v1", status="PASS",
                  original_report=native.identity(report_path), replay=receipt,
                  semantic_corruption_controls=refusals, negative_controls_rehash_their_changed_sidecars=True,
                  original_observations_unchanged=True, decoder_processes=processes,
                  subject_calls=0, library_loads=0, compiler_invocations=0)
    native.write_json(output / "report.json", result)
    return result

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = check(args.report, args.output)
    print(json.dumps(dict(status=report["status"], semantic_corruption_controls=len(report["semantic_corruption_controls"]),
                          decoder_processes=len(report["decoder_processes"]), subject_calls=0, library_loads=0,
                          compiler_invocations=0), sort_keys=True))
if __name__ == "__main__":
    main()
