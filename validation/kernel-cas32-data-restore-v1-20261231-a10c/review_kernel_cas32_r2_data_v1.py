#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent byte/data recount of retained CAS32 r2; no producer execution."""
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit("CAS32 independent data review requires assertions")
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob_sha1": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def read_json(path):
    return json.loads(path.read_bytes())

def lines(path):
    return [json.loads(x) for x in path.read_bytes().splitlines()] if path.exists() else []

def elf_text_f0(raw):
    h = struct.unpack_from("<16sHHIQQQIHHHHHH", raw)
    assert h[0][:6] == b"\x7fELF\x02\x01" and h[2] == 62 and h[11] == 64
    sections = [struct.unpack_from("<IIQQQQIIQQ", raw, h[6] + i * h[11]) for i in range(h[12])]
    s = sections[h[13]]
    names = raw[s[4]:s[4] + s[5]]
    text_index = next(i for i, v in enumerate(sections)
                      if names[v[0]:].split(b"\0", 1)[0] == b".text")
    t = sections[text_index]
    text = raw[t[4]:t[4] + t[5]]
    f0s = []
    for s in sections:
        if s[1] != 2:
            continue
        assert s[9] == 24 and s[5] % 24 == 0
        st = sections[s[6]]
        strings = raw[st[4]:st[4] + st[5]]
        for off in range(s[4], s[4] + s[5], 24):
            name, info, other, ndx, value, size = struct.unpack_from("<IBBHQQ", raw, off)
            if strings[name:].split(b"\0", 1)[0] == b"f0":
                assert ndx == text_index and info & 15 == 2 and size > 0
                rel = value - t[3]
                assert 0 <= rel and rel + size <= len(text)
                f0s.append((rel, size))
    assert len(f0s) == 1
    return text, f0s[0]

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--provider", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    assert a.provider.is_absolute() and a.output.is_absolute() and not a.output.exists()
    qraw = (a.provider / "qualification.json").read_bytes()
    assert hashlib.sha256(qraw).hexdigest() == "28c591f7e81a72615fb629f32099f9376557676a047623236411fd3fb0deaad7"
    q = json.loads(qraw)
    assert q["status"] == "PASS" and q["native_qualified"] is True
    assert q["profile"] == "hepta.hia.program.kcas32.v1"
    input_identities = {}
    for name, claimed in q["source_inputs"].items():
        actual = identity((a.provider / "inputs" / name).read_bytes())
        assert actual == claimed
        input_identities[name] = actual
    assert len(input_identities) == 6
    compiler = (a.provider / "compiler").read_bytes()
    assert identity(compiler) == q["compiler"]
    for n in range(1, 4):
        assert (a.provider / "bin" / ("compiler-c" + str(n))).read_bytes() == compiler
    raw_images = [(a.provider / "bin" / ("B" + str(n) + ".image.bin")).read_bytes()
                  for n in range(1, 4)]
    assert raw_images[0] == raw_images[1] == raw_images[2]
    assert identity(raw_images[0]) == q["raw_image"]
    counts = Counter(c["category"] for c in q["commands"]
                     if c["process_started"] and c["returncode"] is not None)
    assert counts["compiler"] == 42 and counts["c_compiler"] == 3 and counts["observer"] == 3
    native = {}
    expected_returns = {"correct": 8528, "missing-zero-extension": 6, "missing-alignment-guard": 337}
    for name, expected in expected_returns.items():
        d = a.provider / "native" / name
        artifacts = d / "artifacts"
        s = read_json(artifacts / "summary.json")
        seq = lines(artifacts / "sequential.jsonl")
        misalign = lines(artifacts / "misaligned.jsonl")
        assert len(seq) == s["sequential_native_returns"]
        assert [x["id"] for x in seq] == list(range(len(seq)))
        child_returns = sum(x["returned"] for x in misalign)
        assert child_returns == s["unexpected_child_returns"]
        thread_records = []
        successful_old = {}
        raw_count = 0
        failure_count = 0
        for thread in lines(artifacts / "parallel.jsonl"):
            phase, tid, base = thread["phase"], thread["thread"], thread["base"]
            calls = (artifacts / ("parallel-%d-thread-%d.calls.bin" % (phase, tid))).read_bytes()
            assert len(calls) % 40 == 0
            returns = len(calls) // 40
            success = 0
            for i, (index, expected_wire, desired_wire, observed, won) in enumerate(
                    struct.iter_unpack("<5Q", calls)):
                assert index == i and observed <= 0xffffffff and won in (0, 1)
                assert won == int(observed == (expected_wire & 0xffffffff))
                assert desired_wire & 0xffffffff == ((expected_wire & 0xffffffff) + 1) & 0xffffffff
                if won:
                    success += 1
                    successful_old.setdefault(phase, []).append(observed)
            failures = returns - success
            assert returns == thread["returns"] and success == thread["successes"] == 1024
            assert failures == thread["failures"] and thread["error"] == 0
            thread_records.append({"phase": phase, "thread": tid, "base": base,
                                   "returns": returns, "successes": success, "failures": failures,
                                   "calls": identity(calls)})
            raw_count += returns
            failure_count += failures
        for phase, old in successful_old.items():
            base = [0x7ffff800, 0xfffff800][phase]
            assert len(old) == 4096
            assert sorted(old) == sorted((base + i) & 0xffffffff for i in range(4096))
        total = len(seq) + child_returns + raw_count
        assert total == expected == s["native_returns"] == q["native"][name]["native_returns"]
        assert raw_count == s["parallel_native_returns"]
        saved_reader = (d / "readback.json").read_bytes()
        assert identity(saved_reader) == q["native"][name]["readback"]
        subject = (d / "subject.o").read_bytes()
        linked = (d / "observer").read_bytes()
        assert identity(subject) == q["native"][name]["object"]
        assert identity(linked) == q["native"][name]["executable"]
        text, (object_f0, object_size) = elf_text_f0(subject)
        linked_text, (linked_f0, linked_size) = elf_text_f0(linked)
        start = linked_f0 - object_f0
        assert start >= 0 and linked_text[start:start + len(text)] == text
        assert object_size == linked_size and (d / "subject.text").read_bytes() == text
        native[name] = {"native_returns": total, "sequential_returns": len(seq),
                        "unexpected_child_returns": child_returns, "parallel_returns": raw_count,
                        "observed_parallel_failed_cas_returns": failure_count,
                        "parallel_threads": thread_records,
                        "saved_reader_identity_equal": True,
                        "object_and_linked_executable_identities_equal": True,
                        "linked_complete_subject_text_equal_by_f0_symbol": True,
                        "f0_bytes": object_size, "subject_text_bytes": len(text),
                        "raw_artifact_files": len(list(artifacts.iterdir())),
                        "observed_status": s["status"], "observed_failure": s["failure"]}
    assert sum(n["native_returns"] for n in native.values()) == 8871
    report = {"schema": "heptakernel.cas32-r2-independent-data-review.v1", "status": "PASS",
              "qualification": identity(qraw), "provider": str(a.provider),
              "six_source_inputs": input_identities,
              "compiler": identity(compiler), "c1_c2_c3_compiler_bytes_equal": True,
              "raw_image": identity(raw_images[0]), "b1_b2_b3_bytes_equal": True,
              "historical_completed_command_categories": dict(counts),
              "native": native, "historical_native_returns_total": 8871,
              "parallel_contention_retry_observed": False,
              "full_pages_and_command_chain": "Checked by the original frozen validator during guarded restore; this independent recount separately checks raw call records, source identities, and linked subject bytes.",
              "new_compiler_invocations": 0, "new_native_subject_invocations": 0,
              "new_subprocesses": 0, "guest_executions": 0,
              "full_linux_acceptance": "HOLD", "runtime_integrated": False,
              "scope": "Data review of the already executed r2 qualification, not a new qualification."}
    out = (json.dumps(report, indent=2, sort_keys=True) + "\n").encode()
    a.output.write_bytes(out)
    print(json.dumps({"status": "PASS", "native_returns": expected_returns,
                      "historical_native_returns_total": 8871,
                      "new_native_subject_invocations": 0, "report": identity(out)}, sort_keys=True))

if __name__ == "__main__":
    main()

