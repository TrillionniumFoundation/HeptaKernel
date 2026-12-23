#!/usr/bin/env python3
"""Read completed LP64 source26 bytes and integer JSON only; never import project code."""
import hashlib
import json
from pathlib import Path
import stat
import sys

B = Path("/home/qian-qi/.heptakernel-active-6caa/linux-jiffies-word-units-hz-source-r1")
P = Path("/home/qian-qi/.heptakernel-active-6caa/linux-jiffies-word-units-hz-actual-peer-r1")
assert len(sys.argv) == 2 and len(sys.argv[1]) == 64
REPORT_SHA = sys.argv[1]
assert all(c in "0123456789abcdef" for c in REPORT_SHA)
FIELDS = ("bytes", "sha256", "git_blob", "mode")
FORBIDDEN = []
def barrier(event, args):
    if (event in ("subprocess.Popen", "os.system", "os.fork", "os.forkpty",
                  "os.posix_spawn", "os.posix_spawnp") or
            event.startswith(("os.exec", "os.spawn", "ctypes.", "socket."))):
        FORBIDDEN.append({"event": event, "args": repr(args)})
        raise PermissionError("read-only data peer forbids execution")
sys.addaudithook(barrier)
assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode

def identity(raw, mode):
    return {"bytes": len(raw), "mode": mode, "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}
def stamp(path):
    st = path.lstat()
    assert path.is_absolute() and path.resolve() == path
    assert stat.S_ISREG(st.st_mode) and st.st_nlink == 1
    return tuple(getattr(st, name) for name in
                 ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns"))
def read(path):
    before = stamp(path)
    raw = path.read_bytes()
    assert stamp(path) == before
    return raw, identity(raw, stat.S_IMODE(before[2]))
def pins(root, expected):
    found = {}
    for path in sorted(root.rglob("*")):
        st = path.lstat()
        assert not stat.S_ISLNK(st.st_mode)
        if stat.S_ISDIR(st.st_mode):
            continue
        assert stat.S_ISREG(st.st_mode)
        relative = path.relative_to(root).as_posix()
        raw, found[relative] = read(path)
    assert found == expected
    return found
def unique(pairs):
    result = {}
    for key, value in pairs:
        assert key not in result
        result[key] = value
    return result
def no_float(value):
    raise ValueError("unexpected noninteger numeric carrier in source evidence: " + value)
def parse(raw):
    return json.loads(raw, object_pairs_hook=unique, parse_float=no_float, parse_constant=no_float)
def observed(row):
    mask = (1 << 64) - 1
    assert set(("before", "after", "expected_after", "return", "expected_return",
                "view_offset_bytes", "output_bytes", "arguments", "alignment_offset",
                "case_unchanged", "execution")) <= set(row)
    before, after, expected = (bytes.fromhex(row[k]) for k in ("before", "after", "expected_after"))
    length, offset, alignment = (row[k] for k in ("output_bytes", "view_offset_bytes", "alignment_offset"))
    assert type(length) is int and 0 <= length <= 4096
    assert type(alignment) is int and 0 <= alignment <= 7 and offset == 32 + alignment
    assert len(before) == len(after) == len(expected) == offset + length + 32
    assert before[:offset] == after[:offset] and before[offset + length:] == after[offset + length:]
    assert row["return"] == row["expected_return"] and after == expected
    assert row["case_unchanged"] is True
    assert len(row["arguments"]) == 2 and all(type(x) is int and 0 <= x <= mask for x in row["arguments"])
    assert row["execution"]["return"] == row["return"]
    if row["return"] == 0:
        assert length == 8
        assert [pair[0] for pair in row["execution"]["stores"]] == list(range(8))
        assert bytes(pair[1] for pair in row["execution"]["stores"]) == after[offset:offset+8]
        assert len(row["execution"]["gcd_calls"]) == 1 and len(row["execution"]["divisions"]) == 3
    else:
        assert row["return"] == (1 << 64) - 22
        assert before == after and row["execution"]["stores"] == []
        assert row["execution"]["gcd_calls"] == row["execution"]["divisions"] == []
    return len(before), row["return"] != 0

assert P.is_dir() and not (P / "report.json").exists()
original, report_identity = read(B / "source-controls-r2/report.json")
assert report_identity["sha256"] == REPORT_SHA
report = parse(original)
assert report["status"] == "PASS" and report["tests"] == 26
assert report["failures"] == report["errors"] == report["forbidden_attempts"] == []
assert report["fatal"] is None and report["loaded_project_module_count"] == 5
assert report["source_input_count"] == 33 and len(report["actual_read_paths"]) == 33
assert len(report["functional_read_paths"]) == 32
expected = report["source_inputs_before"]
assert report["source_inputs_after"] == expected and report["source_bytes_modes_unchanged"]
source_before = pins(B / "HeptaKernel", expected)
snapshot_before = pins(B / "source-controls-r2/sources", expected)
assert source_before == snapshot_before
streams = {}
for channel in ("stdout", "stderr"):
    raw, pin = read(B / "source-controls-r2" / (channel + ".txt"))
    assert pin == report[channel]
    streams[channel] = pin
stderr = read(B / "source-controls-r2/stderr.txt")[0].decode()
okay = [line for line in stderr.splitlines() if line.endswith(" ... ok")]
assert len(okay) == len(set(okay)) == 26
assert report["vm_counters"]["calls"] - report["vm_counters"]["returns"] == report["vm_calls_minus_returns"] == 15
lists = {}
total_rows = total_bytes = total_integer_nodes = 0
for name, declared in sorted(report["raw_observations"].items()):
    path = Path(declared["path"])
    assert path.parent == B / "source-controls-r2"
    before = stamp(path)
    sha = hashlib.sha256()
    git = hashlib.sha1(b"blob " + str(before[3]).encode() + b"\0")
    count = size = integers = max_digits = full_spans = refusals = 0
    with path.open("rb") as stream:
        for line in stream:
            assert line.endswith(b"\n") and line != b"\n"
            sha.update(line)
            git.update(line)
            size += len(line)
            row = parse(line)
            assert isinstance(row, dict)
            assert (json.dumps(row, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode() == line
            work = [row]
            while work:
                value = work.pop()
                if type(value) is int:
                    integers += 1
                    max_digits = max(max_digits, len(str(abs(value))))
                elif isinstance(value, dict):
                    work.extend(value.values())
                elif isinstance(value, list):
                    work.extend(value)
            if name in ("CORPUS_OBSERVATIONS", "GOLDEN_OBSERVATIONS"):
                span, refusal = observed(row)
                full_spans += span
                refusals += refusal
            count += 1
    assert stamp(path) == before
    pin = {"bytes": size, "sha256": sha.hexdigest(), "git_blob": git.hexdigest(),
           "mode": stat.S_IMODE(before[2])}
    assert pin == {key: declared[key] for key in FIELDS}
    assert count == declared["rows"]
    lists[name] = {**pin, "rows": count, "integer_nodes": integers,
                   "max_integer_decimal_digits": max_digits,
                   "canonical_integer_json_roundtrip": True,
                   "full_root_spans_checked": full_spans, "public_refusals_checked": refusals,
                   "source_oracle_or_vm_reexecuted": False}
    total_rows += count
    total_bytes += size
    total_integer_nodes += integers
assert set(lists) == {"CORPUS_OBSERVATIONS", "GOLDEN_OBSERVATIONS", "PROPERTY_OBSERVATIONS",
                      "GCD_OBSERVATIONS", "DIVIDER_OBSERVATIONS", "MUTANT_OBSERVATIONS", "PARSER_OBSERVATIONS"}
assert total_rows == sum(x["rows"] for x in report["raw_observations"].values())
assert total_bytes == sum(x["bytes"] for x in report["raw_observations"].values())
assert lists["CORPUS_OBSERVATIONS"]["rows"] == 41121
assert lists["GOLDEN_OBSERVATIONS"]["rows"] == 576
assert pins(B / "HeptaKernel", expected) == source_before
assert pins(B / "source-controls-r2/sources", expected) == snapshot_before
assert read(B / "source-controls-r2/report.json")[0] == original
assert not FORBIDDEN
assert not any(str(getattr(module, "__file__", "") or "").startswith(str(B / "HeptaKernel") + "/")
               for module in sys.modules.values())
result = {"schema": "heptakernel.jiffies-word-units-completed-source-integer-readback.v1",
          "status": "PASS_READ_ONLY_DATA", "producer_report": report_identity,
          "producer_job": "1a2a47a6343-d253-15679", "source_files": 33,
          "snapshot_files": 33, "functional_reads": 32, "project_modules": 5,
          "unique_ok_methods": 26, "original_streams": streams,
          "source_and_snapshot_before_after_equal": True, "raw_lists": lists,
          "total_json_rows": total_rows, "total_json_bytes": total_bytes,
          "total_integer_nodes": total_integer_nodes, "vm_counters": report["vm_counters"],
          "original_calls_minus_returns": report["vm_calls_minus_returns"],
          "counter_scope": "Twelve explicit bounded-fuel refusals and three nonterminating mutants; no counter backfill.",
          "review_scope": "All seven complete byte streams and arbitrary-size integer JSON were read; corpus/golden stored expected results, every root span and guard were checked without recomputing an oracle or rerunning the VM. Other lists are preserved and canonical-integer verified, including intentional mutants/refusals.",
          "new_execution": {"project_imports": 0, "project_functions": 0, "source_tests": 0,
                            "interpreter_calls": 0, "compiler": 0, "decoder": 0, "gate": 0,
                            "subject_loads": 0, "subject_calls": 0, "guest": 0},
          "forbidden_events": FORBIDDEN}
raw = (json.dumps(result, sort_keys=True, indent=2) + "\n").encode()
with (P / "report.json").open("xb") as stream:
    stream.write(raw)
(P / "report.json").chmod(0o644)
assert read(P / "report.json")[0] == raw
print(json.dumps({"status": result["status"], "json_rows": total_rows, "json_bytes": total_bytes,
                  "source_files": 33, "tests_reexecuted": 0,
                  "report_sha256": hashlib.sha256(raw).hexdigest()}, sort_keys=True))
