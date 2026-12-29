#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify the public string-backed openat entry against full frozen v2."""
from __future__ import annotations
import argparse
import ctypes as C
import gzip
import json
from pathlib import Path
import subprocess
import sys
import traceback
if sys.flags.optimize or not __debug__:
    raise SystemExit("Qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import ext2_typed_openat_string_v1_build as native
import ext2_typed_openat_v2_cases as cases
import ext2_typed_openat_v2_reference as reference
from hia_link_views_support import GuardedView
author = native.author
sha, identity, write_json = native.sha, native.identity, native.write_json
SCHEMA = "heptakernel.ext2-typed-openat-string-v1-native.v1"
PROTECTED_OFFSETS = (0, 1, 5, 12, 22, 63, 255, 4095)
BlobStore = native.retained.BlobStore

def boundary_prefix(offset):
    if offset == 0:
        return b""
    if offset == 1:
        return b"/"
    if offset == 5:
        return b"/file"
    prefix = b"/" * (offset - 12) + b"/dir/../file"
    assert len(prefix) == offset
    return prefix

def boundary_row(name, fixture, prefix, **kwargs):
    captured = kwargs.pop("path", None)
    result = cases.row(name, fixture, prefix, **kwargs)
    if captured is not None:
        result["path"] = captured
    return result

def boundary_cases():
    fixture = cases.fixture()
    for offset in PROTECTED_OFFSETS:
        yield boundary_row("capture-nul-" + str(offset), fixture, boundary_prefix(offset),
                        errno=2 if offset == 0 else None)
    yield boundary_row("capture-missing-nul", fixture, b"/", path=b"/" * 4096, errno=36)
    yield boundary_row("capture-nul-outside-4096", fixture, b"/", path=b"/" * 4096 + b"\0", errno=22)
    yield boundary_row("capture-short-view", fixture, b"/", path=b"/" * 4095, errno=22)
    yield boundary_row("capture-empty-view", fixture, b"/", path=b"", errno=22)
    yield boundary_row("flags-before-missing-nul", fixture, b"/", path=b"/" * 4096, flags=1, errno=95)
    yield boundary_row("number-before-missing-nul", fixture, b"/", path=b"/" * 4096, nr=0, errno=38)
    row = boundary_row("context-shape-before-missing-nul", fixture, b"/", path=b"/" * 4096, errno=22)
    row["context"] = row["context"][:-1]
    yield row
    for prefix, label in ((b"/file", "file"), (b"/dir/../file", "parent")):
        payload = prefix + b"\0" + b"\xff" * (4095 - len(prefix))
        yield boundary_row("ignored-post-nul-" + label, fixture, prefix, path=payload)

def all_cases():
    for group, row, expected in native.retained.all_cases():
        yield group, row, expected
    for row in boundary_cases():
        yield "capture-boundary", row, reference.expected(row)

def protected_cases():
    fixture = cases.fixture()
    for offset in PROTECTED_OFFSETS:
        row = cases.row("protected-nul-" + str(offset), fixture, boundary_prefix(offset),
                        errno=2 if offset == 0 else None)
        assert row["path"].index(0) == offset and len(row["path"]) == 4096
        yield offset, row, reference.expected(row)

def native_call(function, row, expected, blobs, *, protected=None):
    code, wanted = expected
    inputs = tuple(row[key] for key in ("image", "context", "path"))
    views, arguments, observations = [], [], []
    try:
        for index, raw in enumerate(inputs):
            payload = raw[:protected + 1] if index == 2 and protected is not None else raw
            view = GuardedView(payload, readonly=index != 1, guard_end=True, salt=0xa5 + 11 * index)
            views.append(view)
            arguments.extend((view.address, len(raw)))
        actual = function(*arguments)
        assert actual == code, (row["name"], actual, code)
        for index, (view, expected_raw) in enumerate(zip(views, wanted, strict=True)):
            expected_payload = expected_raw[:protected + 1] if index == 2 and protected is not None else expected_raw
            observed = bytes(view.mapping[view.prefix:view.prefix + view.accessible_size])
            complete_expected = bytearray(view.initial)
            complete_expected[view.offset:view.offset + view.length] = expected_payload
            assert observed == complete_expected, (row["name"], index, "complete mapping changed")
            payload = observed[view.offset:view.offset + view.length]
            source = inputs[index][:view.length]
            observations.append(dict(input=blobs.put(source), declared_input=blobs.put(inputs[index]),
                expected=blobs.put(expected_payload), actual=blobs.put(payload),
                declared_bytes=len(inputs[index]), backing_bytes=view.length,
                readonly_mapping=view.readonly, complete_mapping_sha256=sha(observed),
                expected_complete_mapping_sha256=sha(complete_expected), canaries_unchanged=True,
                exact_end_prot_none=True))
        return dict(name=row["name"], actual=actual, expected=code, roots=observations,
            complete_roots_and_canaries_match=True,
            protected_nul_offset=protected, inaccessible_after_nul=protected is not None)
    finally:
        for view in views:
            view.close()

def protected_worker(build_report, output):
    output.mkdir(parents=True, exist_ok=False)
    built = json.loads(build_report.read_bytes())
    native.verify(built, decode_stack=False)
    candidate, original = native.Loaded(built, "candidate"), native.Loaded(built, "original")
    blobs = BlobStore(output / "roots")
    rows = []
    for index, (offset, row, expected) in enumerate(protected_cases()):
        left = native_call(candidate.function, row, expected, blobs, protected=offset)
        right = native_call(original.function, row, expected, blobs, protected=offset)
        assert left == right
        rows.append(dict(index=index, offset=offset, candidate=left, original=right))
    candidate.check()
    original.check()
    write_json(output / "root-blobs.json", blobs.identities)
    result = dict(status="PASS", observations=rows, source_build=identity(build_report),
        native_subject_calls=len(rows), native_original_calls=len(rows),
        root_blob_manifest=identity(output / "root-blobs.json"),
        complete_loaded_text_unchanged=True, no_read_after_nul_observed=True)
    write_json(output / "report.json", result)
    print(json.dumps(dict(status="PASS", protected_calls=len(rows)), sort_keys=True))

def source_paths():
    paths = set(author.source_paths()) | set(cases.previous.source_paths()) | set(native.stack.source_paths())
    paths.update((Path(__file__).resolve(), native.prelink.LOCK_PATH, native.prelink.SOURCE,
                  native.views.LOCK_PATH, native.disjoint.LOCK_PATH))
    paths.update(Path(module.__file__).resolve() for module in tuple(sys.modules.values())
                 if getattr(module, "__file__", None) and Path(module.__file__).resolve().is_relative_to(ROOT))
    return sorted({(ROOT / path).resolve() for path in paths})

def source_snapshot(output):
    result = {}
    for path in source_paths():
        name = str(path.relative_to(ROOT))
        result[name] = identity(path)
        destination = output / "inputs" / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(path.read_bytes())
    return result

def campaign(args):
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="BUILDING", output=str(output),
        native_subject_calls=0, native_original_calls=0, guest_calls=0,
        default_runtime_changed=False, complete_kernel_rewrite=False,
        full_linux_acceptance="HOLD", prior_run_evidence_reused=False)
    try:
        report["source_inputs"] = source_snapshot(output)
        built = native.build(output / "build", args)
        report["build_report"] = identity(output / "build/report.json")
        candidate, original = native.Loaded(built, "candidate"), native.Loaded(built, "original")
        blobs = BlobStore(output / "roots")
        counts = {}
        with (output / "calls.jsonl").open("x") as ledger:
            for index, (group, row, expected) in enumerate(all_cases()):
                left = native_call(candidate.function, row, expected, blobs)
                right = native_call(original.function, row, expected, blobs)
                assert left == right
                ledger.write(json.dumps(dict(index=index, group=group, candidate=left, original=right),
                                        sort_keys=True) + "\n")
                ledger.flush()
                counts[group] = counts.get(group, 0) + 1
                report["native_subject_calls"] += 1
                report["native_original_calls"] += 1
        candidate.check()
        original.check()
        write_json(output / "root-blobs.json", blobs.identities)
        report.update(cases=counts, calls=identity(output / "calls.jsonl"),
                      root_blob_manifest=identity(output / "root-blobs.json"),
                      complete_loaded_text_unchanged=True)
        write_json(output / "report.json", report)
        argv = [sys.executable, "-I", "-S", "-B", str(Path(__file__).resolve()),
                "--protected-worker", str(output / "build/report.json"),
                "--protected-output", str(output / "protected")]
        result = subprocess.run(argv, cwd=ROOT, capture_output=True, timeout=180)
        (output / "protected.stdout").write_bytes(result.stdout)
        (output / "protected.stderr").write_bytes(result.stderr)
        process = dict(argv=argv, returncode=result.returncode,
            stdout=identity(output / "protected.stdout"), stderr=identity(output / "protected.stderr"))
        report["protected_process"] = process
        assert result.returncode == 0 and not result.stderr, (result.returncode, result.stderr.decode(errors="replace"))
        protected = json.loads((output / "protected/report.json").read_bytes())
        assert protected["status"] == "PASS" and len(protected["observations"]) == len(PROTECTED_OFFSETS)
        report.update(protected_report=identity(output / "protected/report.json"),
            protected_subject_calls=protected["native_subject_calls"],
            protected_original_calls=protected["native_original_calls"],
            total_subject_calls=report["native_subject_calls"] + protected["native_subject_calls"],
            total_original_calls=report["native_original_calls"] + protected["native_original_calls"])
        for name, row in report["source_inputs"].items():
            assert identity(ROOT / name) == row
            saved = (output / "inputs" / name).read_bytes()
            assert len(saved) == row["bytes"] and sha(saved) == row["sha256"]
        report.update(status="PASS", complete_public_entry_executed=True,
            complete_three_object_native_graph_bound=True, original_v2_differential_equal=True,
            all_source_inputs_reread_unchanged=True)
        write_json(output / "report.json", report)
        verify_report(report)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error), traceback=traceback.format_exc())
        raise
    finally:
        write_json(output / "report.json", report)
    print(json.dumps({key: report[key] for key in ("status", "total_subject_calls", "total_original_calls", "output")}))

class BlobReader:
    def __init__(self, receipt):
        assert identity(receipt["path"]) == receipt
        self.rows = json.loads(Path(receipt["path"]).read_bytes())
        self.cache = {}

    def get(self, digest):
        if digest not in self.cache:
            row = self.rows[digest]
            assert identity(row["archive"]["path"]) == row["archive"]
            raw = gzip.decompress(Path(row["archive"]["path"]).read_bytes())
            assert len(raw) == row["bytes"] and sha(raw) == digest
            self.cache[digest] = raw
        return self.cache[digest]

def verify_call(observed, row, expected, blobs, *, protected=None):
    code, wanted = expected
    inputs = tuple(row[key] for key in ("image", "context", "path"))
    assert observed["name"] == row["name"]
    assert observed["actual"] == observed["expected"] == code
    assert observed["complete_roots_and_canaries_match"] is True
    assert observed["protected_nul_offset"] == protected
    assert observed["inaccessible_after_nul"] is (protected is not None)
    assert len(observed["roots"]) == 3
    for index, root in enumerate(observed["roots"]):
        source = inputs[index][:protected + 1] if index == 2 and protected is not None else inputs[index]
        target = wanted[index][:protected + 1] if index == 2 and protected is not None else wanted[index]
        assert blobs.get(root["input"]) == source
        assert blobs.get(root["declared_input"]) == inputs[index]
        assert blobs.get(root["expected"]) == blobs.get(root["actual"]) == target
        size = ((len(source) + 64 + 4095) // 4096) * 4096
        complete = bytes([0xa5 + 11 * index]) * (size - len(source)) + target
        assert root == dict(input=sha(source), declared_input=sha(inputs[index]), expected=sha(target),
            actual=sha(target), declared_bytes=len(inputs[index]), backing_bytes=len(source),
            readonly_mapping=index != 1, complete_mapping_sha256=sha(complete),
            expected_complete_mapping_sha256=sha(complete), canaries_unchanged=True, exact_end_prot_none=True)

def verify_report(report):
    assert report["schema"] == SCHEMA and report["status"] == "PASS"
    assert report["guest_calls"] == 0 and report["default_runtime_changed"] is False
    assert report["complete_kernel_rewrite"] is False and report["full_linux_acceptance"] == "HOLD"
    assert report["prior_run_evidence_reused"] is False
    assert all(report[key] is True for key in ("complete_public_entry_executed",
        "complete_three_object_native_graph_bound", "original_v2_differential_equal",
        "all_source_inputs_reread_unchanged", "complete_loaded_text_unchanged"))
    for name, row in report["source_inputs"].items():
        source = (ROOT / name).resolve()
        assert source.is_relative_to(ROOT) and str(source.relative_to(ROOT)) == name
        assert identity(source) == row
        raw = (Path(report["output"]) / "inputs" / name).read_bytes()
        assert len(raw) == row["bytes"] and sha(raw) == row["sha256"]
    assert identity(report["build_report"]["path"]) == report["build_report"]
    built = json.loads(Path(report["build_report"]["path"]).read_bytes())
    native.verify(built)
    assert identity(report["calls"]["path"]) == report["calls"]
    blobs = BlobReader(report["root_blob_manifest"])
    counts = {}
    with Path(report["calls"]["path"]).open() as stream:
        for index, (group, row, expected) in enumerate(all_cases()):
            observed = json.loads(next(stream))
            assert observed["index"] == index and observed["group"] == group
            verify_call(observed["candidate"], row, expected, blobs)
            verify_call(observed["original"], row, expected, blobs)
            assert observed["candidate"] == observed["original"]
            counts[group] = counts.get(group, 0) + 1
        assert stream.read() == ""
    assert report["cases"] == counts
    primary = sum(counts.values())
    assert report["native_subject_calls"] == report["native_original_calls"] == primary
    process = report["protected_process"]
    assert process["returncode"] == 0
    assert identity(process["stdout"]["path"]) == process["stdout"]
    assert identity(process["stderr"]["path"]) == process["stderr"]
    assert Path(process["stderr"]["path"]).read_bytes() == b""
    assert json.loads(Path(process["stdout"]["path"]).read_bytes()) == dict(status="PASS", protected_calls=8)
    assert identity(report["protected_report"]["path"]) == report["protected_report"]
    protected = json.loads(Path(report["protected_report"]["path"]).read_bytes())
    assert protected["status"] == "PASS" and protected["source_build"] == report["build_report"]
    assert protected["native_subject_calls"] == protected["native_original_calls"] == len(PROTECTED_OFFSETS)
    assert protected["complete_loaded_text_unchanged"] is True and protected["no_read_after_nul_observed"] is True
    assert len(protected["observations"]) == len(PROTECTED_OFFSETS)
    protected_blobs = BlobReader(protected["root_blob_manifest"])
    for index, ((offset, row, expected), observed) in enumerate(zip(
            protected_cases(), protected["observations"], strict=True)):
        assert observed["index"] == index and observed["offset"] == offset
        verify_call(observed["candidate"], row, expected, protected_blobs, protected=offset)
        verify_call(observed["original"], row, expected, protected_blobs, protected=offset)
        assert observed["candidate"] == observed["original"]
    assert report["protected_subject_calls"] == report["protected_original_calls"] == len(PROTECTED_OFFSETS)
    assert report["total_subject_calls"] == report["total_original_calls"] == primary + len(PROTECTED_OFFSETS)
    return dict(status="PASS", primary_calls_per_implementation=primary,
        protected_calls_per_implementation=len(PROTECTED_OFFSETS),
        total_calls_per_implementation=primary + len(PROTECTED_OFFSETS),
        complete_root_observations_checked=(primary + len(PROTECTED_OFFSETS)) * 6,
        new_subject_compiles=0, new_subject_loads=0, new_subject_calls=0, new_guest_calls=0,
        host_disassembly_readers=2)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core-compiler", type=Path)
    parser.add_argument("--views-compiler-dir", type=Path)
    parser.add_argument("--disjoint-compiler-dir", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--verify-only", type=Path)
    parser.add_argument("--protected-worker", type=Path)
    parser.add_argument("--protected-output", type=Path)
    args = parser.parse_args()
    if args.protected_worker is not None:
        assert args.protected_output is not None
        protected_worker(args.protected_worker, args.protected_output)
    elif args.verify_only is not None:
        print(json.dumps(verify_report(json.loads(args.verify_only.read_bytes())), sort_keys=True))
    else:
        assert all((args.core_compiler, args.views_compiler_dir, args.disjoint_compiler_dir, args.output))
        campaign(args)

if __name__ == "__main__":
    main()
