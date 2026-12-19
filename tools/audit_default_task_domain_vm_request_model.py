#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Audit the original bounded request case stream as ordinary Python data.

This runner never imports build helpers or native loaders. A MODEL_ONLY_PASS
records model consistency, complete root lifetime continuity and durable replay;
it grants no HIA, native, hardware, syscall or Linux qualification.
"""
from __future__ import annotations

import argparse
import ast
from collections import Counter
import datetime
import hashlib
import importlib
import json
import os
from pathlib import Path
import resource
import sys
import time
import traceback
import zlib

SCHEMA = "heptakernel.domain-vm-request-model-audit.v1"
MODEL_COMMIT = "d8df67514a667d5391bd8ca759b03700b69fdbb2"
PROTOCOL = "heptakernel.ordinary-retained-lifetime-stream.v1"
ALLOWED_STDLIB = {"__future__", "collections", "itertools", "hashlib", "struct"}
SCOPE = {
    "model_only": True, "native_compiler_calls": 0, "native_subject_calls": 0,
    "native_library_loads": 0, "guest_entries": 0, "physical_accesses": 0,
    "real_addresses_observed": False, "native_allocation_lifetimes_observed": False,
    "source_changes_during_execution": False, "case_storage_adapter": False,
    "generation_internal_model_calls_not_counted_as_native_calls": True,
    "total_internal_model_calls_measured": False, "runtime_qualified": False,
    "full_linux_acceptance": "HOLD",
}


def demand(value, message):
    if not value:
        raise ValueError(message)


def identity(raw):
    return {
        "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
        "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(),
    }


def canonical(value):
    return (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n").encode()


def write_bytes(path, raw, *, new=False):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb" if new else "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    demand(path.read_bytes() == raw, "complete write readback differs: " + str(path))


def write_json(path, value):
    raw = canonical(value)
    tmp = path.with_name(path.name + ".writing")
    write_bytes(tmp, raw)
    tmp.replace(path)
    demand(path.read_bytes() == raw, "complete JSON readback differs")


def append_event(stream, value):
    raw = (json.dumps(value, sort_keys=True, allow_nan=False) + "\n").encode()
    stream.write(raw)
    stream.flush()
    os.fsync(stream.fileno())


def failure_record(error):
    return {"type": type(error).__name__, "message": str(error),
            "traceback": traceback.format_exc()}


class Payloads:
    def __init__(self, output):
        self.root = output / "payloads"
        self.root.mkdir()
        self.rows = {}

    def put(self, raw):
        demand(type(raw) is bytes, "payload is not exact immutable bytes")
        key = hashlib.sha256(raw).hexdigest()
        if key in self.rows:
            demand(self.get(key) == raw, "same payload identity has different complete bytes")
        else:
            packed = zlib.compress(raw, 6)
            path = self.root / (key + ".zlib")
            write_bytes(path, packed, new=True)
            self.rows[key] = {
                "path": "payloads/" + path.name,
                "raw": identity(raw), "compressed": identity(packed),
            }
            demand(zlib.decompress(path.read_bytes()) == raw, "payload encoding readback differs")
        return key

    def get(self, key):
        row = self.rows[key]
        raw = (self.root / (key + ".zlib")).read_bytes()
        demand(identity(raw) == row["compressed"], "compressed payload identity differs")
        body = zlib.decompress(raw)
        demand(identity(body) == row["raw"], "complete raw payload identity differs")
        return body

    def verify_all(self):
        for key in self.rows:
            self.get(key)
        return {
            "unique_payloads": len(self.rows),
            "raw_bytes": sum(x["raw"]["bytes"] for x in self.rows.values()),
            "compressed_bytes": sum(x["compressed"]["bytes"] for x in self.rows.values()),
            "complete_payload_readback": True,
        }


def bind_sources(root, pins, output):
    modules = {Path(p["path"]).stem for p in pins if p["path"].endswith(".py")}
    originals, inventory = {}, []
    for pin in pins:
        relative = Path(pin["path"])
        demand(not relative.is_absolute() and ".." not in relative.parts, "invalid source path")
        path = root / relative
        raw = path.read_bytes()
        demand(identity(raw) == {k: pin[k] for k in ("bytes", "sha256", "git_blob")},
               "complete published source identity differs: " + pin["path"])
        imports = []
        if path.suffix == ".py":
            parsed = ast.parse(raw, filename=pin["path"])
            for node in ast.walk(parsed):
                if isinstance(node, ast.Import):
                    imports.extend(alias.name for alias in node.names)
                elif isinstance(node, ast.ImportFrom):
                    demand(node.level == 0, "relative model import not admitted")
                    imports.append(node.module)
            demand(set(imports) <= ALLOWED_STDLIB | modules, "non-model dependency imported")
        write_bytes(output / "inputs" / relative, raw, new=True)
        originals[pin["path"]] = raw
        inventory.append({**pin, "imports": imports})
    demand(len(modules) == 10, "complete ten-model closure required")
    return originals, inventory, modules


def row_metadata(row):
    return {key: value for key, value in row.items() if key != "before"}


def accept_before(row, live, retired, names, current_lifetime):
    fields = {"name", "entry", "category", "before", "lengths", "root_ids", "reused",
              "lifetime", "release_after", "row_protocol"}
    demand(set(row) == fields and row["row_protocol"] == PROTOCOL, "case row protocol differs")
    demand(type(row["name"]) is str and row["name"] not in names, "case name reused")
    names.add(row["name"])
    ids, before, lengths = row["root_ids"], row["before"], row["lengths"]
    demand(len(ids) == len(set(ids)) == len(before) == len(lengths) == 3, "three distinct roots required")
    demand(all(type(x) is str and x not in retired for x in ids), "retired root identity reappeared")
    demand(not live or row["lifetime"] == current_lifetime, "lifetimes overlap")
    reused = tuple(key for key in ids if key in live)
    demand(tuple(row["reused"]) == reused, "declared reused-root inventory differs")
    created = 0
    for key, body, length in zip(ids, before, lengths, strict=True):
        demand(type(body) is bytes and type(length) is int and 0 <= length <= len(body),
               "declared shape lacks real ordinary backing data")
        if key in live:
            demand(live[key] == body, "full prior root bytes changed before reuse")
        else:
            live[key] = body
            created += 1
    demand(len(live) <= 5 and sum(map(len, live.values())) <= 501840, "live root bound exceeded")
    return created, len(reused), row["lifetime"]


def accept_after(row, code, after, info, live, retired, sizes):
    before, ids = row["before"], row["root_ids"]
    demand(type(code) is int and 0 <= code <= (1 << 64) - 1, "result is not full u64")
    demand(len(after) == 3 and all(type(x) is bytes for x in after), "after roots are not complete bytes")
    demand(after[:2] == before[:2], "read-only roots changed")
    demand(tuple(map(len, after)) == tuple(map(len, before)), "allocation extent changed")
    for prior, actual, size in zip(before, after, sizes, strict=True):
        demand(actual[size:] == prior[size:], "complete owned allocation tail changed")
    if row["entry"] == "validate":
        demand(after[2][:127872] == before[2][:127872], "supplied validation plan changed")
    if tuple(row["lengths"]) != tuple(sizes):
        demand(code == (-22 & ((1 << 64) - 1)) and after == before
               and info["model_import_path"] == [], "shape refusal relation differs")
    for field in ("observed_import_calls", "commit_authorized", "stage_commit_authorized", "actual_activation"):
        demand(info[field] is False, "model unexpectedly claims authority: " + field)
    for key, actual in zip(ids, after, strict=True):
        live[key] = actual
    releases = tuple(row["release_after"])
    demand(len(set(releases)) == len(releases) and all(key in live for key in releases),
           "invalid release boundary")
    if releases:
        demand(set(releases) == set(live), "lifetime release leaves an active root")
        for key in releases:
            del live[key]
            retired.add(key)
    return len(releases)


def replay(journal, payloads, sizes, expected):
    live, retired, names = {}, set(), set()
    current_lifetime = None
    entries, categories, returns = Counter(), Counter(), Counter()
    calls = allocations = reuses = releases = max_roots = max_bytes = 0
    with journal.open("rb") as stream:
        for line in stream:
            before = json.loads(line)
            after_line = stream.readline()
            demand(after_line, "missing actual model result")
            after = json.loads(after_line)
            demand(before["stage"] == "before" and after["stage"] == "observed_before_assertions"
                   and before["index"] == after["index"] == calls, "replay event index differs")
            row = dict(before["row"])
            row["before"] = tuple(payloads.get(key) for key in before["payloads"])
            row["lengths"] = tuple(row["lengths"])
            row["root_ids"] = tuple(row["root_ids"])
            row["reused"] = tuple(row["reused"])
            row["release_after"] = tuple(row["release_after"])
            made, reused, current_lifetime = accept_before(row, live, retired, names, current_lifetime)
            max_roots = max(max_roots, len(live))
            max_bytes = max(max_bytes, sum(map(len, live.values())))
            actual = tuple(payloads.get(key) for key in after["payloads"])
            releases += accept_after(row, after["code_u64"], actual, after["model_info"],
                                     live, retired, sizes[row["entry"]])
            allocations += made
            reuses += reused
            calls += 1
            entries[row["entry"]] += 1
            categories[row["category"]] += 1
            returns[str(after["code_u64"])] += 1
    observed = dict(calls=calls, allocations=allocations, reuses=reuses, releases=releases,
                    entries=dict(entries), categories=dict(categories), returns=dict(returns),
                    max_live_roots=max_roots, max_live_payload_bytes=max_bytes,
                    retired_root_ids=len(retired), live_root_ids=len(live))
    demand(observed == expected, "full byte journal replay inventory differs")
    return {"status": "PASS", "journal_events": calls * 2, "additional_model_predictions": 0,
            "complete_before_after_payloads": True, **observed}


def run(args):
    demand(sys.flags.isolated == sys.flags.no_site == sys.flags.dont_write_bytecode == 1,
           "invoke with -I -S -B")
    demand(not sys.flags.optimize and __debug__, "unoptimized Python required")
    root = args.root.resolve()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    started = time.monotonic()
    report = {
        "schema": SCHEMA, "status": "FAIL", "phase": "source-binding",
        "source_commit": MODEL_COMMIT, "started_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "case_stream_traversals": 0, "explicit_prediction_attempts": 0,
        "completed_explicit_predictions": 0, "completed_rows": 0, "scope": dict(SCOPE),
    }
    write_json(output / "report.json", report)
    payloads = Payloads(output)
    try:
        pin_raw = args.pins.read_bytes()
        pins = json.loads(pin_raw)
        write_bytes(output / "inputs/source-pins.json", pin_raw, new=True)
        original, inventory, allowed_modules = bind_sources(root, pins, output)
        own_raw = Path(__file__).read_bytes()
        write_bytes(output / "inputs/auditor.py", own_raw, new=True)
        report["auditor"] = identity(own_raw)
        report["source_inputs"] = inventory
        sys.path.insert(0, str(root / "tests"))
        model = importlib.import_module("default_task_domain_vm_request_oracle")
        cases = importlib.import_module("default_task_domain_vm_request_cases")
        imported = {name for name in sys.modules if name.startswith("default_task_")}
        demand(imported == allowed_modules, "complete imported model closure differs")
        for name in imported:
            demand(Path(sys.modules[name].__file__).resolve() == root / "tests" / (name + ".py"),
                   "model import resolved outside exact source directory")
        rows, design = cases.campaign()
        demand(type(rows) is cases.CaseStream and len(rows) == 4600, "original case stream required")
        write_json(output / "authored-design.json", design)
        report.update(phase="streaming-model-only", case_stream_traversals=1)
        write_json(output / "report.json", report)
        live, retired, names = {}, set(), set()
        lifetime = None
        entries, categories, returns = Counter(), Counter(), Counter()
        allocations = reuses = releases = max_roots = max_bytes = 0
        with (output / "journal.jsonl").open("xb") as journal:
            for index, row in enumerate(rows):
                before_keys = [payloads.put(body) for body in row["before"]]
                append_event(journal, {"stage": "before", "index": index,
                                      "row": row_metadata(row), "payloads": before_keys})
                made, reused, lifetime = accept_before(row, live, retired, names, lifetime)
                max_roots = max(max_roots, len(live))
                max_bytes = max(max_bytes, sum(map(len, live.values())))
                report["explicit_prediction_attempts"] += 1
                write_json(output / "report.json", report)
                code, after, info = model.predict(row["entry"], row["before"], row["lengths"])
                report["completed_explicit_predictions"] += 1
                actual_keys = [payloads.put(body) for body in after]
                append_event(journal, {"stage": "observed_before_assertions", "index": index,
                                      "code_u64": code, "model_info": info, "payloads": actual_keys})
                releases += accept_after(row, code, after, info, live, retired, model.SIZES[row["entry"]])
                allocations += made
                reuses += reused
                entries[row["entry"]] += 1
                categories[row["category"]] += 1
                returns[str(code)] += 1
                report["completed_rows"] += 1
                write_json(output / "report.json", report)
                if (index + 1) % 500 == 0:
                    print(json.dumps({"completed_rows": index + 1, "scope": "model-only"}), flush=True)
        observed = dict(calls=report["completed_rows"], allocations=allocations, reuses=reuses,
                        releases=releases, entries=dict(entries), categories=dict(categories),
                        returns=dict(returns), max_live_roots=max_roots,
                        max_live_payload_bytes=max_bytes, retired_root_ids=len(retired),
                        live_root_ids=len(live))
        report["observed"] = observed
        demand(observed["calls"] == report["explicit_prediction_attempts"]
               == report["completed_explicit_predictions"] == 4600, "complete row count differs")
        demand(allocations == releases == len(retired) == 12504 and reuses == 1296 and not live,
               "complete lifetime inventory differs")
        demand(entries == {"prepare": 2120, "validate": 2480}
               and categories == cases.EXPECTED_CATEGORIES, "entry/category inventory differs")
        demand(max_roots == 5 and max_bytes == 501840, "exact live inventory differs")
        report["phase"] = "complete-payload-and-journal-readback"
        write_json(output / "report.json", report)
        write_json(output / "payload-inventory.json", payloads.rows)
        report["payload_readback"] = payloads.verify_all()
        report["journal_replay"] = replay(output / "journal.jsonl", payloads, model.SIZES, observed)
        for name, raw in original.items():
            demand((root / name).read_bytes() == raw
                   and (output / "inputs" / name).read_bytes() == raw, "source readback changed")
        demand(Path(__file__).read_bytes() == own_raw and args.pins.read_bytes() == pin_raw,
               "auditor or pin source changed")
        report["complete_source_readback"] = True
        report["status"] = "MODEL_ONLY_PASS"
        report["phase"] = "complete"
        report["elapsed_seconds"] = time.monotonic() - started
        report["peak_rss"] = {"value": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                              "units": "KiB" if sys.platform.startswith("linux") else "platform-specific"}
        report["completed_at"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        write_json(output / "report.json", report)
        demand(json.loads((output / "report.json").read_bytes()) == report, "final report readback differs")
    except BaseException as error:
        report.update(status="FAIL", phase="failed", failure=failure_record(error),
                      elapsed_seconds=time.monotonic() - started)
        try:
            write_json(output / "payload-inventory.json", payloads.rows)
        except BaseException as preserved:
            report["preservation_failure"] = failure_record(preserved)
        write_json(output / "report.json", report)
        raise
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--pins", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    report = run(parser.parse_args())
    print(json.dumps({"status": report["status"], "observed": report["observed"],
                      "payload_readback": report["payload_readback"],
                      "journal_events": report["journal_replay"]["journal_events"],
                      "scope": report["scope"]}, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
