#!/usr/bin/env python3
"""Nine isolated PROT_NONE shape probes and execution-free retained readback."""
from __future__ import annotations

import argparse
from collections import Counter
import contextlib
import ctypes
import json
import mmap
import os
from pathlib import Path
import re
import resource
import signal
import stat
import subprocess
import sys
import time
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import linux_time64_native as native

SCHEMA = "heptakernel.linux-time64-predicates-protected-native.v1"
EQUAL = "native_linux_timespec64_equal_v1"
IS_EPOCH = "native_linux_timespec64_is_epoch_v1"
EINVAL = (1 << 64) - 22
OWN_INPUTS = (
    "tests/linux_time64_predicates_protected_native.py",
    "tests/test_linux_time64_predicates_protected_native.py",
)
WORKER_ENV = {"PATH": "", "LANG": "C", "LC_ALL": "C"}
LIMITS = {
    "purpose": "length refusal before memory reads using deliberately inaccessible borrowed views",
    "test_only_inadmissible_memory": True,
    "linux_usercopy_qualified": False,
    "general_fault_handling_qualified": False,
    "valid_view_semantics_extended": False,
    "guest_executions": 0,
    "default_runtime_integrated": False,
    "full_linux_acceptance": "HOLD",
}


def same(actual, expected, label):
    assert json.dumps(actual, sort_keys=True, separators=(",", ":")) == json.dumps(
        expected, sort_keys=True, separators=(",", ":")), label


def integer(value, minimum=0, maximum=(1 << 64) - 1):
    assert type(value) is int and minimum <= value <= maximum
    return value


def selected_cases():
    rows = []
    for entry, arity in ((EQUAL, 2), (IS_EPOCH, 1)):
        for position in range(arity):
            for length in (0, 15, 17):
                lengths = [16] * arity
                lengths[position] = length
                rows.append({"id": f"{entry}-argument-{position}-length-{length}",
                             "entry": entry, "invalid_argument": position,
                             "invalid_length": length, "lengths": lengths})
    assert len(rows) == len({(row["entry"], tuple(row["lengths"])) for row in rows}) == 9
    return rows


def initial_bytes(index, argument, length):
    return bytes((41 + index * 19 + argument * 67 + offset * 37) & 255 for offset in range(length))


def source_paths(subject):
    return sorted(set(native.source_paths(subject)) | {native.ROOT / name for name in OWN_INPUTS})


def tool_paths(build):
    paths = {Path(sys.executable).resolve()}
    paths.update(Path(row["path"]) for row in (*build["compilers"].values(), build["decoder"]))
    paths.update(path.resolve() for path in Path(build["compiler_qualification"]["directory"]).rglob("*")
                 if path.is_file())
    if build["schema"] == "heptakernel.linux-time64-native-build.v2":
        receipt = Path(build["output"]) / "admission" / "static-link-report.json"
        linked = json.loads(receipt.read_bytes())
        same(linked["schema"], "heptakernel.linux-time64-native-static-link.v1", "static-link receipt schema")
        same(linked["status"], "STATIC_LINKED", "static-link receipt status")
        same(sorted(linked["tools"]), ["ld", "nm"], "complete static-link tool set")
        for name in ("ld", "nm"):
            recorded = linked["tools"][name]
            same(sorted(recorded), ["bytes", "path", "sha256"], "static-link tool identity fields: " + name)
            current = native.identity(recorded["path"])
            same({key: current[key] for key in ("path", "bytes", "sha256")},
                 recorded, "static-link tool identity: " + name)
            paths.add(Path(current["path"]))
    else:
        same(build["schema"], "heptakernel.linux-time64-native-build.v1", "supported build schema")
    for line in Path("/proc/self/maps").read_text().splitlines():
        fields = line.split(maxsplit=5)
        if len(fields) == 6 and fields[5].startswith("/"):
            path = Path(fields[5])
            if path.is_file() and (".so" in path.name or "ld-linux" in path.name):
                paths.add(path.resolve())
    return sorted(paths)


def snapshot(output, paths, prefix, root=None):
    rows = {}
    for index, original in enumerate(paths):
        original = Path(original).resolve()
        assert original.is_file() and not original.is_symlink()
        name = original.relative_to(root).as_posix() if root else f"{index:03d}-{original.name}"
        relative = prefix + "/" + name
        target = output / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        identity = native.identity(original)
        with target.open("xb") as stream:
            stream.write(original.read_bytes())
        target.chmod(identity["mode"])
        rows[str(original)] = {"identity": identity, "saved": relative}
    return rows


def verify_snapshot(output, rows, paths, prefix):
    same(sorted(rows), sorted(str(Path(path).resolve()) for path in paths), "snapshot input set")
    actual_files = {path.relative_to(output).as_posix() for path in (output / prefix).rglob("*") if path.is_file()}
    same(sorted(actual_files), sorted(row["saved"] for row in rows.values()), "snapshot file set")
    for original, row in rows.items():
        target = output / row["saved"]
        assert target.resolve().is_relative_to(output / prefix) and not target.is_symlink()
        same(native.identity(original), row["identity"], "current input identity")
        assert target.read_bytes() == Path(original).read_bytes()
        assert stat.S_IMODE(target.stat().st_mode) == row["identity"]["mode"]


def build_files(build):
    directory = Path(build["output"])
    return sorted(path for path in directory.rglob("*") if path.is_file())


def require_subject(build):
    assert build["component"] == "predicates", "protected probe is predicates-only"
    subject = native.verify_build(build)
    same([row["name"] for row in subject["exports"]], [EQUAL, IS_EPOCH], "exact predicate export set")
    same([row["parameter_codes"] for row in subject["exports"]], [[6, 6], [6]], "readonly predicate ABI")
    assert all(row["effect_mask"] == 10 for row in subject["exports"])
    return subject


def page_mapping(address, length):
    for line in Path("/proc/self/maps").read_text().splitlines():
        fields = line.split(maxsplit=5)
        begin, end = (int(value, 16) for value in fields[0].split("-"))
        if begin <= address and address + length <= end:
            return {"start": begin, "end": end, "permissions": fields[1],
                    "offset": int(fields[2], 16), "device": fields[3], "inode": int(fields[4]),
                    "path": fields[5] if len(fields) == 6 else ""}
    raise AssertionError("complete anonymous page mapping not found")


def validate_mapping(mapping, address, size, permissions):
    assert set(mapping) == {"start", "end", "permissions", "offset", "device", "inode", "path"}
    assert integer(mapping["start"]) <= address < address + size <= integer(mapping["end"], 1)
    same(mapping["permissions"], permissions, "actual page permissions")
    same(mapping["offset"], 0, "anonymous mapping offset")
    same(mapping["inode"], 0, "anonymous mapping inode")
    same(mapping["device"], "00:00", "anonymous mapping device")
    assert mapping["path"] in ("", "[anon:hepta-protected-probe]")


class Journal:
    def __init__(self, path):
        self.stream = Path(path).open("x", encoding="utf-8")
        self.rows = []

    def add(self, event, **details):
        row = {"sequence": len(self.rows), "event": event, "details": details}
        self.rows.append(row)
        native.append_json(self.stream, row)
        os.fsync(self.stream.fileno())

    def close(self):
        self.stream.close()


@contextlib.contextmanager
def record_library_loads(journal):
    original = ctypes.CDLL

    def tracked(name, *args, **kwargs):
        assert name is None or isinstance(name, str)
        journal.add("library_load_started", name=name)
        library = original(name, *args, **kwargs)
        journal.add("library_load_returned", name=name)
        return library

    with mock.patch.object(ctypes, "CDLL", tracked):
        yield


def create_pages(index, count, page_size, journal):
    pages, roots = [], []
    for argument in range(count):
        page = mmap.mmap(-1, page_size, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS,
                         prot=mmap.PROT_READ | mmap.PROT_WRITE)
        pages.append(page)
        page[:] = initial_bytes(index, argument, page_size)
        anchor = ctypes.c_ubyte.from_buffer(page)
        address = ctypes.addressof(anchor)
        del anchor
        assert address and address % page_size == 0
        root = {"index": argument, "address": address, "allocation_bytes": page_size,
                "allocation": "anonymous-private-mmap", "before_hex": page[:].hex()}
        roots.append(root)
        journal.add("page_created", root=root, mapping=page_mapping(address, page_size))
    return pages, roots


def change_protection(mprotect, root, protection, phase, journal):
    details = {"index": root["index"], "address": root["address"],
               "bytes": root["allocation_bytes"], "protection": protection, "phase": phase}
    journal.add("mprotect_started", **details)
    ctypes.set_errno(0)
    result = int(mprotect(root["address"], root["allocation_bytes"], protection))
    error = ctypes.get_errno()
    mapping = page_mapping(root["address"], root["allocation_bytes"])
    journal.add("mprotect_returned", **details, result=result, errno=error, mapping=mapping)
    if result != 0:
        raise OSError(error, "mprotect failed")
    assert error == 0
    validate_mapping(mapping, root["address"], root["allocation_bytes"], "---p" if protection == 0 else "rw-p")


def worker(request_path, output):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    assert resource.getrlimit(resource.RLIMIT_CORE) == (0, 0)
    output = native.fresh_output(output)
    request_path = Path(request_path).resolve()
    request = json.loads(request_path.read_bytes())
    same(native.identity(__file__), request["probe_source"], "worker probe bytes")
    same(native.identity(sys.executable), request["python"], "worker Python bytes")
    same(native.identity(request["build_report"]["path"]), request["build_report"], "worker build report")
    build = json.loads(Path(request["build_report"]["path"]).read_bytes())
    subject = require_subject(build)
    page_size = os.sysconf("SC_PAGE_SIZE")
    assert page_size == mmap.PAGESIZE and page_size >= 4096 and page_size & (page_size - 1) == 0
    assert sys.platform == "linux" and ctypes.sizeof(ctypes.c_void_p) == 8
    journal = Journal(output / "journal.jsonl")
    start = {"id": request["id"], "kind": request["kind"], "pid": os.getpid(),
             "request": native.identity(request_path), "probe_source": native.identity(__file__),
             "python": native.identity(sys.executable), "core_limit": list(resource.getrlimit(resource.RLIMIT_CORE)),
             "page_size": page_size, "build_report": request["build_report"], "library": build["library"]}
    journal.add("worker_started", **start)
    result = {"schema": SCHEMA + ".worker", "status": "FAIL", "start": start}
    pages = []
    try:
        with record_library_loads(journal):
            libc = ctypes.CDLL(None, use_errno=True)
            mprotect = libc.mprotect
            mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
            mprotect.restype = ctypes.c_int
            if request["kind"] == "fault_fixture":
                same(request["id"], "actual-prot-none-read", "fault fixture identity")
                pages, roots = create_pages(9, 1, page_size, journal)
                change_protection(mprotect, roots[0], 0, "protect", journal)
                journal.add("fault_read_started", address=roots[0]["address"], read_bytes=1,
                            primitive="ctypes.c_ubyte.from_address(address).value")
                value = ctypes.c_ubyte.from_address(roots[0]["address"]).value
                journal.add("fault_read_returned", value=value)
                raise AssertionError("PROT_NONE read unexpectedly returned")
            assert request["kind"] == "subject"
            index = integer(request["case_index"], 0, 8)
            case = selected_cases()[index]
            same(request["case"], case, "worker case")
            same(request["id"], case["id"], "worker case identity")
            with native.loaded_exports(build, subject) as (functions, loaded):
                journal.add("subject_library_ready", loaded=loaded, library=build["library"])
                pages, roots = create_pages(index, len(case["lengths"]), page_size, journal)
                arguments = [word for root, length in zip(roots, case["lengths"])
                             for word in (root["address"], length)]
                protected = []
                try:
                    for root in roots:
                        change_protection(mprotect, root, 0, "protect", journal)
                        protected.append(root)
                    prestate = {"case_index": index, "case": case, "scalar_arguments": arguments,
                                "roots": [dict(root) for root in roots], "loaded": loaded}
                    journal.add("subject_started", **prestate)
                    returned = int(functions[case["entry"]](*arguments))
                    journal.add("subject_returned", return_u64=returned)
                finally:
                    for root in protected:
                        change_protection(mprotect, root, mmap.PROT_READ | mmap.PROT_WRITE, "restore", journal)
                observed_roots = []
                for page, root in zip(pages, roots):
                    after = page[:].hex()
                    journal.add("root_restored", index=root["index"], after_hex=after)
                    assert after == root["before_hex"], "complete protected backing changed"
                    observed_roots.append({**root, "after_hex": after})
                assert returned == EINVAL, "shape refusal did not return encoded EINVAL"
                result["observation"] = {**prestate, "roots": observed_roots, "return_u64": returned}
            require_subject(build)
            journal.add("worker_completed", subject_calls_started=1, subject_calls_returned=1)
            result.update(status="PASS", execution=execution_counts(journal.rows))
    except BaseException as error:
        result["error"] = repr(error)
        raise
    finally:
        for page in pages:
            page.close()
        result["execution"] = execution_counts(journal.rows)
        native.save_json(output / "worker-report.json", result)
        journal.close()


def execution_counts(rows):
    counts = Counter(row["event"] for row in rows)
    return {"subject_calls_started": counts["subject_started"],
            "subject_calls_returned": counts["subject_returned"],
            "subject_library_loads": counts["subject_library_ready"],
            "library_loads_started": counts["library_load_started"],
            "library_loads_returned": counts["library_load_returned"],
            "mprotect_started": counts["mprotect_started"],
            "mprotect_returned": counts["mprotect_returned"],
            "fault_reads_started": counts["fault_read_started"],
            "fault_reads_returned": counts["fault_read_returned"]}


def read_journal(path):
    raw = Path(path).read_bytes()
    assert raw.endswith(b"\n"), "partial journal record"
    rows = [json.loads(line) for line in raw.splitlines()]
    for index, row in enumerate(rows):
        assert set(row) == {"sequence", "event", "details"}
        same(row["sequence"], index, "journal sequence")
    return rows


def validate_library_loads(rows, subject):
    events = [row for row in rows if row["event"].startswith("library_load_")]
    assert len(events) == (4 if subject else 2)
    names = [None]
    if subject:
        name = events[2]["details"]["name"]
        assert type(name) is str and re.fullmatch(r"/proc/self/fd/[0-9]+", name)
        names.append(name)
    for index, name in enumerate(names):
        same({key: events[2 * index][key] for key in ("event", "details")},
             {"event": "library_load_started", "details": {"name": name}}, "library load start")
        same({key: events[2 * index + 1][key] for key in ("event", "details")},
             {"event": "library_load_returned", "details": {"name": name}}, "library load return")


def validate_roots(index, roots, page_size, *, after):
    spans = []
    for position, root in enumerate(roots):
        expected_fields = {"index", "address", "allocation_bytes", "allocation", "before_hex"}
        if after:
            expected_fields.add("after_hex")
        same(sorted(root), sorted(expected_fields), "root fields")
        same(root["index"], position, "root order")
        address = integer(root["address"], 1)
        assert address % page_size == 0 and address + page_size < 1 << 64
        same(root["allocation_bytes"], page_size, "complete anonymous allocation")
        same(root["allocation"], "anonymous-private-mmap", "real backing type")
        same(root["before_hex"], initial_bytes(index, position, page_size).hex(), "complete initial backing")
        if after:
            same(root["after_hex"], root["before_hex"], "complete restored backing")
        spans.append((address, address + page_size))
    spans.sort()
    assert all(left[1] <= right[0] for left, right in zip(spans, spans[1:])), "separate anonymous allocations"


def validate_protection(rows, roots, phase):
    protection = 0 if phase == "protect" else mmap.PROT_READ | mmap.PROT_WRITE
    events = [row for row in rows if row["event"].startswith("mprotect_") and row["details"]["phase"] == phase]
    assert len(events) == 2 * len(roots)
    for index, root in enumerate(roots):
        expected = {"index": index, "address": root["address"], "bytes": root["allocation_bytes"],
                    "protection": protection, "phase": phase}
        same(events[2 * index]["event"], "mprotect_started", "protection start")
        same(events[2 * index]["details"], expected, "protection arguments")
        returned = events[2 * index + 1]
        same(returned["event"], "mprotect_returned", "protection return")
        details = returned["details"]
        same({key: value for key, value in details.items() if key != "mapping"},
             {**expected, "result": 0, "errno": 0}, "actual mprotect result")
        validate_mapping(details["mapping"], root["address"], root["allocation_bytes"],
                         "---p" if phase == "protect" else "rw-p")


def validate_records(case, index, rows, worker_report, returncode):
    same(returncode, 0, "subject worker exit")
    same(worker_report["schema"], SCHEMA + ".worker", "worker report schema")
    same(worker_report["status"], "PASS", "worker status")
    same(worker_report["start"], rows[0]["details"], "worker start binding")
    page_size = integer(worker_report["start"]["page_size"], 4096, 1 << 20)
    assert page_size & (page_size - 1) == 0
    same(worker_report["start"]["core_limit"], [0, 0], "worker core dumps disabled")
    observed = worker_report["observation"]
    same(observed["case_index"], index, "case order")
    same(observed["case"], case, "immutable case stimulus")
    same(observed["return_u64"], EINVAL, "encoded EINVAL result")
    roots = observed["roots"]
    assert len(roots) == len(case["lengths"])
    validate_roots(index, roots, page_size, after=True)
    arguments = [word for root, length in zip(roots, case["lengths"]) for word in (root["address"], length)]
    same(observed["scalar_arguments"], arguments, "complete ABI arguments")
    n = len(roots)
    expected_events = (["worker_started"] + ["library_load_started", "library_load_returned"] * 2
                       + ["subject_library_ready"] + ["page_created"] * n
                       + ["mprotect_started", "mprotect_returned"] * n
                       + ["subject_started", "subject_returned"]
                       + ["mprotect_started", "mprotect_returned"] * n
                       + ["root_restored"] * n + ["worker_completed"])
    same([row["event"] for row in rows], expected_events, "complete ordered worker events")
    validate_library_loads(rows, True)
    validate_protection(rows, roots, "protect")
    validate_protection(rows, roots, "restore")
    prestate = {key: value for key, value in observed.items() if key != "return_u64"}
    prestate["roots"] = [{key: value for key, value in root.items() if key != "after_hex"} for root in roots]
    same(next(row["details"] for row in rows if row["event"] == "subject_started"), prestate, "actual call start")
    same(next(row["details"] for row in rows if row["event"] == "subject_returned"),
         {"return_u64": EINVAL}, "actual call return")
    ready = next(row["details"] for row in rows if row["event"] == "subject_library_ready")
    same(ready, {"loaded": observed["loaded"], "library": worker_report["start"]["library"]}, "loaded library")
    created = [row["details"] for row in rows if row["event"] == "page_created"]
    restored = [row["details"] for row in rows if row["event"] == "root_restored"]
    for position, root in enumerate(roots):
        same(created[position]["root"], prestate["roots"][position], "allocated complete backing")
        validate_mapping(created[position]["mapping"], root["address"], page_size, "rw-p")
        same(restored[position], {"index": position, "after_hex": root["after_hex"]}, "restored backing observation")
    same(rows[-1]["details"], {"subject_calls_started": 1, "subject_calls_returned": 1}, "worker completion")
    counts = execution_counts(rows)
    same(counts, {"subject_calls_started": 1, "subject_calls_returned": 1, "subject_library_loads": 1,
                  "library_loads_started": 2, "library_loads_returned": 2,
                  "mprotect_started": 2 * n, "mprotect_returned": 2 * n,
                  "fault_reads_started": 0, "fault_reads_returned": 0}, "observed execution counts")
    same(worker_report["execution"], counts, "claimed execution counts")
    return {"counts": counts, "root_bytes_compared": 2 * n * page_size}


def validate_fault(rows, returncode, worker_report_exists):
    same(returncode, -int(signal.SIGSEGV), "positive fault must be actual SIGSEGV")
    assert not worker_report_exists, "fault control unexpectedly reached normal Python completion"
    same([row["event"] for row in rows], ["worker_started", "library_load_started", "library_load_returned",
         "page_created", "mprotect_started", "mprotect_returned", "fault_read_started"], "positive fault journal")
    start = rows[0]["details"]
    same(start["kind"], "fault_fixture", "positive control kind")
    same(start["id"], "actual-prot-none-read", "positive control identity")
    same(start["core_limit"], [0, 0], "positive control core dumps disabled")
    page_size = integer(start["page_size"], 4096, 1 << 20)
    assert page_size & (page_size - 1) == 0
    created = rows[3]["details"]
    root = created["root"]
    validate_roots(9, [root], page_size, after=False)
    validate_mapping(created["mapping"], root["address"], page_size, "rw-p")
    validate_library_loads(rows, False)
    validate_protection(rows, [root], "protect")
    same(rows[-1]["details"], {"address": root["address"], "read_bytes": 1,
         "primitive": "ctypes.c_ubyte.from_address(address).value"}, "actual faulting load")
    counts = execution_counts(rows)
    same(counts, {"subject_calls_started": 0, "subject_calls_returned": 0, "subject_library_loads": 0,
                  "library_loads_started": 1, "library_loads_returned": 1,
                  "mprotect_started": 1, "mprotect_returned": 1,
                  "fault_reads_started": 1, "fault_reads_returned": 0}, "separate fault control counts")
    return counts


def validate_loaded(build, subject, loaded):
    parsed = native.elf(Path(build["library"]["path"]).read_bytes())
    section = parsed["sections"][".text"]
    base = integer(loaded["load_base"], 1)
    expected = {"load_base": base, "text_address": base + section["address"],
                "text_bytes": section["size"], "text_sha256": native.sha(section["data"]),
                "function_addresses": {row["name"]: base + parsed["symbols"][row["name"]]["value"]
                                       for row in subject["exports"]}, "sealed_input": True}
    same(loaded, expected, "loaded immutable library and exact export addresses")


def request_for(report, case_index=None):
    fixture = case_index is None
    source = str(Path(__file__).resolve())
    python = str(Path(sys.executable).resolve())
    request = {"schema": SCHEMA + ".request", "kind": "fault_fixture" if fixture else "subject",
               "id": "actual-prot-none-read" if fixture else selected_cases()[case_index]["id"],
               "build_report": report["build_report"],
               "probe_source": report["source_inputs"][source]["identity"],
               "python": report["tool_inputs"][python]["identity"]}
    if not fixture:
        request.update(case_index=case_index, case=selected_cases()[case_index])
    return request


def worker_argv(request_path, output):
    return [str(Path(sys.executable).resolve()), "-I", "-S", "-B", str(Path(__file__).resolve()),
            "_worker", "--request", str(request_path), "--output", str(output)]


def run_job(output, request, journal):
    name = request["id"]
    request_path = output / "requests" / (name + ".json")
    worker_output = output / "workers" / name
    stdout_path = output / "streams" / (name + ".stdout")
    stderr_path = output / "streams" / (name + ".stderr")
    native.save_json(request_path, request)
    argv = worker_argv(request_path, worker_output)
    started = time.monotonic()
    with stdout_path.open("xb") as stdout, stderr_path.open("xb") as stderr:
        process = subprocess.Popen(argv, cwd=native.ROOT, env=WORKER_ENV, stdout=stdout, stderr=stderr,
                                   stdin=subprocess.DEVNULL, start_new_session=True)
        journal.add("subprocess_started", id=name, pid=process.pid, argv=argv,
                    request=native.identity(request_path))
        timed_out = False
        try:
            returncode = process.wait(timeout=60)
        except subprocess.TimeoutExpired:
            timed_out = True
            process.kill()
            returncode = process.wait(timeout=10)
        journal.add("subprocess_returned", id=name, pid=process.pid, returncode=returncode,
                    timed_out=timed_out)
    record = {"id": name, "kind": request["kind"], "argv": argv, "cwd": str(native.ROOT),
              "environment": WORKER_ENV, "executable": native.identity(sys.executable),
              "request": native.identity(request_path), "worker_output": str(worker_output),
              "pid": process.pid, "returncode": returncode, "timed_out": timed_out,
              "termination_action": "timeout-kill" if timed_out else None,
              "duration_seconds": time.monotonic() - started,
              "stdout": native.identity(stdout_path), "stderr": native.identity(stderr_path)}
    native.save_json(output / "commands" / (name + ".json"), record)
    return record


def verify_bindings(output, report):
    same(report["component"], "predicates", "protected component scope")
    same(report["limitations"], LIMITS, "bounded protected-page scope")
    same(native.identity(report["build_report"]["path"]), report["build_report"], "retained build report")
    build = json.loads(Path(report["build_report"]["path"]).read_bytes())
    subject = require_subject(build)
    verify_snapshot(output, report["source_inputs"], source_paths(subject), "inputs")
    verify_snapshot(output, report["tool_inputs"], tool_paths(build), "tools")
    verify_snapshot(output, report["build_inputs"], build_files(build), "retained-build")
    same(report["native_library"], build["library"], "original native library identity")
    same(report["subject_source"], native.identity(subject["source"]), "original HIA source identity")
    return build, subject


def validate_campaign(output, report, build, subject):
    same(json.loads((output / "cases.json").read_bytes()), selected_cases(), "exact distinct nine-call plan")
    jobs = report["jobs"]
    assert len(jobs) == 10
    parent_journal = read_journal(output / "journal.jsonl")
    assert len(parent_journal) == 20
    totals, compared, fixture_counts = Counter(), 0, None
    for job_index, job in enumerate(jobs):
        fixture = job_index == 0
        request = request_for(report, None if fixture else job_index - 1)
        name = request["id"]
        same(job["id"], name, "worker job order")
        same(job["kind"], request["kind"], "worker job kind")
        request_path = output / "requests" / (name + ".json")
        worker_output = output / "workers" / name
        same(job["request"], native.identity(request_path), "exact worker request bytes")
        same(json.loads(request_path.read_bytes()), request, "worker request arguments")
        same(job["argv"], worker_argv(request_path, worker_output), "worker argument vector")
        same(job["worker_output"], str(worker_output), "worker output binding")
        same(job["cwd"], str(native.ROOT), "worker directory")
        same(job["environment"], WORKER_ENV, "isolated worker environment")
        same(job["executable"], report["tool_inputs"][str(Path(sys.executable).resolve())]["identity"], "worker executable")
        integer(job["pid"], 1)
        assert type(job["returncode"]) is int
        same(job["timed_out"], False, "worker did not time out")
        same(job["termination_action"], None, "no simulated or forced termination")
        assert type(job["duration_seconds"]) is float and 0 <= job["duration_seconds"] < 70
        for kind in ("stdout", "stderr"):
            path = output / "streams" / (name + "." + kind)
            same(job[kind], native.identity(path), "complete worker " + kind)
            if not fixture:
                assert path.read_bytes() == b"", "unexpected subject worker output"
        same(json.loads((output / "commands" / (name + ".json")).read_bytes()), job, "saved process result")
        same(parent_journal[2 * job_index], {"sequence": 2 * job_index, "event": "subprocess_started",
             "details": {"id": name, "pid": job["pid"], "argv": job["argv"], "request": job["request"]}}, "process start")
        same(parent_journal[2 * job_index + 1], {"sequence": 2 * job_index + 1, "event": "subprocess_returned",
             "details": {"id": name, "pid": job["pid"], "returncode": job["returncode"], "timed_out": False}}, "process exit")
        rows = read_journal(worker_output / "journal.jsonl")
        start = rows[0]["details"]
        same(start["id"], name, "worker identity")
        same(start["kind"], request["kind"], "worker kind")
        same(start["pid"], job["pid"], "actual child PID")
        same(start["request"], job["request"], "worker-observed request bytes")
        same(start["probe_source"], request["probe_source"], "worker-observed source bytes")
        same(start["python"], job["executable"], "worker-observed interpreter bytes")
        same(start["build_report"], report["build_report"], "worker-observed build report")
        same(start["library"], build["library"], "worker-observed native library")
        worker_report_path = worker_output / "worker-report.json"
        if fixture:
            fixture_counts = validate_fault(rows, job["returncode"], worker_report_path.exists())
        else:
            case_index = job_index - 1
            worker_report = json.loads(worker_report_path.read_bytes())
            result = validate_records(selected_cases()[case_index], case_index, rows, worker_report, job["returncode"])
            validate_loaded(build, subject, worker_report["observation"]["loaded"])
            totals.update(result["counts"])
            compared += result["root_bytes_compared"]
    expected = {"subject_calls_started": 9, "subject_calls_returned": 9, "subject_library_loads": 9,
                "library_loads_started": 18, "library_loads_returned": 18,
                "mprotect_started": 30, "mprotect_returned": 30,
                "fault_reads_started": 0, "fault_reads_returned": 0}
    same(dict(totals), expected, "complete nine-call native counters")
    return {"verified_subject_calls": 9, "subject_counts": dict(totals), "fault_control_counts": fixture_counts,
            "subprocesses_started": 10, "subprocesses_returned": 10,
            "fault_control_signal": "SIGSEGV", "complete_before_after_backing_bytes_compared": compared,
            "calls_by_export": {EQUAL: 6, IS_EPOCH: 3}}


@contextlib.contextmanager
def no_execution():
    def refused(*args, **kwargs):
        raise AssertionError("saved replay or pure-data control attempted native/process execution")

    with native.no_execution(), contextlib.ExitStack() as stack:
        for module, name in ((native, "loaded_exports"), (native, "build"), (native, "run_host"),
                             (native, "run_command"), (ctypes, "CDLL"), (ctypes, "PyDLL"),
                             (ctypes, "string_at"), (ctypes, "memmove"), (ctypes, "memset"),
                             (mmap, "mmap"), (subprocess, "Popen"), (subprocess, "run")):
            stack.enter_context(mock.patch.object(module, name, refused))
        yield


def qualify(build_report, output):
    output = native.fresh_output(output)
    report = {"schema": SCHEMA, "status": "FAIL", "component": "predicates", "output": str(output),
              "limitations": LIMITS, "jobs": [], "verified_subject_calls": 0}
    native.save_json(output / "report.json", report)
    journal = None
    try:
        build_report = Path(build_report).resolve()
        build = json.loads(build_report.read_bytes())
        subject = require_subject(build)
        report.update(build_report=native.identity(build_report), native_library=build["library"],
                      subject_source=native.identity(subject["source"]))
        report["source_inputs"] = snapshot(output, source_paths(subject), "inputs", native.ROOT)
        report["tool_inputs"] = snapshot(output, tool_paths(build), "tools")
        report["build_inputs"] = snapshot(output, build_files(build), "retained-build", Path(build["output"]))
        native.save_json(output / "cases.json", selected_cases())
        for directory in ("requests", "workers", "streams", "commands"):
            (output / directory).mkdir()
        journal = Journal(output / "journal.jsonl")
        for index in (None, *range(9)):
            report["jobs"].append(run_job(output, request_for(report, index), journal))
            native.save_json(output / "report.json", report)
        journal.close()
        journal = None
        build, subject = verify_bindings(output, report)
        checked = validate_campaign(output, report, build, subject)
        report.update(checked)
        report.update(status="PASS", artifact_files=native.artifacts(output))
    except BaseException as error:
        report.update(status="FAIL", error=repr(error))
        raise
    finally:
        if journal:
            journal.close()
        native.save_json(output / "report.json", report)
    return report


def verify_saved(report_path):
    with no_execution():
        report_path = Path(report_path).resolve()
        report = json.loads(report_path.read_bytes())
        same(report["schema"], SCHEMA, "saved report schema")
        same(report["status"], "PASS", "saved report status")
        output = Path(report["output"])
        assert output.is_absolute() and output.resolve() == output and report_path == output / "report.json"
        build, subject = verify_bindings(output, report)
        same(native.artifacts(output), report["artifact_files"], "complete protected evidence inventory")
        checked = validate_campaign(output, report, build, subject)
        for key, value in checked.items():
            same(report[key], value, "saved derived result: " + key)
        verify_bindings(output, report)
        return {"schema": SCHEMA + ".replay", "status": "SAVED_READBACK",
                "original_report": native.identity(report_path), "rechecked_subject_calls": 9,
                "rechecked_fault_controls": 1, "original_results": checked,
                "new_subject_calls": 0, "new_library_loads": 0, "new_subprocesses": 0,
                "new_compilers": 0, "new_decoders": 0, "new_fault_reads": 0,
                "execution_barrier": "native audit barrier plus disabled process/library/mapping entry points",
                "limitations": LIMITS}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("qualify")
    run.add_argument("--build-report", type=Path, required=True)
    run.add_argument("--output", type=Path, required=True)
    replay = commands.add_parser("verify")
    replay.add_argument("--report", type=Path, required=True)
    replay.add_argument("--output", type=Path, required=True)
    private = commands.add_parser("_worker", help=argparse.SUPPRESS)
    private.add_argument("--request", type=Path, required=True)
    private.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode) or sys.flags.optimize:
        parser.error("run with python3 -I -S -B, without optimization")
    if args.command == "_worker":
        worker(args.request, args.output)
        return
    if args.command == "qualify":
        result = qualify(args.build_report, args.output)
    else:
        output = native.fresh_output(args.output)
        result = {"schema": SCHEMA + ".replay", "status": "FAIL"}
        try:
            result = verify_saved(args.report)
        except BaseException as error:
            result["error"] = repr(error)
            raise
        finally:
            native.save_json(output / "report.json", result)
    print(json.dumps({key: result[key] for key in ("status", "verified_subject_calls", "rechecked_subject_calls",
                     "new_subject_calls", "new_subprocesses", "limitations") if key in result}, sort_keys=True))


if __name__ == "__main__":
    main()
