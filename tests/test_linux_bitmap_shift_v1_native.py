#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Compile and execute the four unchanged generic Linux bitmap-shift exports."""
from __future__ import annotations

import argparse
from collections import Counter
import ctypes as C
import gzip
import json
import mmap
from pathlib import Path
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Native qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import hia_primitives_native as native
import linux_bitmap_shift_v1_native_cases as cases

SCHEMA = "heptakernel.linux-bitmap-shift-v1-native.v1"
SOURCE = ROOT / "src/linux_bitmap_shift_v1.hepta"
SPECS = {entry: dict(parameters=[6, 7, 1, 1], effects=14) for entry in cases.ENTRIES}
INPUTS = (
    "src/linux_bitmap_shift_v1.hepta",
    "compatibility/native-linux-bitmap-shift-v1-abi.json",
    "compatibility/native-linux-bitmap-shift-v1-linux-source-lock.json",
    "tests/linux_bitmap_shift_v1_cases.py",
    "tests/linux_bitmap_shift_v1_reference.py",
    "tests/fixtures/linux_bitmap_shift_v1/literal-goldens.py.txt",
    "tests/linux_bitmap_shift_v1_native_cases.py",
    "tests/test_linux_bitmap_shift_v1_native.py",
    "tests/hia_primitives_native.py",
    "compatibility/hia-toolchain-lock.json",
    "compatibility/hia-link-disjoint-toolchain-lock.json",
    "compatibility/hia-view-prelink24-lock.json",
    "compatibility/disk-init-boot-stack-abi.json",
    "src/hia_view_prelink24.hepta",
)

MODULE_INPUTS = (
    "tests/hia_link_scalar_support.py", "tests/hia_link_views_support.py",
    "tests/hia_primitives_native.py", "tests/linux_bitmap_shift_v1_cases.py",
    "tests/linux_bitmap_shift_v1_native_cases.py", "tests/linux_bitmap_shift_v1_reference.py",
    "tests/test_hia_link_scalar.py", "tests/test_linux_bitmap_shift_v1_native.py",
    "tests/vfs_exec_io_syscall_support.py", "tests/vfs_exec_pio_syscall_support.py",
    "tests/vfs_io_syscall_support.py", "tests/vfs_lifecycle_syscall_support.py",
    "tests/vfs_scalar_syscall_support.py", "tests/virtio_blk_legacy_support.py",
    "tools/bootstrap_hia_kernel.py", "tools/bootstrap_hia_link_disjoint.py",
    "tools/bootstrap_hia_link_scalar.py", "tools/bootstrap_hia_link_views.py",
    "tools/build_hia_vfs_linked_io.py", "tools/check_stack_unsigned_core_arithmetic.py",
    "tools/hia_object_snapshot.py", "tools/hia_ordinary_elf.py", "tools/hia_view_prelink24.py",
)
BUILD_ARTIFACTS = frozenset((
    "admission/bundle.bin", "admission/gate-output.bin", "admission/gate-workspace.bin",
    "admission/gate.hepta", "admission/gate.o", "admission/gate.so",
    "admission/gate.stderr", "admission/gate.stdout", "link.json", "link.stderr",
    "link.stdout", "objects/subject.compile-0.stderr", "objects/subject.compile-0.stdout",
    "objects/subject.compile-1.stderr", "objects/subject.compile-1.stdout",
    "objects/subject.hepta", "objects/subject.o", "subject.so",
))


def require(value, message):
    if not value:
        raise ValueError(message)


def same(actual, expected, message):
    require(cases.canonical(actual) == cases.canonical(expected), message)


def checked_process():
    require(sys.flags.isolated == 1 and sys.flags.no_site == 1
            and sys.dont_write_bytecode is True, "Worker must use -I -S -B")
    return dict(isolated=sys.flags.isolated, no_site=sys.flags.no_site,
                dont_write_bytecode=sys.dont_write_bytecode)


def write_record(stream, record):
    stream.write(cases.canonical(record) + "\n")


def invoke(loaded, expected):
    source_raw = bytes.fromhex(expected["source_root_before"])
    destination_raw = bytes.fromhex(expected["destination_root_before"])
    source = C.create_string_buffer(source_raw, len(source_raw))
    destination = C.create_string_buffer(destination_raw, len(destination_raw))
    offset = cases.PREFIX + expected["alignment"]
    source_pointer = C.addressof(source) + offset
    destination_pointer = C.addressof(destination) + offset
    require(source_pointer % 8 == destination_pointer % 8 == expected["alignment"],
            "Native allocation alignment differs")
    actual = dict(expected, source_root_before=source.raw.hex(),
                  destination_root_before=destination.raw.hex())
    actual["return_u64"] = loaded[expected["entry"]](
        source_pointer, expected["source_length"], destination_pointer,
        expected["destination_length"], expected["raw_shift"], expected["raw_nbits"])
    actual.update(source_root_after=source.raw.hex(),
                  destination_root_after=destination.raw.hex())
    return actual


def ordinary_worker(output):
    flags = checked_process()
    report = json.loads((output / "build/report.json").read_bytes())
    loaded = native.Loaded(report)
    counts, entries, statuses, alignments = Counter(), Counter(), Counter(), Counter()
    compared_bytes = 0
    with gzip.open(output / "ordinary.jsonl.gz", "wt", encoding="utf-8") as stream:
        for expected in cases.expected_records():
            actual = invoke(loaded, expected)
            write_record(stream, actual)
            same(actual, expected, "Native shift mismatch: " + expected["case"])
            counts[expected["group"]] += 1
            entries[expected["entry"]] += 1
            statuses[str(actual["return_u64"])] += 1
            alignments[str(expected["alignment"])] += 1
            compared_bytes += sum(len(bytes.fromhex(actual[key])) for key in
                                  ("source_root_before", "source_root_after",
                                   "destination_root_before", "destination_root_after"))
    loaded.check()
    require(sum(counts.values()) == cases.ORDINARY_CALLS, "Incomplete ordinary catalog")
    result = dict(status="PASS", native_calls=sum(counts.values()), groups=dict(counts),
                  entries=dict(entries), statuses=dict(statuses), alignments=dict(alignments),
                  complete_observed_bytes=compared_bytes, flags=flags)
    print(cases.canonical(result))


class ProtectedPages:
    def __init__(self, page_count):
        self.size = page_count * mmap.PAGESIZE
        self.mapping = mmap.mmap(-1, self.size, prot=mmap.PROT_READ | mmap.PROT_WRITE)
        self.address = C.addressof(C.c_ubyte.from_buffer(self.mapping))
        self.libc = C.CDLL(None)
        self.libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
        self.libc.mprotect.restype = C.c_int

    def protect(self, first, count, protection):
        require(self.libc.mprotect(self.address + first * mmap.PAGESIZE,
                                  count * mmap.PAGESIZE, protection) == 0,
                "mprotect failed")

    def close(self):
        self.protect(0, self.size // mmap.PAGESIZE, mmap.PROT_READ | mmap.PROT_WRITE)
        self.mapping.close()


def protected_worker(output):
    flags = checked_process()
    report = json.loads((output / "build/report.json").read_bytes())
    loaded = native.Loaded(report)
    unavailable_source, unavailable_destination = ProtectedPages(1), ProtectedPages(1)
    source_pages, destination_pages = ProtectedPages(3), ProtectedPages(3)
    counts = Counter()
    page = mmap.PAGESIZE
    try:
        unavailable_source.protect(0, 1, 0)
        unavailable_destination.protect(0, 1, 0)
        source_pages.protect(0, 1, 0)
        source_pages.protect(2, 1, 0)
        destination_pages.protect(0, 1, 0)
        destination_pages.protect(2, 1, 0)
        with gzip.open(output / "protected.jsonl.gz", "wt", encoding="utf-8") as stream:
            for expected in cases.protected_noaccess_cases():
                code = loaded[expected["entry"]](
                    unavailable_source.address + expected["alignment"],
                    expected["source_length"],
                    unavailable_destination.address + expected["alignment"],
                    expected["destination_length"], expected["raw_shift"], expected["raw_nbits"])
                actual = dict(expected, return_u64=code)
                write_record(stream, actual)
                same(actual, expected, "Protected no-access mismatch")
                counts[expected["group"]] += 1
            for expected in cases.protected_guard_records(page):
                source_pages.protect(1, 1, mmap.PROT_READ | mmap.PROT_WRITE)
                C.memmove(source_pages.address + page,
                          bytes.fromhex(expected["source_root_before"]), page)
                C.memmove(destination_pages.address + page,
                          bytes.fromhex(expected["destination_root_before"]), page)
                source_pages.protect(1, 1, mmap.PROT_READ)
                actual = dict(expected,
                    source_root_before=C.string_at(source_pages.address + page, page).hex(),
                    destination_root_before=C.string_at(destination_pages.address + page, page).hex())
                actual["return_u64"] = loaded[expected["entry"]](
                    source_pages.address + page + expected["source_offset"], expected["source_length"],
                    destination_pages.address + page + expected["destination_offset"],
                    expected["destination_length"], expected["raw_shift"], expected["raw_nbits"])
                actual.update(
                    source_root_after=C.string_at(source_pages.address + page, page).hex(),
                    destination_root_after=C.string_at(destination_pages.address + page, page).hex())
                write_record(stream, actual)
                same(actual, expected, "Read-only/guarded source or destination mismatch")
                counts[expected["group"]] += 1
            for expected in cases.protected_zero_records():
                before = bytes.fromhex(expected["destination_root_before"])
                destination = C.create_string_buffer(before, len(before))
                pointer = C.addressof(destination) + cases.PREFIX + expected["alignment"]
                require(pointer % 8 == expected["alignment"], "Protected-zero alignment differs")
                actual = dict(expected, destination_root_before=destination.raw.hex())
                actual["return_u64"] = loaded[expected["entry"]](
                    unavailable_source.address + expected["alignment"], expected["source_length"],
                    pointer, expected["destination_length"], expected["raw_shift"], expected["raw_nbits"])
                actual["destination_root_after"] = destination.raw.hex()
                write_record(stream, actual)
                same(actual, expected, "All-zero path read inaccessible source or changed tail")
                counts[expected["group"]] += 1
        loaded.check()
    finally:
        for allocation in (unavailable_source, unavailable_destination, source_pages, destination_pages):
            allocation.close()
    print(cases.canonical(dict(status="PASS", native_calls=sum(counts.values()),
                              groups=dict(counts), page_bytes=page, flags=flags)))


def control_worker(name, build_path, output):
    flags = checked_process()
    report = json.loads(build_path.read_bytes())
    loaded = native.Loaded(report)
    observed, entries = 0, []
    with gzip.open(output / "control.jsonl.gz", "wt", encoding="utf-8") as stream:
        for expected in cases.control_records(name):
            actual = invoke(loaded, expected)
            write_record(stream, actual)
            require(cases.canonical(actual) != cases.canonical(expected),
                    "Compiled incorrect implementation escaped witness: " + name)
            observed += 1
            entries.append(expected["entry"])
    loaded.check()
    require(observed > 0, "Empty control witnesses")
    print(cases.canonical(dict(status="DETECTED", native_calls=observed,
                              entries=entries, flags=flags)))


def read_exact_records(path, expected_records, *, mismatches=False):
    count, observed_bytes, groups, entries, statuses, alignments = 0, 0, Counter(), Counter(), Counter(), Counter()
    with gzip.open(path, "rt", encoding="utf-8") as stream:
        for expected in expected_records:
            line = next(stream, None)
            require(line is not None, "Truncated native catalog")
            actual = cases.parse_record(line)
            validate_observation(actual, expected)
            if mismatches:
                # Metadata and preimages must still bind the exact original witness.
                before_keys = set(expected) - {"return_u64", "source_root_after", "destination_root_after"}
                same({key: actual.get(key) for key in before_keys},
                     {key: expected[key] for key in before_keys}, "Incorrect-control input differs")
                require(set(actual) == set(expected), "Incorrect-control record keys differ")
                require(cases.canonical(actual) != cases.canonical(expected),
                        "Incorrect provider has no saved mismatch")
            else:
                same(actual, expected, "Saved catalog differs at record " + str(count))
            count += 1
            groups[expected["group"]] += 1
            entries[expected["entry"]] += 1
            statuses[str(actual["return_u64"])] += 1
            if "alignment" in expected:
                alignments[str(expected["alignment"])] += 1
            observed_bytes += sum(len(bytes.fromhex(actual[key])) for key in
                                  ("source_root_before", "source_root_after",
                                   "destination_root_before", "destination_root_after") if key in actual)
        require(stream.read() == "", "Unexpected extra catalog records")
    return dict(records=count, groups=dict(groups), entries=dict(entries),
                statuses=dict(statuses), alignments=dict(alignments),
                observed_bytes=observed_bytes)


def protected_expected_records(page):
    yield from cases.protected_noaccess_cases()
    yield from cases.protected_guard_records(page)
    yield from cases.protected_zero_records()


def validate_observation(actual, expected):
    require(type(actual) is dict and set(actual) == set(expected), "Observation keys differ")
    require(type(actual["return_u64"]) is int and 0 <= actual["return_u64"] <= cases.U64,
            "Native return must be an exact u64")
    for key in ("source_root_before", "source_root_after",
                "destination_root_before", "destination_root_after"):
        if key not in expected:
            continue
        value = actual[key]
        require(type(value) is str, "Observed bytes must be hexadecimal text")
        try:
            raw = bytes.fromhex(value)
        except ValueError as error:
            raise ValueError("Malformed observed bytes") from error
        require(raw.hex() == value and len(value) == len(expected[key]),
                "Observed bytes have noncanonical encoding or wrong extent")


def required_artifacts():
    names = {"build/" + name for name in BUILD_ARTIFACTS | {"report.json"}}
    for label in ("ordinary", "protected"):
        names.update(label + suffix for suffix in (".jsonl.gz", ".stdout", ".stderr", ".process.json"))
    for name, *_ in cases.CONTROL_CHANGES:
        names.add("controls/" + name + ".hepta")
        names.update("controls/" + name + "/" + leaf
                     for leaf in BUILD_ARTIFACTS | {"report.json", "control.jsonl.gz",
                                                    "control.stdout", "control.stderr", "control.process.json"})
    return names


def identity_mapping(mapping, directory, expected_names, label):
    require(type(mapping) is dict and set(mapping) == set(expected_names), label + " keys differ")
    for name in sorted(expected_names):
        path = directory / name
        require(path.resolve() == path and not path.is_symlink() and path.is_file(),
                label + " path is not the exact regular input: " + name)
        value = mapping[name]
        require(type(value) is dict and set(value) == {"path", "bytes", "sha256"},
                label + " identity fields differ: " + name)
        require(value["path"] == str(path), label + " key/path mismatch: " + name)
        same(native.identity(path), value, label + " identity differs: " + name)


def module_inputs():
    paths = set()
    for module in tuple(sys.modules.values()):
        raw = getattr(module, "__file__", None)
        if raw:
            path = Path(raw).resolve()
            if path.is_relative_to(ROOT) and path.is_file():
                paths.add(path)
    return {str(path.relative_to(ROOT)): native.identity(path) for path in sorted(paths)}



def bound_build(build, directory, source):
    require(build["output"] == str(directory), "Build directory differs")
    identity_mapping(build["artifacts"], directory, BUILD_ARTIFACTS, "Build artifacts")
    for key, path in (("source", source), ("object", directory / "objects/subject.o"),
                      ("library", directory / "subject.so"), ("helper", ROOT / "tests/hia_primitives_native.py")):
        same(build[key], native.identity(path), "Bound build " + key + " differs")
    same(build["exports"], SPECS, "Build exports differ")
    for key, expected in (("subject_compiler_invocations", 2), ("gate_compiler_invocations", 1),
                          ("subject_library_loads", 0), ("subject_calls", 0), ("guest_executions", 0)):
        require(type(build[key]) is int and build[key] == expected, "Build count differs: " + key)
    same(cases.parse_record((directory / "report.json").read_text()), build,
         "Saved build report differs")
    lock = native.prelink.load_lock()
    expected_receipt = dict(
        source_sha256=lock["source_sha256"], object_sha256=lock["object_sha256"],
        loaded_complete_text_sha256=lock["text_sha256"], loaded_complete_text_unchanged=True,
        compiler_sha256=lock["compiler_sha256"], undefined_symbols=[], profile=lock["profile"],
        lock_sha256=native.sha(native.prelink.LOCK_PATH.read_bytes()), object_capacity=24,
        abi_record_capacity=1024, output_bytes=256, workspace_bytes=65536,
        original_16_object_gate_and_locks_unchanged=True)
    same(build["prelink"], dict(code=0, receipt=expected_receipt, seals=15),
         "Native prelink receipt differs")
    admission = directory / "admission"
    require((admission / "gate.hepta").read_bytes() == native.prelink.SOURCE.read_bytes(),
            "Prelink source differs")
    gate_object = (admission / "gate.o").read_bytes()
    require(native.sha(gate_object) == lock["object_sha256"]
            and (admission / "gate.stdout").read_bytes() == gate_object
            and (admission / "gate.stderr").read_bytes() == b"", "Prelink compiler output differs")
    object_text = native.elf(gate_object)["sections"][".text"]["data"]
    linked_gate = native.elf((admission / "gate.so").read_bytes())
    require(linked_gate["sections"][".text"]["data"] == object_text
            and native.sha(object_text) == lock["text_sha256"], "Prelink linked text differs")
    require(not any(row["name"] and row["section"] == 0 for row in linked_gate["records"]),
            "Prelink library has undefined imports")
    link = cases.parse_record((directory / "link.json").read_text())
    require(set(link) == {"argv", "exit_code", "tool"} and type(link["exit_code"]) is int
            and link["exit_code"] == 0, "Link process failed or differs")
    argv = link["argv"]
    require(type(argv) is list and len(argv) == 11, "Link argument count differs")
    same(argv[1:10], ["-shared", "--no-undefined", "-Bsymbolic", "--hash-style=gnu",
                     "--build-id=none", "-z", "noexecstack", "-o", str(directory / "subject.so")],
         "Link arguments differ")
    require(type(argv[10]) is str and argv[10].startswith("/proc/self/fd/")
            and argv[10].removeprefix("/proc/self/fd/").isdigit(), "Unsealed object link input")
    same(native.identity(argv[0]), link["tool"], "Link tool identity differs")
    require((directory / "link.stdout").read_bytes() == b""
            and (directory / "link.stderr").read_bytes() == b"", "Link diagnostic")
    native.verify_build(build)



def verify_bindings(report):
    output = Path(report["output"])
    require(output.is_absolute() and output.resolve() == output, "Noncanonical output path")
    process_keys = {"ordinary", "protected"} | {"control/" + name for name, *_ in cases.CONTROL_CHANGES}
    for key, expected in (("source_inputs", set(INPUTS)), ("module_inputs", set(MODULE_INPUTS)),
                          ("artifacts", required_artifacts()), ("processes", process_keys)):
        require(type(report[key]) is dict and set(report[key]) == expected,
                "Required " + key + " set differs")
    actual_files = {str(path.relative_to(output)) for path in output.rglob("*")
                    if path.is_file() and path != output / "report.json"}
    require(actual_files == required_artifacts(), "Output file inventory differs")
    identity_mapping(report["source_inputs"], ROOT, INPUTS, "Source inputs")
    identity_mapping(report["module_inputs"], ROOT, MODULE_INPUTS, "Module inputs")
    identity_mapping(report["artifacts"], output, required_artifacts(), "Artifacts")
    interpreter = report["processes"]["ordinary"]["interpreter"]
    same(native.identity(interpreter["path"]), interpreter, "Changed interpreter executable")
    for key in sorted(process_keys):
        process = report["processes"][key]
        if key in ("ordinary", "protected"):
            directory, label, arguments = output, key, ["--" + key, str(output)]
        else:
            name = key.split("/", 1)[1]
            directory, label = output / "controls" / name, "control"
            arguments = ["--control", name, str(directory / "report.json"), str(directory)]
        same(cases.parse_record((directory / (label + ".process.json")).read_text()), process,
             "Stored child process differs: " + key)
        require(set(process) == {"argv", "exit_code", "interpreter", "stdout", "stderr"},
                "Child process fields differ")
        same(process["interpreter"], interpreter, "Child interpreter differs")
        require(type(process["exit_code"]) is int and process["exit_code"] == 0,
                "Failed native child process")
        argv = process["argv"]
        require(type(argv) is list and len(argv) == 5 + len(arguments),
                "Child argument count differs")
        require(Path(argv[0]).resolve() == Path(interpreter["path"]), "Child executable path differs")
        same(argv[1:], ["-I", "-S", "-B", str(Path(__file__).resolve()), *arguments],
             "Child arguments differ: " + key)
        for stream in ("stdout", "stderr"):
            same(process[stream], native.identity(directory / (label + "." + stream)),
                 "Child stream path or identity differs")
        require((directory / (label + ".stderr")).read_bytes() == b"", "Native child diagnostic")
    bound_build(report["build"], output / "build", SOURCE)
    return output


def verify(report):
    require(report["schema"] == SCHEMA and report["status"] == "PASS", "Incomplete native report")
    require(type(report["guest_executions"]) is int and report["guest_executions"] == 0,
            "Component must not claim guest execution")
    require(report["default_runtime_integrated"] is False and report["full_linux_acceptance"] == "HOLD",
            "Incorrect component integration scope")
    output = verify_bindings(report)
    ordinary = read_exact_records(output / "ordinary.jsonl.gz", cases.expected_records())
    require(ordinary["records"] == cases.ORDINARY_CALLS, "Incomplete ordinary execution")
    expected_ordinary = dict(status="PASS", native_calls=ordinary["records"],
        groups=ordinary["groups"], entries=ordinary["entries"], statuses=ordinary["statuses"],
        alignments=ordinary["alignments"], complete_observed_bytes=ordinary["observed_bytes"],
        flags=dict(isolated=1, no_site=1, dont_write_bytecode=True))
    same(report["ordinary"], expected_ordinary, "Ordinary counts differ")
    page = report["protected"]["page_bytes"]
    require(type(page) is int, "Invalid protected page size")
    protected = read_exact_records(output / "protected.jsonl.gz", protected_expected_records(page))
    expected_protected = dict(status="PASS", native_calls=protected["records"],
        groups=protected["groups"], page_bytes=page,
        flags=dict(isolated=1, no_site=1, dont_write_bytecode=True))
    same(report["protected"], expected_protected, "Protected counts differ")
    controls = list(cases.control_sources())
    same([row["name"] for row in report["controls"]], [name for name, _ in controls],
         "Changed control set")
    incorrect_calls = 0
    for row, (name, source) in zip(report["controls"], controls):
        directory = output / "controls" / name
        same(native.identity(directory / "report.json"), row["build_report"],
             "Changed control build report")
        build = cases.parse_record((directory / "report.json").read_text())
        bound_build(build, directory, output / "controls" / (name + ".hepta"))
        require(Path(build["source"]["path"]).read_bytes() == source, "Changed control source")
        same(native.identity(directory / "control.jsonl.gz"), row["trace"], "Changed control trace")
        same(native.identity(directory / "control.stdout"), row["stdout"], "Changed control stdout")
        control = read_exact_records(Path(row["trace"]["path"]), cases.control_records(name), mismatches=True)
        expected_control = dict(status="DETECTED", native_calls=control["records"],
            entries=[item["entry"] for item in cases.control_records(name)],
            flags=dict(isolated=1, no_site=1, dont_write_bytecode=True))
        same(row["execution"], expected_control, "Control summary differs")
        incorrect_calls += control["records"]
        same(json.loads(Path(row["stdout"]["path"]).read_bytes()), row["execution"],
             "Control child stdout differs")
    for label in ("ordinary", "protected"):
        same(json.loads((output / (label + ".stdout")).read_bytes()), report[label],
             "Child stdout differs")
    return dict(status="PASS", ordinary_records=ordinary["records"],
                protected_records=protected["records"], compiled_controls=len(controls),
                incorrect_provider_records=incorrect_calls, original_catalog_order_checked=True,
                both_raw_u64_carriers_checked=True, complete_buffers_and_guards_checked=True,
                new_subject_calls=0, new_subject_compiles=0, new_library_loads=0)


def child(output, label, arguments, timeout=300):
    argv = [sys.executable, "-I", "-S", "-B", str(Path(__file__).resolve()), *arguments]
    result = subprocess.run(argv, capture_output=True, timeout=timeout)
    stdout, stderr = output / (label + ".stdout"), output / (label + ".stderr")
    stdout.write_bytes(result.stdout)
    stderr.write_bytes(result.stderr)
    process = dict(argv=argv, exit_code=result.returncode, interpreter=native.identity(sys.executable),
                   stdout=native.identity(stdout), stderr=native.identity(stderr))
    native.save(output / (label + ".process.json"), process)
    require(result.returncode == 0 and result.stderr == b"",
            "Native child failed: " + label + " / " + str(result.returncode))
    return json.loads(result.stdout), process


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core-compiler", type=Path, required=True)
    parser.add_argument("--compiler-directory", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="FAIL", output=str(output), guest_executions=0,
                  default_runtime_integrated=False, full_linux_acceptance="HOLD", processes={})
    try:
        report["source_inputs"] = {name: native.identity(ROOT / name) for name in INPUTS}
        report["build"] = native.build(output / "build", SOURCE, SPECS,
                                        args.core_compiler, args.compiler_directory)
        for label in ("ordinary", "protected"):
            report[label], report["processes"][label] = child(output, label, ["--" + label, str(output)])
        report["controls"] = []
        controls_directory = output / "controls"
        controls_directory.mkdir()
        for name, source in cases.control_sources():
            path = controls_directory / (name + ".hepta")
            path.write_bytes(source)
            directory = controls_directory / name
            built = native.build(directory, path, SPECS, args.core_compiler, args.compiler_directory)
            execution, process = child(directory, "control", ["--control", name,
                                       str(directory / "report.json"), str(directory)])
            report["processes"]["control/" + name] = process
            report["controls"].append(dict(name=name, execution=execution,
                build_report=native.identity(directory / "report.json"),
                trace=native.identity(directory / "control.jsonl.gz"),
                stdout=native.identity(directory / "control.stdout")))
        report["module_inputs"] = module_inputs()
        report["artifacts"] = {str(path.relative_to(output)): native.identity(path)
                               for path in sorted(output.rglob("*"))
                               if path.is_file() and path != output / "report.json"}
        report["status"] = "PASS"
        report["saved_replay"] = verify(report)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error))
        raise
    finally:
        native.save(output / "report.json", report)
    print(cases.canonical(dict(status=report["status"], output=str(output),
        ordinary_calls=report["ordinary"]["native_calls"], protected_calls=report["protected"]["native_calls"],
        compiled_controls=len(report["controls"]), incorrect_provider_calls=sum(
            row["execution"]["native_calls"] for row in report["controls"]), stack=report["build"]["stack"])))


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--ordinary":
        ordinary_worker(Path(sys.argv[2]))
    elif len(sys.argv) == 3 and sys.argv[1] == "--protected":
        protected_worker(Path(sys.argv[2]))
    elif len(sys.argv) == 5 and sys.argv[1] == "--control":
        control_worker(sys.argv[2], Path(sys.argv[3]), Path(sys.argv[4]))
    elif len(sys.argv) == 3 and sys.argv[1] == "--verify-saved":
        print(cases.canonical(verify(json.loads((Path(sys.argv[2]) / "report.json").read_bytes()))))
    else:
        main()
