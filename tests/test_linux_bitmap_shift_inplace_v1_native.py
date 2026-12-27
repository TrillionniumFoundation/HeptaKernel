#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Execute four single-owner HIA shifts, independent locked C, and exact saved replay."""
from __future__ import annotations

import argparse
from collections import Counter
import ctypes as C
import gzip
import json
import mmap
from pathlib import Path
import shutil
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Native qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import test_linux_bitmap_shift_v1_native as strict
import linux_bitmap_shift_inplace_v1_cases as cases
import author_linux_bitmap_shift_inplace_v1 as author

native = strict.native
require, same = strict.require, strict.same
identity_mapping, checked_process = strict.identity_mapping, strict.checked_process
ProtectedPages = strict.ProtectedPages
BUILD_ARTIFACTS = strict.BUILD_ARTIFACTS
SCHEMA = "heptakernel.linux-bitmap-shift-inplace-v1-native.v1"
SOURCE = ROOT / "src/linux_bitmap_shift_inplace_v1.hepta"
SPECS = {entry: dict(parameters=[7, 1, 1], effects=14) for entry in cases.ENTRIES}
INPUTS = (
    "src/linux_bitmap_shift_inplace_v1.hepta",
    "compatibility/native-linux-bitmap-shift-inplace-v1-abi.json",
    "tests/linux_bitmap_shift_inplace_v1_oracle.c",
    "tools/author_linux_bitmap_shift_inplace_v1.py",
    "tests/linux_bitmap_shift_inplace_v1_cases.py",
    "tests/test_linux_bitmap_shift_inplace_v1_native.py",
    "src/linux_bitmap_shift_v1.hepta",
    "compatibility/native-linux-bitmap-shift-v1-linux-source-lock.json",
    "tests/linux_bitmap_shift_v1_cases.py",
    "tests/linux_bitmap_shift_v1_reference.py",
    "tests/linux_bitmap_shift_v1_native_cases.py",
    "tests/fixtures/linux_bitmap_shift_v1/literal-goldens.py.txt",
    "tests/test_linux_bitmap_shift_v1_native.py",
    "tests/hia_primitives_native.py",
    "compatibility/hia-toolchain-lock.json",
    "compatibility/hia-link-disjoint-toolchain-lock.json",
    "compatibility/hia-view-prelink24-lock.json",
    "compatibility/disk-init-boot-stack-abi.json",
    "src/hia_view_prelink24.hepta",
)
MODULE_INPUTS = tuple(sorted(set(strict.MODULE_INPUTS) | {
    "tools/author_linux_bitmap_shift_inplace_v1.py",
    "tests/linux_bitmap_shift_inplace_v1_cases.py",
    "tests/test_linux_bitmap_shift_inplace_v1_native.py",
}))
ORACLE_ARTIFACTS = {"oracle.c", "oracle.so", "compile.stdout", "compile.stderr", "compile.process.json"}
ORACLE_FLAGS = ["-shared", "-fPIC", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-fno-strict-aliasing"]
OBSERVED_ROOTS = ("root_before", "root_after", "oracle_root_before", "oracle_root_after")


def write_record(stream, record):
    stream.write(cases.canonical(record) + "\n")


def authored_inputs():
    for path, expected in author.outputs().items():
        require(path.read_bytes() == expected, "Authored input differs: " + str(path))


def compile_oracle(output):
    directory = output / "oracle"
    directory.mkdir()
    source, library = directory / "oracle.c", directory / "oracle.so"
    source.write_bytes(author.oracle_bytes())
    executable = shutil.which("cc")
    require(executable is not None, "A local C compiler is required for the independent value oracle")
    compiler = Path(executable).resolve()
    argv = [str(compiler), *ORACLE_FLAGS, "-o", str(library), str(source)]
    result = subprocess.run(argv, capture_output=True, timeout=60)
    (directory / "compile.stdout").write_bytes(result.stdout)
    (directory / "compile.stderr").write_bytes(result.stderr)
    process = dict(argv=argv, exit_code=result.returncode, tool=native.identity(compiler),
                   stdout=native.identity(directory / "compile.stdout"),
                   stderr=native.identity(directory / "compile.stderr"))
    native.save(directory / "compile.process.json", process)
    require(result.returncode == 0 and not result.stdout and not result.stderr, "C oracle compile failed")
    parsed = native.elf(library.read_bytes())
    report = dict(source=native.identity(source), library=native.identity(library), compilation=process,
                  text_sha256=native.sha(parsed["sections"][".text"]["data"]),
                  numeric_word_profiles=[32, 64], native_abi="x86_64", same_array_as_dst_and_src=True)
    verify_oracle(report, output)
    return report


def verify_oracle(report, output):
    directory = output / "oracle"
    require(type(report) is dict and set(report) == {"source", "library", "compilation", "text_sha256",
            "numeric_word_profiles", "native_abi", "same_array_as_dst_and_src"}, "C oracle fields differ")
    for key, name in (("source", "oracle.c"), ("library", "oracle.so")):
        same(report[key], native.identity(directory / name), "C oracle identity differs")
    require((directory / "oracle.c").read_bytes() == author.oracle_bytes(), "C oracle source differs")
    process = report["compilation"]
    require(type(process) is dict and set(process) == {"argv", "exit_code", "tool", "stdout", "stderr"},
            "C compilation fields differ")
    same(cases.parse_record((directory / "compile.process.json").read_text()), process,
         "C saved compiler process differs")
    require(type(process["exit_code"]) is int and process["exit_code"] == 0, "C compiler failed")
    same(process["tool"], native.identity(process["tool"]["path"]), "C compiler identity differs")
    same(process["argv"], [process["tool"]["path"], *ORACLE_FLAGS,
                           "-o", str(directory / "oracle.so"), str(directory / "oracle.c")],
         "C compiler arguments differ")
    for stream in ("stdout", "stderr"):
        path = directory / ("compile." + stream)
        same(process[stream], native.identity(path), "C compiler stream differs")
        require(path.read_bytes() == b"", "C compiler diagnostic")
    parsed = native.elf((directory / "oracle.so").read_bytes())
    require(all("oracle_inplace" + str(width) in parsed["symbols"] for width in (32, 64)),
            "C oracle exports missing")
    same(report["text_sha256"], native.sha(parsed["sections"][".text"]["data"]), "C oracle text differs")
    same(report["numeric_word_profiles"], [32, 64], "C numeric profiles differ")
    require(report["native_abi"] == "x86_64" and report["same_array_as_dst_and_src"] is True,
            "C oracle execution profile differs")
    return parsed


class Oracle:
    def __init__(self, output, report):
        parsed = verify_oracle(report, output)
        self.library = C.CDLL(report["library"]["path"])
        self.functions = {}
        for width in (32, 64):
            fn = getattr(self.library, "oracle_inplace" + str(width))
            fn.argtypes = [C.c_void_p, C.c_size_t, C.c_uint64, C.c_uint64, C.c_uint]
            fn.restype = C.c_uint64
            self.functions[width] = fn
        self.text = parsed["sections"][".text"]["data"]
        self.address = C.cast(self.functions[32], C.c_void_p).value - parsed["symbols"]["oracle_inplace32"]["value"] + parsed["sections"][".text"]["address"]
        self.check()

    def check(self):
        require(C.string_at(self.address, len(self.text)) == self.text, "Loaded C oracle text changed")


def invoke(loaded, expected, oracle=None):
    raw = bytes.fromhex(expected["root_before"])
    data = C.create_string_buffer(raw, len(raw))
    offset = cases.PREFIX + expected["alignment"]
    pointer = C.addressof(data) + offset
    require(pointer % 8 == expected["alignment"], "Allocation alignment differs")
    actual = dict(expected, root_before=data.raw.hex())
    actual["return_u64"] = loaded[expected["entry"]](pointer, expected["length"],
                                                   expected["raw_shift"], expected["raw_nbits"])
    actual["root_after"] = data.raw.hex()
    if oracle is not None:
        other = C.create_string_buffer(raw, len(raw))
        operation, width = cases.PROFILES[expected["entry"]]
        actual["oracle_root_before"] = other.raw.hex()
        actual["oracle_return_u64"] = oracle.functions[width](C.addressof(other) + offset,
            expected["length"], expected["raw_shift"], expected["raw_nbits"], operation == "right")
        actual["oracle_root_after"] = other.raw.hex()
    return actual


def ordinary_worker(output):
    flags = checked_process()
    report = cases.parse_record((output / "build/report.json").read_text())
    oracle_report = cases.parse_record((output / "oracle/qualification.json").read_text())
    loaded, oracle = native.Loaded(report), Oracle(output, oracle_report)
    groups, entries, statuses, alignments = Counter(), Counter(), Counter(), Counter()
    observed = 0
    with gzip.open(output / "ordinary.jsonl.gz", "wt", encoding="utf-8") as stream:
        for expected in cases.expected_records():
            actual = invoke(loaded, expected, oracle)
            write_record(stream, actual)
            same(actual, expected, "Native/C/integer mismatch: " + expected["case"])
            groups[expected["group"]] += 1
            entries[expected["entry"]] += 1
            statuses[str(actual["return_u64"])] += 1
            alignments[str(expected["alignment"])] += 1
            observed += sum(len(bytes.fromhex(actual[key])) for key in OBSERVED_ROOTS)
    loaded.check(); oracle.check()
    require(sum(groups.values()) == cases.ORDINARY_CALLS, "Incomplete ordinary catalog")
    result = dict(status="PASS", native_calls=sum(groups.values()), oracle_calls=sum(groups.values()),
                  groups=dict(groups), entries=dict(entries), statuses=dict(statuses),
                  alignments=dict(alignments), complete_observed_bytes=observed, flags=flags)
    print(cases.canonical(result))


def protected_worker(output):
    flags = checked_process()
    loaded = native.Loaded(cases.parse_record((output / "build/report.json").read_text()))
    unavailable, pages = ProtectedPages(1), ProtectedPages(3)
    groups = Counter()
    page = mmap.PAGESIZE
    try:
        unavailable.protect(0, 1, 0)
        pages.protect(0, 1, 0); pages.protect(2, 1, 0)
        with gzip.open(output / "protected.jsonl.gz", "wt", encoding="utf-8") as stream:
            for expected in cases.noaccess_records():
                actual = dict(expected)
                actual["return_u64"] = loaded[expected["entry"]](
                    unavailable.address + expected["alignment"], expected["length"],
                    expected["raw_shift"], expected["raw_nbits"])
                write_record(stream, actual)
                same(actual, expected, "Invalid or empty in-place span accessed")
                groups[expected["group"]] += 1
            for expected in cases.guard_records(page):
                pointer = pages.address + page
                C.memmove(pointer, bytes.fromhex(expected["root_before"]), page)
                actual = dict(expected, root_before=C.string_at(pointer, page).hex())
                actual["return_u64"] = loaded[expected["entry"]](pointer + expected["page_offset"],
                    expected["length"], expected["raw_shift"], expected["raw_nbits"])
                actual["root_after"] = C.string_at(pointer, page).hex()
                write_record(stream, actual)
                same(actual, expected, "Protected in-place result differs")
                groups[expected["group"]] += 1
        loaded.check()
    finally:
        unavailable.close(); pages.close()
    print(cases.canonical(dict(status="PASS", native_calls=sum(groups.values()),
                              groups=dict(groups), page_bytes=page, flags=flags)))


def control_worker(name, build_path, output):
    flags = checked_process()
    loaded = native.Loaded(cases.parse_record(build_path.read_text()))
    entries = []
    with gzip.open(output / "control.jsonl.gz", "wt", encoding="utf-8") as stream:
        for expected in cases.control_records(name):
            actual = invoke(loaded, expected)
            write_record(stream, actual)
            validate_observation(actual, expected)
            require(cases.canonical(actual) != cases.canonical(expected), "Incorrect provider escaped")
            entries.append(expected["entry"])
    loaded.check()
    print(cases.canonical(dict(status="DETECTED", native_calls=len(entries), entries=entries, flags=flags)))


def validate_observation(actual, expected):
    require(type(actual) is dict and set(actual) == set(expected), "Observation fields differ")
    for key in ("return_u64", "oracle_return_u64"):
        if key in expected:
            require(type(actual[key]) is int and 0 <= actual[key] <= cases.U64,
                    "Native/oracle return must be an exact u64")
    for key in OBSERVED_ROOTS:
        if key in expected:
            value = actual[key]
            require(type(value) is str, "Observed memory must be hexadecimal text")
            raw = bytes.fromhex(value)
            require(raw.hex() == value and len(value) == len(expected[key]),
                    "Noncanonical memory or wrong allocation extent")


def read_exact_records(path, expected_records, *, mismatches=False):
    count, observed, groups, entries, statuses, alignments = 0, 0, Counter(), Counter(), Counter(), Counter()
    with gzip.open(path, "rt", encoding="utf-8") as stream:
        for expected in expected_records:
            line = next(stream, None)
            require(line is not None, "Truncated native catalog")
            actual = cases.parse_record(line)
            validate_observation(actual, expected)
            if mismatches:
                before = set(expected) - {"return_u64", "root_after"}
                same({key: actual[key] for key in before}, {key: expected[key] for key in before},
                     "Incorrect-provider input differs")
                require(cases.canonical(actual) != cases.canonical(expected), "Incorrect provider has no mismatch")
            else:
                same(actual, expected, "Saved catalog differs at record " + str(count))
            count += 1
            groups[expected["group"]] += 1
            entries[expected["entry"]] += 1
            statuses[str(actual["return_u64"])] += 1
            if "alignment" in expected:
                alignments[str(expected["alignment"])] += 1
            observed += sum(len(bytes.fromhex(actual[key])) for key in OBSERVED_ROOTS if key in actual)
        require(stream.read() == "", "Unexpected extra catalog records")
    return dict(records=count, groups=dict(groups), entries=dict(entries), statuses=dict(statuses),
                alignments=dict(alignments), observed_bytes=observed)


def required_artifacts():
    names = {"build/" + leaf for leaf in BUILD_ARTIFACTS | {"report.json"}}
    names.update("oracle/" + leaf for leaf in ORACLE_ARTIFACTS | {"qualification.json"})
    for label in ("ordinary", "protected"):
        names.update(label + suffix for suffix in (".jsonl.gz", ".stdout", ".stderr", ".process.json"))
    for name in cases.CONTROL_NAMES:
        names.add("controls/" + name + ".hepta")
        names.update("controls/" + name + "/" + leaf for leaf in BUILD_ARTIFACTS |
                     {"report.json", "control.jsonl.gz", "control.stdout", "control.stderr", "control.process.json"})
    return names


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
    linked = native.verify_build(build)
    for field, section in (("text_bytes", ".text"), ("metadata_bytes", ".hia.abi")):
        require(type(build[field]) is int and build[field] == linked["sections"][section]["size"],
                "Build section size differs: " + field)


def verify_bindings(report):
    output = Path(report["output"])
    require(output.is_absolute() and output.resolve() == output, "Noncanonical output path")
    processes = {"ordinary", "protected"} | {"control/" + name for name in cases.CONTROL_NAMES}
    for key, expected in (("source_inputs", set(INPUTS)), ("module_inputs", set(MODULE_INPUTS)),
                          ("artifacts", required_artifacts()), ("processes", processes)):
        require(type(report[key]) is dict and set(report[key]) == expected, "Required " + key + " set differs")
    inventory = {str(p.relative_to(output)) for p in output.rglob("*") if p.is_file() and p != output / "report.json"}
    require(inventory == required_artifacts(), "Output file inventory differs")
    identity_mapping(report["source_inputs"], ROOT, INPUTS, "Source inputs")
    identity_mapping(report["module_inputs"], ROOT, MODULE_INPUTS, "Module inputs")
    identity_mapping(report["artifacts"], output, required_artifacts(), "Artifacts")
    authored_inputs()
    interpreter = report["processes"]["ordinary"]["interpreter"]
    same(native.identity(interpreter["path"]), interpreter, "Interpreter identity differs")
    for key in sorted(processes):
        process = report["processes"][key]
        if key in ("ordinary", "protected"):
            directory, label, arguments = output, key, ["--" + key, str(output)]
        else:
            name = key.split("/", 1)[1]
            directory, label = output / "controls" / name, "control"
            arguments = ["--control", name, str(directory / "report.json"), str(directory)]
        require(type(process) is dict and set(process) == {"argv", "exit_code", "interpreter", "stdout", "stderr"},
                "Child process fields differ")
        same(cases.parse_record((directory / (label + ".process.json")).read_text()), process,
             "Saved child process differs")
        same(process["interpreter"], interpreter, "Child interpreter differs")
        require(type(process["exit_code"]) is int and process["exit_code"] == 0, "Child process failed")
        argv = process["argv"]
        require(type(argv) is list and len(argv) == 5 + len(arguments), "Child argument count differs")
        require(Path(argv[0]).resolve() == Path(interpreter["path"]), "Child executable differs")
        same(argv[1:], ["-I", "-S", "-B", str(Path(__file__).resolve()), *arguments], "Child arguments differ")
        for stream in ("stdout", "stderr"):
            same(process[stream], native.identity(directory / (label + "." + stream)), "Child stream differs")
        require((directory / (label + ".stderr")).read_bytes() == b"", "Child diagnostic")
    bound_build(report["build"], output / "build", SOURCE)
    verify_oracle(report["oracle"], output)
    same(cases.parse_record((output / "oracle/qualification.json").read_text()), report["oracle"],
         "C worker qualification differs")
    return output


def verify(report, *, require_summary=True):
    required = {"schema", "status", "output", "source_inputs", "module_inputs", "artifacts", "processes",
                "build", "oracle", "ordinary", "protected", "controls", "guest_executions",
                "default_runtime_integrated", "full_linux_acceptance"}
    if require_summary:
        required.add("saved_replay")
    require(type(report) is dict and set(report) == required, "Campaign fields differ")
    require(report["schema"] == SCHEMA and report["status"] == "PASS", "Incomplete native campaign")
    require(type(report["guest_executions"]) is int and report["guest_executions"] == 0
            and report["default_runtime_integrated"] is False and report["full_linux_acceptance"] == "HOLD",
            "Incorrect integration scope")
    output = verify_bindings(report)
    ordinary = read_exact_records(output / "ordinary.jsonl.gz", cases.expected_records())
    require(ordinary["records"] == cases.ORDINARY_CALLS, "Incomplete ordinary execution")
    flags = dict(isolated=1, no_site=1, dont_write_bytecode=True)
    expected_ordinary = dict(status="PASS", native_calls=ordinary["records"], oracle_calls=ordinary["records"],
        groups=ordinary["groups"], entries=ordinary["entries"], statuses=ordinary["statuses"],
        alignments=ordinary["alignments"], complete_observed_bytes=ordinary["observed_bytes"], flags=flags)
    same(report["ordinary"], expected_ordinary, "Ordinary execution summary differs")
    page = report["protected"]["page_bytes"]
    protected = read_exact_records(output / "protected.jsonl.gz", cases.protected_records(page))
    same(report["protected"], dict(status="PASS", native_calls=protected["records"], groups=protected["groups"],
                                  page_bytes=page, flags=flags), "Protected execution summary differs")
    controls = list(cases.control_sources())
    require(type(report["controls"]) is list and len(report["controls"]) == len(controls), "Control count differs")
    incorrect = 0
    for row, (name, source) in zip(report["controls"], controls):
        require(type(row) is dict and set(row) == {"name", "execution", "build_report", "trace", "stdout"},
                "Control fields differ")
        require(row["name"] == name, "Control order differs")
        directory = output / "controls" / name
        same(row["build_report"], native.identity(directory / "report.json"), "Control build report differs")
        built = cases.parse_record((directory / "report.json").read_text())
        bound_build(built, directory, output / "controls" / (name + ".hepta"))
        require(Path(built["source"]["path"]).read_bytes() == source, "Control source differs")
        same(row["trace"], native.identity(directory / "control.jsonl.gz"), "Control trace differs")
        same(row["stdout"], native.identity(directory / "control.stdout"), "Control stdout differs")
        control = read_exact_records(directory / "control.jsonl.gz", cases.control_records(name), mismatches=True)
        summary = dict(status="DETECTED", native_calls=control["records"],
                       entries=[x["entry"] for x in cases.control_records(name)], flags=flags)
        same(row["execution"], summary, "Control summary differs")
        same(cases.parse_record((directory / "control.stdout").read_text()), summary, "Control stdout differs")
        incorrect += control["records"]
    for label in ("ordinary", "protected"):
        same(cases.parse_record((output / (label + ".stdout")).read_text()), report[label], "Child stdout differs")
    result = dict(status="PASS", ordinary_records=ordinary["records"], oracle_records=ordinary["records"],
                  protected_records=protected["records"], compiled_controls=len(controls),
                  incorrect_provider_records=incorrect, projected_catalog_order_checked=True,
                  both_raw_u64_carriers_checked=True, complete_buffers_and_guards_checked=True,
                  new_subject_calls=0, new_subject_compiles=0, new_library_loads=0, new_oracle_calls=0)
    if require_summary:
        same(report["saved_replay"], result, "Saved replay summary differs")
    return result


def child(output, label, arguments):
    argv = [sys.executable, "-I", "-S", "-B", str(Path(__file__).resolve()), *arguments]
    result = subprocess.run(argv, capture_output=True, timeout=300)
    stdout, stderr = output / (label + ".stdout"), output / (label + ".stderr")
    stdout.write_bytes(result.stdout); stderr.write_bytes(result.stderr)
    process = dict(argv=argv, exit_code=result.returncode, interpreter=native.identity(sys.executable),
                   stdout=native.identity(stdout), stderr=native.identity(stderr))
    native.save(output / (label + ".process.json"), process)
    require(result.returncode == 0 and not result.stderr, "Native child failed: " + label)
    return cases.parse_record(result.stdout), process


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
        authored_inputs()
        report["source_inputs"] = {name: native.identity(ROOT / name) for name in INPUTS}
        report["build"] = native.build(output / "build", SOURCE, SPECS, args.core_compiler, args.compiler_directory)
        report["oracle"] = compile_oracle(output)
        native.save(output / "oracle/qualification.json", report["oracle"])
        for label in ("ordinary", "protected"):
            report[label], report["processes"][label] = child(output, label, ["--" + label, str(output)])
        report["controls"] = []
        (output / "controls").mkdir()
        for name, source in cases.control_sources():
            path = output / "controls" / (name + ".hepta")
            path.write_bytes(source)
            directory = output / "controls" / name
            native.build(directory, path, SPECS, args.core_compiler, args.compiler_directory)
            execution, process = child(directory, "control", ["--control", name, str(directory / "report.json"), str(directory)])
            report["processes"]["control/" + name] = process
            report["controls"].append(dict(name=name, execution=execution,
                build_report=native.identity(directory / "report.json"), trace=native.identity(directory / "control.jsonl.gz"),
                stdout=native.identity(directory / "control.stdout")))
        report["module_inputs"] = strict.module_inputs()
        report["artifacts"] = {str(p.relative_to(output)): native.identity(p) for p in sorted(output.rglob("*"))
                               if p.is_file() and p != output / "report.json"}
        report["status"] = "PASS"
        report["saved_replay"] = verify(report, require_summary=False)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error))
        raise
    finally:
        native.save(output / "report.json", report)
    print(cases.canonical(dict(status=report["status"], output=str(output), ordinary_calls=report["ordinary"]["native_calls"],
        oracle_calls=report["ordinary"]["oracle_calls"], protected_calls=report["protected"]["native_calls"],
        compiled_controls=len(report["controls"]), incorrect_provider_calls=sum(x["execution"]["native_calls"] for x in report["controls"]),
        stack=report["build"]["stack"])))


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--ordinary":
        ordinary_worker(Path(sys.argv[2]))
    elif len(sys.argv) == 3 and sys.argv[1] == "--protected":
        protected_worker(Path(sys.argv[2]))
    elif len(sys.argv) == 5 and sys.argv[1] == "--control":
        control_worker(sys.argv[2], Path(sys.argv[3]), Path(sys.argv[4]))
    elif len(sys.argv) == 3 and sys.argv[1] == "--verify-saved":
        print(cases.canonical(verify(cases.parse_record((Path(sys.argv[2]) / "report.json").read_text()))))
    else:
        main()
