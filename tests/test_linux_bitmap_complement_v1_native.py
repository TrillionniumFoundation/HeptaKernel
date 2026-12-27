#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile and execute the unchanged Linux bitmap complement HIA leaf."""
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
    raise SystemExit("Native complement checks require assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import hia_primitives_native as native
import linux_bitmap_complement_native_cases as catalog
import linux_bitmap_complement_v1_reference as reference

SOURCE = ROOT / "src/linux_bitmap_complement_v1.hepta"
SOURCE_SHA256 = "da2abbab32e2f77f6929fd6dc46e06098d69ff7bb35d6e95c1d3e9e3e402d977"
SPECS = {name: dict(parameters=[6, 7, 1], effects=14) for name in catalog.EXPORTS}
SCHEMA = "heptakernel.linux-bitmap-complement-native.v2"
SCOPE = dict(ordinary_native=True, guest_executions=0, default_runtime_integrated=False,
             physical_allocator_integrated=False, full_linux_acceptance="HOLD")

# This set is part of the execution protocol. It is reconstructed independently
# of the supplied report and includes compiler qualification, prelink and stack
# policy inputs as well as every repository module used by this runner.
SOURCE_INPUT_NAMES = frozenset("""
compatibility/disk-init-boot-stack-abi.json
compatibility/hia-irq-user-toolchain-lock.json
compatibility/hia-kernel-rf-toolchain-lock.json
compatibility/hia-kernel-toolchain-lock.json
compatibility/hia-kernel-views-toolchain-lock.json
compatibility/hia-link-disjoint-toolchain-lock.json
compatibility/hia-link-scalar-toolchain-lock.json
compatibility/hia-link-subviews-toolchain-lock.json
compatibility/hia-link-views-toolchain-lock.json
compatibility/hia-pf-user-toolchain-lock.json
compatibility/hia-syscall-capture-toolchain-lock.json
compatibility/hia-toolchain-lock.json
compatibility/hia-user-frame-toolchain-lock.json
compatibility/hia-user-views-toolchain-lock.json
compatibility/hia-usercopy-toolchain-lock.json
compatibility/hia-view-prelink24-lock.json
compatibility/hia-vm-views-toolchain-lock.json
compatibility/native-linux-bitmap-complement-v1-abi.json
compatibility/native-linux-bitmap-complement-v1-linux-source-lock.json
compatibility/qemu-pf-rsvd-toolchain-lock.json
src/hia_view_prelink.hepta
src/hia_view_prelink24.hepta
src/linux_bitmap_complement_v1.hepta
tests/hia_link_scalar_support.py
tests/hia_link_views_support.py
tests/hia_primitives_native.py
tests/linux_bitmap_complement_native_cases.py
tests/linux_bitmap_complement_v1_cases.py
tests/linux_bitmap_complement_v1_reference.py
tests/test_hia_link_scalar.py
tests/test_linux_bitmap_complement_v1_native.py
tests/test_linux_bitmap_complement_v1_replay.py
tests/vfs_exec_io_syscall_support.py
tests/vfs_exec_pio_syscall_support.py
tests/vfs_io_syscall_support.py
tests/vfs_lifecycle_syscall_support.py
tests/vfs_scalar_syscall_support.py
tests/virtio_blk_legacy_support.py
tools/author_hia_scalar_prelink.py
tools/author_hia_view_prelink.py
tools/bootstrap_hia_kernel.py
tools/bootstrap_hia_link_disjoint.py
tools/bootstrap_hia_link_scalar.py
tools/bootstrap_hia_link_subviews.py
tools/bootstrap_hia_link_views.py
tools/build_hia_vfs_linked_io.py
tools/check_stack_unsigned_core_arithmetic.py
tools/hia_link_disjoint_overlay.py
tools/hia_link_scalar_overlay.py
tools/hia_link_subviews_overlay.py
tools/hia_link_views_overlay.py
tools/hia_object_snapshot.py
tools/hia_ordinary_elf.py
tools/hia_view_prelink24.py
tools/linux_bitmap_complement_v1.mk
""".split())
BUILD_ARTIFACT_NAMES = frozenset("""
admission/bundle.bin
admission/gate-output.bin
admission/gate-workspace.bin
admission/gate.hepta
admission/gate.o
admission/gate.so
admission/gate.stderr
admission/gate.stdout
link.json
link.stderr
link.stdout
objects/subject.compile-0.stderr
objects/subject.compile-0.stdout
objects/subject.compile-1.stderr
objects/subject.compile-1.stdout
objects/subject.hepta
objects/subject.o
subject.so
""".split())
CONTROL_NAMES = ("copy-without-complement", "raw-count-not-low32", "truncated-complete-tail-word")


def require(value, message):
    if not value:
        raise ValueError(message)


def exact(actual, expected, message):
    require(catalog.canonical(actual) == catalog.canonical(expected), message)


def canonical_path(value):
    require(type(value) is str, "Path must be a string")
    path = Path(value)
    require(path.is_absolute() and str(path.resolve()) == value, "Path is not canonical: " + value)
    return path


def identity_map(directory, names):
    return {name: native.identity(directory / name) for name in sorted(names)}


def verify_identity_map(mapping, directory, names, label):
    require(type(mapping) is dict and set(mapping) == set(names), label + " inventory differs")
    for name in sorted(names):
        path = directory / name
        require(str(path.resolve()) == str(path), label + " member path is not canonical: " + name)
        exact(mapping[name], native.identity(path), label + " member identity differs: " + name)
        if path.suffix == ".json":
            catalog.read_json(path.read_bytes())


def artifact_names():
    names = {"build/" + name for name in BUILD_ARTIFACT_NAMES}
    names.add("build/report.json")
    names.add("ordinary/observations.jsonl.gz")
    for label in ("ordinary", "protected"):
        names.update(label + suffix for suffix in (".stdout", ".stderr", ".process.json"))
    for name in CONTROL_NAMES:
        prefix = "controls/" + name + "/"
        names.add("controls/" + name + ".hepta")
        names.update(prefix + member for member in BUILD_ARTIFACT_NAMES)
        names.update(prefix + member for member in (
            "report.json", "observations/observations.jsonl.gz",
            "control.stdout", "control.stderr", "control.process.json"))
    return frozenset(names)


def worker_command(arguments):
    return [str(Path(sys.executable).resolve()), "-I", "-S", "-B",
            str(Path(__file__).resolve()), *arguments]


def verify_process_record(record, arguments):
    expected = dict(argv=worker_command(arguments), returncode=0,
                    interpreter=native.identity(sys.executable))
    exact(record, expected, "Worker process receipt differs")


def verify_process(directory, label, arguments, result):
    record = catalog.read_json((directory / (label + ".process.json")).read_bytes())
    verify_process_record(record, arguments)
    require((directory / (label + ".stderr")).read_bytes() == b"", "Worker diagnostics")
    exact(catalog.read_json((directory / (label + ".stdout")).read_bytes()), result,
          "Worker output differs")


def verify_primitive_build(build, directory, source):
    require(type(build) is dict and build["output"] == str(directory), "Native build directory differs")
    exact(build["exports"], SPECS, "Native export set differs")
    for field, path in (("source", source), ("object", directory / "objects/subject.o"),
                        ("library", directory / "subject.so"), ("helper", Path(native.__file__).resolve())):
        exact(build[field], native.identity(path), "Native build identity differs: " + field)
    verify_identity_map(build["artifacts"], directory, BUILD_ARTIFACT_NAMES, "Native build artifacts")
    exact(catalog.read_json((directory / "report.json").read_bytes()), build,
          "Stored native build report differs")
    compiler = canonical_path(build["compiler"]["path"])
    catalog.read_json((compiler.parent / "report.json").read_bytes())
    native.verify_build(build)


def invoke(loaded, expected):
    allocations = [C.create_string_buffer(bytes.fromhex(value), len(bytes.fromhex(value)))
                   for value in expected["before"]]
    args = []
    for buffer, length, alignment in zip(allocations, expected["lengths"], expected["alignments"]):
        address = C.addressof(buffer) + 32 + alignment
        assert address % 8 == alignment
        args += [address, length]
    before = [buffer.raw.hex() for buffer in allocations]
    code = loaded[expected["entry"]](*args, expected["raw_nbits"])
    return {**expected, "before": before, "result": code,
            "after": [buffer.raw.hex() for buffer in allocations]}


def execute(build_report, directory, incorrect=False):
    loaded = native.Loaded(build_report)
    counts = Counter()
    path = directory / "observations.jsonl.gz"
    with gzip.open(path, "wt", encoding="utf-8") as stream:
        for index, case in enumerate(catalog.cases()):
            expected = catalog.expected(index, case)
            observed = invoke(loaded, expected)
            stream.write(catalog.canonical(observed) + "\n")
            counts[case["group"]] += 1
            if catalog.canonical(observed) != catalog.canonical(expected):
                assert incorrect, (index, case["label"])
                loaded.check()
                return dict(status="DETECTED", calls_before_detection=index + 1,
                            mismatch_index=index, last_observation=observed)
    assert not incorrect, "Compiled incorrect provider was accepted"
    loaded.check()
    assert sum(counts.values()) == catalog.ORDINARY_CALLS
    return dict(status="PASS", native_calls=sum(counts.values()), groups=dict(counts),
                complete_allocation_comparisons=sum(counts.values()))


def protected_plan():
    for entry, width in reference.ENTRIES.items():
        size = width // 8
        noaccess = [
            (0, 4097, 0, reference.EINVAL),
            (0, reference.MASK64, 0, reference.EINVAL),
            (4097, 0, 0, reference.EINVAL),
            (reference.MASK64, 0, 0, reference.EINVAL),
            (0, 0, 0, 0), (0, 0, 1 << 32, 0),
            (0, 0, 0xFFFFFFFF00000000, 0),
            (0, 0, 32769, reference.EINVAL),
            (0, 0, 0xFFFFFFFF, reference.EINVAL),
            (0, 0, reference.MASK64, reference.EINVAL),
            (size - 1, size, 1, reference.EINVAL),
            (size, size - 1, 1, reference.EINVAL),
            (0, 4096, 1, reference.EINVAL),
        ]
        for index, (source_len, dest_len, nbits, code) in enumerate(noaccess):
            yield dict(entry=entry, kind="inaccessible-refusal-or-empty", case=index,
                       lengths=[source_len, dest_len], raw_nbits=nbits, expected_result=code)
        for nbits in (1, width - 1, width, width + 1, 32768, (1 << 32) | (width + 1)):
            low = nbits & 0xFFFFFFFF
            required = ((low + width - 1) // width) * size
            yield dict(entry=entry, kind="readonly-source-and-end-guards", case=nbits,
                       lengths=[required, required], raw_nbits=nbits, expected_result=0)


def protected_expected(index, item):
    row = dict(index=index, **item, result=item["expected_result"])
    if item["kind"] == "inaccessible-refusal-or-empty":
        return dict(**row, before=None, after=None)
    source_page = bytes((31 + i * 37) % 256 for i in range(4096))
    dest_page = bytes((163 + i * 71) % 256 for i in range(4096))
    length = item["lengths"][0]
    expected = reference.expected(item["entry"], source_page[-length:], dest_page[-length:],
                                  item["raw_nbits"])
    assert expected["return"] == 0
    return dict(**row, before=[source_page.hex(), dest_page.hex()],
                after=[source_page.hex(), (dest_page[:-length] + expected["output"]).hex()])


def protected_worker(output):
    assert mmap.PAGESIZE == 4096
    loaded = native.Loaded(catalog.read_json((output / "build/report.json").read_bytes()))
    libc = C.CDLL(None, use_errno=True)
    libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
    libc.mprotect.restype = C.c_int
    mappings, pointers = [], []
    for _ in range(2):
        mapping = mmap.mmap(-1, 3 * 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE)
        pointer = C.addressof(C.c_ubyte.from_buffer(mapping))
        assert libc.mprotect(pointer, 4096, 0) == 0
        assert libc.mprotect(pointer + 8192, 4096, 0) == 0
        mappings.append(mapping); pointers.append(pointer)
    records = []
    try:
        for index, item in enumerate(protected_plan()):
            expected = protected_expected(index, item)
            if item["kind"] == "inaccessible-refusal-or-empty":
                addresses = pointers
            else:
                assert libc.mprotect(pointers[0] + 4096, 4096, mmap.PROT_READ | mmap.PROT_WRITE) == 0
                for mapping, value in zip(mappings, expected["before"]):
                    mapping[4096:8192] = bytes.fromhex(value)
                assert libc.mprotect(pointers[0] + 4096, 4096, mmap.PROT_READ) == 0
                addresses = [pointer + 8192 - length
                             for pointer, length in zip(pointers, item["lengths"])]
            before = ([mapping[4096:8192].hex() for mapping in mappings]
                      if expected["before"] is not None else None)
            code = loaded[item["entry"]](addresses[0], item["lengths"][0],
                                          addresses[1], item["lengths"][1], item["raw_nbits"])
            after = None
            if before is not None:
                after = [mapping[4096:8192].hex() for mapping in mappings]
            observed = dict(expected, result=code, before=before, after=after)
            records.append(observed)
            assert catalog.canonical(observed) == catalog.canonical(expected), item
        loaded.check()
    finally:
        for mapping, pointer in zip(mappings, pointers):
            assert libc.mprotect(pointer, 3 * 4096, mmap.PROT_READ | mmap.PROT_WRITE) == 0
            mapping.close()
    print(catalog.canonical(dict(status="PASS", calls=len(records), records=records)))


def control_sources():
    source = SOURCE.read_bytes()
    changes = (
        ("copy-without-complement", b"_ = buffer.store(co_destination,co_at,co_byte)",
         b"_ = buffer.store(co_destination,co_at,co_value)"),
        ("raw-count-not-low32", b'no_mask:u64 = const() {"value":4294967295}',
         b'no_mask:u64 = const() {"value":18446744073709551615}'),
        ("truncated-complete-tail-word", b"ex_required:u64 = int.shl.checked(ex_words,ex_log_bytes)",
         b'ex_required:u64 = const() {"value":1}'),
    )
    assert tuple(name for name, _, _ in changes) == CONTROL_NAMES
    for name, before, after in changes:
        assert source.count(before) == 2
        yield name, source.replace(before, after)


def child(output, name, arguments):
    argv = worker_command(arguments)
    process = subprocess.run(argv, capture_output=True, timeout=180)
    (output / (name + ".stdout")).write_bytes(process.stdout)
    (output / (name + ".stderr")).write_bytes(process.stderr)
    native.save(output / (name + ".process.json"),
                dict(argv=argv, returncode=process.returncode, interpreter=native.identity(sys.executable)))
    assert process.returncode == 0 and not process.stderr, (name, process.returncode, process.stderr)
    return catalog.read_json(process.stdout)


def input_paths():
    return [ROOT / name for name in sorted(SOURCE_INPUT_NAMES)]


def replay(report):
    assert report["schema"] == SCHEMA and report["status"] == "PASS"
    exact(report["scope"], SCOPE, "Qualification scope differs")
    output = canonical_path(report["output"])
    assert report["build"]["source"]["sha256"] == SOURCE_SHA256
    verify_identity_map(report["source_inputs"], ROOT, SOURCE_INPUT_NAMES, "Source inputs")
    verify_identity_map(report["artifacts"], output, artifact_names(), "Campaign artifacts")
    verify_primitive_build(report["build"], output / "build", SOURCE)
    ordinary = catalog.replay_file(output / "ordinary/observations.jsonl.gz")
    assert ordinary["records"] == catalog.ORDINARY_CALLS
    exact(report["execution"],
          dict(status="PASS", native_calls=catalog.ORDINARY_CALLS,
               groups={"original": 9392, "independent-alignments": 512, "every-byte-value": 512},
               complete_allocation_comparisons=catalog.ORDINARY_CALLS),
          "Ordinary native execution summary differs")
    protected = dict(status="PASS", calls=38,
                     records=[protected_expected(i, item) for i, item in enumerate(protected_plan())])
    assert len(protected["records"]) == protected["calls"]
    exact(report["protected"], protected, "Protected native observations differ")
    verify_process(output, "ordinary", ["--ordinary", str(output)], report["execution"])
    verify_process(output, "protected", ["--protected", str(output)], report["protected"])
    controls = list(control_sources())
    assert [row["name"] for row in report["controls"]] == [name for name, _ in controls]
    incorrect_calls = 0
    for row, (name, source) in zip(report["controls"], controls):
        require(set(row) == {"name", "build_report", "execution"}, "Incorrect-provider fields differ")
        directory = output / "controls" / name
        path = directory / "report.json"
        exact(row["build_report"], native.identity(path), "Incorrect-provider report identity differs")
        build = catalog.read_json(path.read_bytes())
        source_path = output / "controls" / (name + ".hepta")
        verify_primitive_build(build, directory, source_path)
        assert source_path.read_bytes() == source
        result = catalog.replay_file(directory / "observations/observations.jsonl.gz", True)
        exact(result, row["execution"], "Incorrect-provider execution differs")
        verify_process(directory, "control", ["--control", str(directory)], result)
        incorrect_calls += result["calls_before_detection"]
    assert report["counts"] == dict(correct_subject_calls=catalog.ORDINARY_CALLS + 38,
                                    ordinary_subject_calls=catalog.ORDINARY_CALLS,
                                    protected_subject_calls=38, incorrect_provider_calls=incorrect_calls,
                                    compiled_incorrect_providers=3, subject_compiler_invocations=8,
                                    prelink_compiler_invocations=4, native_prelink_calls=4)
    return dict(status="PASS", ordinary=ordinary, protected_records=38, compiled_controls=3,
                incorrect_provider_records=incorrect_calls, new_subject_calls=0,
                new_subject_compiles=0, new_subject_library_loads=0,
                exact_source_input_files=len(SOURCE_INPUT_NAMES),
                exact_campaign_artifacts=len(artifact_names()),
                exact_native_build_artifacts=4 * len(BUILD_ARTIFACT_NAMES),
                verified_worker_processes=5, duplicate_json_keys_rejected=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core-compiler", required=True, type=Path)
    parser.add_argument("--compiler-directory", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="FAIL", output=str(output), scope=SCOPE)
    try:
        assert native.identity(SOURCE)["sha256"] == SOURCE_SHA256
        report["source_inputs"] = identity_map(ROOT, SOURCE_INPUT_NAMES)
        report["build"] = native.build(output / "build", SOURCE, SPECS,
                                       args.core_compiler, args.compiler_directory)
        (output / "ordinary").mkdir()
        report["execution"] = child(output, "ordinary", ["--ordinary", str(output)])
        report["protected"] = child(output, "protected", ["--protected", str(output)])
        controls = output / "controls"
        controls.mkdir()
        report["controls"] = []
        for name, source in control_sources():
            source_path = controls / (name + ".hepta")
            source_path.write_bytes(source)
            directory = controls / name
            native.build(directory, source_path, SPECS, args.core_compiler, args.compiler_directory)
            (directory / "observations").mkdir()
            result = child(directory, "control", ["--control", str(directory)])
            report["controls"].append(dict(name=name, build_report=native.identity(directory / "report.json"),
                                           execution=result))
        report["counts"] = dict(correct_subject_calls=catalog.ORDINARY_CALLS + 38,
                                ordinary_subject_calls=catalog.ORDINARY_CALLS,
                                protected_subject_calls=38,
                                incorrect_provider_calls=sum(r["execution"]["calls_before_detection"]
                                                             for r in report["controls"]),
                                compiled_incorrect_providers=3, subject_compiler_invocations=8,
                                prelink_compiler_invocations=4, native_prelink_calls=4)
        actual_names = {str(path.relative_to(output)) for path in output.rglob("*") if path.is_file()}
        require(actual_names == artifact_names(), "Produced campaign artifact inventory differs")
        report["artifacts"] = identity_map(output, artifact_names())
        report["status"] = "PASS"
        report["replay"] = replay(report)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error))
        raise
    finally:
        native.save(output / "report.json", report)
    print(json.dumps(dict(status=report["status"], counts=report["counts"], stack=report["build"]["stack"],
                          report=native.identity(output / "report.json")), sort_keys=True))


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--ordinary":
        directory = Path(sys.argv[2])
        built = catalog.read_json((directory / "build/report.json").read_bytes())
        print(catalog.canonical(execute(built, directory / "ordinary")))
    elif len(sys.argv) == 3 and sys.argv[1] == "--protected":
        protected_worker(Path(sys.argv[2]))
    elif len(sys.argv) == 3 and sys.argv[1] == "--control":
        directory = Path(sys.argv[2])
        built = catalog.read_json((directory / "report.json").read_bytes())
        print(catalog.canonical(execute(built, directory / "observations", incorrect=True)))
    elif len(sys.argv) == 3 and sys.argv[1] == "--verify-saved":
        print(catalog.canonical(replay(catalog.read_json((Path(sys.argv[2]) / "report.json").read_bytes()))))
    else:
        main()
