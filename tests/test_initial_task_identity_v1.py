#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute and independently replay all initial-task identity exports."""
from __future__ import annotations
import argparse
import copy
import ctypes
import json
import mmap
from pathlib import Path
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Identity qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import initial_task_identity_v1_build_support as build
import initial_task_identity_v1_oracle as oracle
import task_accounting_reap_replay_guard_v2 as replay_guard

SCHEMA = "heptakernel.initial-task-identity-host.v1"
GUARD = 64
EXPORTS = dict(zip(oracle.NAMES, build.EXPORTS, strict=True))
PARAMETERS = {row["name"]: row["parameters"] for row in json.loads(build.ABI.read_bytes())["exports"]}
sha = build.sha
identity = build.identity


def guard_bytes(seed, side):
    return bytes((seed * 13 + side * 97 + index * 7) & 255 for index in range(GUARD))


class Allocation:
    def __init__(self, raw, seed):
        self.seed = seed
        self.size = len(raw)
        self.initial_left = guard_bytes(seed, 0)
        self.initial_right = guard_bytes(seed, 1)
        self.storage = ctypes.create_string_buffer(self.initial_left + raw + self.initial_right,
                                                   GUARD + len(raw) + GUARD)
        self.address = ctypes.addressof(self.storage) + GUARD

    def envelope(self):
        return ctypes.string_at(ctypes.addressof(self.storage), GUARD + self.size + GUARD)

    def payload(self):
        return ctypes.string_at(self.address, self.size)

    def replace(self, raw):
        assert len(raw) == self.size
        self.check()
        ctypes.memmove(self.address, raw, self.size)
        self.check()

    def check(self):
        raw = self.envelope()
        assert raw[:GUARD] == self.initial_left and raw[-GUARD:] == self.initial_right


def load_library(path):
    library = ctypes.CDLL(str(Path(path).resolve()))
    functions = {}
    for name, symbol in EXPORTS.items():
        function = getattr(library, symbol)
        function.argtypes = [item for _ in oracle.SIZES[name] for item in (ctypes.c_void_p, ctypes.c_size_t)]
        function.restype = ctypes.c_uint64
        functions[name] = function
    parsed = build.elf(Path(path).read_bytes())
    text = parsed["sections"][".text"]
    first = build.EXPORTS[0]
    base = ctypes.cast(functions["boot"], ctypes.c_void_p).value - parsed["symbols"][first]["value"]
    actual = ctypes.string_at(base + text["address"], text["size"])
    assert actual == text["data"]
    return library, functions, (base + text["address"], text["size"]), actual


def observe(functions, name, roots, declared, label):
    before = [root.envelope() for root in roots]
    values = [root.payload() for root in roots]
    expected_status, expected_roots = oracle.predict(name, values, declared)
    arguments = [item for root, size in zip(roots, declared, strict=True) for item in (root.address, size)]
    status = int(functions[name](*arguments))
    after = [root.envelope() for root in roots]
    for root in roots:
        root.check()
    assert status == expected_status, (label, status, expected_status)
    assert tuple(root.payload() for root in roots) == expected_roots, label
    for index, kind in enumerate(PARAMETERS[EXPORTS[name]]):
        if kind == "readbuf":
            assert before[index] == after[index], (label, index)
    return dict(label=label, entry=name, declared=list(declared),
                addresses=[root.address for root in roots], seeds=[root.seed for root in roots],
                payload_sizes=[root.size for root in roots],
                before_envelopes=[raw.hex() for raw in before],
                after_envelopes=[raw.hex() for raw in after],
                observed_status=status)


def verify_observation(row, name, label, expected_before, declared):
    assert row["label"] == label and row["entry"] == name
    assert row["declared"] == list(declared)
    assert len(row["addresses"]) == len(row["seeds"]) == len(row["payload_sizes"]) == len(expected_before)
    spans = []
    for address, size in zip(row["addresses"], row["payload_sizes"], strict=True):
        assert type(address) is int and 0 < address < (1 << 64)
        spans.append((address-GUARD, address+size+GUARD))
    spans.sort()
    assert all(a[1] <= b[0] for a, b in zip(spans, spans[1:]))
    before = [bytes.fromhex(raw) for raw in row["before_envelopes"]]
    after = [bytes.fromhex(raw) for raw in row["after_envelopes"]]
    assert len(before) == len(after) == len(expected_before)
    actual_before = []
    actual_after = []
    for index, (left, right, seed, size) in enumerate(zip(before, after, row["seeds"], row["payload_sizes"], strict=True)):
        assert type(seed) is int and seed >= 0
        assert size == len(expected_before[index])
        assert len(left) == len(right) == size + 2 * GUARD
        assert left[:GUARD] == right[:GUARD] == guard_bytes(seed, 0)
        assert left[-GUARD:] == right[-GUARD:] == guard_bytes(seed, 1)
        actual_before.append(left[GUARD:-GUARD])
        actual_after.append(right[GUARD:-GUARD])
        if PARAMETERS[EXPORTS[name]][index] == "readbuf":
            assert left == right
    assert tuple(actual_before) == tuple(expected_before)
    expected_status, expected_roots = oracle.predict(name, actual_before, declared)
    assert type(row["observed_status"]) is int and 0 <= row["observed_status"] < (1 << 64)
    assert row["observed_status"] == expected_status
    assert tuple(actual_after) == expected_roots
    return tuple(actual_after)


def protected_child(index, library_path, library_sha):
    case = oracle.protected_cases()[index]
    assert identity(library_path)["sha256"] == library_sha
    library, functions, text_region, loaded = load_library(library_path)
    libc = ctypes.CDLL(None)
    libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
    libc.mmap.restype = ctypes.c_void_p
    libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    libc.munmap.restype = ctypes.c_int
    pages = []
    try:
        for _ in case["declared"]:
            address = libc.mmap(None, mmap.PAGESIZE, 0, mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS, -1, 0)
            assert address not in (None, (1 << 64)-1)
            pages.append(address)
        assert len(set(pages)) == len(pages)
        arguments = [item for address, size in zip(pages, case["declared"], strict=True) for item in (address, size)]
        status = int(functions[case["entry"]](*arguments))
        assert status == oracle.INVALID
        assert ctypes.string_at(*text_region) == loaded
        assert identity(library_path)["sha256"] == library_sha
        return dict(**case, observed_status=status, all_roots_PROT_NONE=True,
                    root_addresses=pages, source_library_sha256=library_sha,
                    loaded_text_sha256=sha(loaded), actual_native_calls=1,
                    target_library_loads=1, all_u64_bits_compared=True)
    finally:
        for address in pages:
            assert libc.munmap(address, mmap.PAGESIZE) == 0


def native(output, core_compiler, disjoint_compiler_dir):
    output = Path(output).resolve()
    output.mkdir(exist_ok=False)
    built = build.build(output / "build", core_compiler=core_compiler,
                        disjoint_compiler_dir=disjoint_compiler_dir)
    report = dict(schema=SCHEMA, status="FAIL", output=str(output),
                  build_report=identity(output / "build/report.json"),
                  ordinary=[], retained=[], protected=[], actual_native_calls=0,
                  actual_identity_syscalls=0, guest_executions=0, CPU_time_sampled=False,
                  actual_current_authority_authenticated=False, default_runtime_integrated=False,
                  syscall_complete=False, full_linux_acceptance="HOLD")
    library_path = Path(built["shared_library"]["path"])
    report["library"] = identity(library_path)
    library, functions, text_region, loaded = load_library(library_path)
    before_path = output / "loaded-text-before.bin"
    before_path.write_bytes(loaded)
    report["loaded_before"] = identity(before_path)
    try:
        for index, case in enumerate(oracle.cases()):
            roots = [Allocation(raw, index * 3 + position) for position, raw in enumerate(case["roots"])]
            observation = observe(functions, case["entry"], roots, case["declared"], case["label"])
            report["ordinary"].append(observation)
            report["actual_native_calls"] += 1
        initial, steps = oracle.history()
        allocations = {name: Allocation(raw, 10000 + index) for index, (name, raw) in enumerate(initial.items())}
        for label, name, used, updates in steps:
            for root_name, raw in updates.items():
                allocations[root_name].replace(raw)
            observation = observe(functions, name, [allocations[key] for key in used],
                                  oracle.SIZES[name], label)
            observation["root_names"] = list(used)
            observation["explicit_input_updates"] = {key: value.hex() for key, value in updates.items()}
            report["retained"].append(observation)
            report["actual_native_calls"] += 1
        protected_dir = output / "protected"
        protected_dir.mkdir()
        for index, case in enumerate(oracle.protected_cases()):
            command = [str(Path(sys.executable).resolve()), "-I", "-S", "-B", str(Path(__file__).resolve()),
                       "--protected-index", str(index), "--library", str(library_path),
                       "--library-sha", report["library"]["sha256"]]
            result = subprocess.run(command, capture_output=True, timeout=30)
            stdout = protected_dir / (str(index) + ".stdout")
            stderr = protected_dir / (str(index) + ".stderr")
            stdout.write_bytes(result.stdout); stderr.write_bytes(result.stderr)
            assert result.returncode == 0 and result.stderr == b"", (case, result.returncode, result.stderr)
            observation = json.loads(result.stdout)
            assert observation["label"] == case["label"]
            report["protected"].append(dict(case=observation, command=command, exit_code=result.returncode,
                                           stdout=identity(stdout), stderr=identity(stderr)))
            report["actual_native_calls"] += 1
        after = ctypes.string_at(*text_region)
        assert after == loaded
        after_path = output / "loaded-text-after.bin"
        after_path.write_bytes(after)
        report["loaded_after"] = identity(after_path)
        assert identity(library_path) == report["library"]
        report.update(status="PASS", ordinary_calls=len(report["ordinary"]),
                      retained_calls=len(report["retained"]), protected_calls=len(report["protected"]),
                      persistent_owner_reused=True, loaded_complete_text_unchanged=True)
        verify(report)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error))
        build.write_json(output / "report.json", report)
        raise
    build.write_json(output / "report.json", report)
    return report


def verify(report):
    assert report["schema"] == SCHEMA and report["status"] == "PASS"
    output = Path(report["output"])
    assert output == output.resolve()
    build_path = output / "build/report.json"
    assert report["build_report"] == identity(build_path)
    built = json.loads(build_path.read_bytes())
    build.verify(built)
    assert report["library"] == built["shared_library"] == identity(built["shared_library"]["path"])
    expected_text = build.elf(Path(report["library"]["path"]).read_bytes())["sections"][".text"]["data"]
    for key, name in (("loaded_before", "loaded-text-before.bin"), ("loaded_after", "loaded-text-after.bin")):
        path = output / name
        assert report[key] == identity(path)
        assert path.read_bytes() == expected_text
    cases = oracle.cases()
    assert len(report["ordinary"]) == len(cases)
    for index, (row, case) in enumerate(zip(report["ordinary"], cases, strict=True)):
        assert row["seeds"] == [index * 3 + position for position in range(len(case["roots"]))]
        verify_observation(row, case["entry"], case["label"], case["roots"], case["declared"])
    retained, steps = oracle.history()
    expected_seeds = {name: 10000 + index for index, name in enumerate(retained)}
    addresses = {}
    assert len(report["retained"]) == len(steps)
    for row, (label, name, used, updates) in zip(report["retained"], steps, strict=True):
        assert row["root_names"] == list(used)
        assert row["explicit_input_updates"] == {key: value.hex() for key, value in updates.items()}
        for key, raw in updates.items():
            retained[key] = raw
        expected_before = [retained[key] for key in used]
        assert row["seeds"] == [expected_seeds[key] for key in used]
        for key, address in zip(used, row["addresses"], strict=True):
            assert key not in addresses or addresses[key] == address
            addresses[key] = address
        after = verify_observation(row, name, label, expected_before, oracle.SIZES[name])
        for key, raw in zip(used, after, strict=True):
            retained[key] = raw
    assert retained["owner"][:64] == oracle.RECORD
    assert retained["owner"][208:256] == bytes(48)
    assert retained["process"] == bytes.fromhex("01000000000000002a000000000000003c000000000000000000000000000000")
    protected = oracle.protected_cases()
    assert len(report["protected"]) == len(protected)
    for index, (row, case) in enumerate(zip(report["protected"], protected, strict=True)):
        stdout = output / "protected" / (str(index) + ".stdout")
        stderr = output / "protected" / (str(index) + ".stderr")
        assert row["stdout"] == identity(stdout) and row["stderr"] == identity(stderr)
        assert stderr.read_bytes() == b"" and row["exit_code"] == 0
        observed = json.loads(stdout.read_bytes())
        assert observed == row["case"]
        for key, value in case.items():
            assert observed[key] == value
        expected_command = [str(Path(sys.executable).resolve()), "-I", "-S", "-B", str(Path(__file__).resolve()),
                            "--protected-index", str(index), "--library", report["library"]["path"],
                            "--library-sha", report["library"]["sha256"]]
        assert row["command"] == expected_command
        assert observed["observed_status"] == oracle.INVALID
        assert observed["source_library_sha256"] == report["library"]["sha256"]
        assert observed["loaded_text_sha256"] == sha(expected_text)
        assert observed["all_roots_PROT_NONE"] is observed["all_u64_bits_compared"] is True
        assert observed["actual_native_calls"] == observed["target_library_loads"] == 1
        assert len(observed["root_addresses"]) == len(set(observed["root_addresses"])) == len(case["declared"])
        assert all(type(address) is int and address > 0 and address % mmap.PAGESIZE == 0
                   for address in observed["root_addresses"])
    counts = (len(cases), len(steps), len(protected))
    assert (report["ordinary_calls"], report["retained_calls"], report["protected_calls"]) == counts
    assert report["actual_native_calls"] == sum(counts)
    assert report["persistent_owner_reused"] is report["loaded_complete_text_unchanged"] is True
    assert report["actual_identity_syscalls"] == report["guest_executions"] == 0
    for field in ("CPU_time_sampled", "actual_current_authority_authenticated",
                  "default_runtime_integrated", "syscall_complete"):
        assert report[field] is False
    assert report["full_linux_acceptance"] == "HOLD"
    return dict(status="PASS", recorded_actual_native_calls=sum(counts), ordinary_calls=counts[0],
                retained_calls=counts[1], protected_calls=counts[2],
                sources=len(built["source_inputs"]), objects=1, ABI_records=4, exports=4,
                maximum_required_stack_bytes=built["stack"]["required_stack_bytes"],
                actual_identity_syscalls=0, guest_executions=0, full_linux_acceptance="HOLD")


def flip_hex(value, at):
    raw = bytearray.fromhex(value)
    raw[at] ^= 0x80
    return raw.hex()


def negative_controls(report):
    controls = []
    def refusal(label, candidate):
        try:
            verify(candidate)
        except (AssertionError, KeyError, ValueError, TypeError) as error:
            controls.append(dict(label=label, refused=True, exception=type(error).__name__))
        else:
            raise AssertionError("Corrupt saved evidence accepted: " + label)
    changed = copy.deepcopy(report)
    changed["ordinary"][0]["observed_status"] += 1 << 32
    refusal("full-width-native-status", changed)
    changed = copy.deepcopy(report)
    index = next(i for i, row in enumerate(changed["ordinary"]) if row["label"].startswith("identity-"))
    row = changed["ordinary"][index]
    row["after_envelopes"][0] = flip_hex(row["after_envelopes"][0], GUARD + 112)
    refusal("raw-RAX-publication", changed)
    changed = copy.deepcopy(report)
    changed["ordinary"][0]["after_envelopes"][0] = flip_hex(changed["ordinary"][0]["after_envelopes"][0], GUARD)
    refusal("readonly-runtime-byte", changed)
    changed = copy.deepcopy(report)
    changed["ordinary"][0]["after_envelopes"][2] = flip_hex(changed["ordinary"][0]["after_envelopes"][2], 0)
    refusal("owner-allocation-guard", changed)
    changed = copy.deepcopy(report)
    changed["retained"][4]["addresses"][2] += 4096
    refusal("retained-owner-address", changed)
    changed = copy.deepcopy(report)
    changed["protected"][0]["case"]["observed_status"] ^= 1 << 32
    refusal("protected-original-stream", changed)
    changed = copy.deepcopy(report)
    changed["build_report"]["sha256"] = "0" * 64
    refusal("complete-build-receipt", changed)
    changed = copy.deepcopy(report)
    changed["loaded_before"]["sha256"] = "0" * 64
    refusal("complete-loaded-text", changed)
    built = json.loads(Path(report["build_report"]["path"]).read_bytes())
    built["graph"]["prelink"]["code"] = 16
    try:
        build.verify(built)
    except AssertionError as error:
        controls.append(dict(label="original-admission-gate-code", refused=True, exception=type(error).__name__))
    else:
        raise AssertionError("Failed native admission code accepted")
    assert len(controls) == 9
    return controls


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--core-compiler", type=Path)
    parser.add_argument("--disjoint-compiler-dir", type=Path)
    parser.add_argument("--verify-only", type=Path)
    parser.add_argument("--negative-controls", action="store_true")
    parser.add_argument("--protected-index", type=int)
    parser.add_argument("--library", type=Path)
    parser.add_argument("--library-sha")
    args = parser.parse_args()
    if args.protected_index is not None:
        assert args.library and args.library_sha and not args.verify_only
        assert not args.output and not args.core_compiler and not args.disjoint_compiler_dir
        assert not args.negative_controls
        answer = protected_child(args.protected_index, args.library, args.library_sha)
    elif args.verify_only:
        assert not args.output and not args.core_compiler and not args.disjoint_compiler_dir
        assert not args.library and not args.library_sha
        before = identity(args.verify_only)
        raw = args.verify_only.read_bytes()
        events = {}
        decoder = replay_guard.install_guard(events)
        report = json.loads(raw)
        answer = verify(report)
        controls = negative_controls(report) if args.negative_controls else []
        assert identity(args.verify_only) == before and args.verify_only.read_bytes() == raw
        answer.update(new_target_calls=0, target_library_loads=0, compiler_invocations=0,
                      strict_execution_guard=True, decoder=decoder, audit_events=events,
                      negative_controls=controls)
    else:
        assert args.output and args.core_compiler and args.disjoint_compiler_dir
        assert not args.library and not args.library_sha and not args.negative_controls
        report = native(args.output, args.core_compiler, args.disjoint_compiler_dir)
        answer = verify(report)
        answer["new_target_calls"] = report["actual_native_calls"]
    print(json.dumps(answer, sort_keys=True))


if __name__ == "__main__":
    main()
