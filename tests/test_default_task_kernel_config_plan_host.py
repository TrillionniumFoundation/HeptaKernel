#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Call the admitted ordinary configuration planner and replay complete saved buffers."""
from __future__ import annotations
import argparse
import copy
import ctypes
import fcntl
import gzip
import hashlib
import json
import os
import struct
import sys
from pathlib import Path

if sys.flags.optimize or not __debug__:
    raise SystemExit("Configuration planner qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import default_task_kernel_config_plan_build_support as native
import default_task_kernel_config_plan_oracle as oracle

SCHEMA = "heptakernel.default-task-kernel-config-plan-host.v1"
BOUNDARIES = dict(
    ordinary_buffers_only=True, ordinary_buffer_behavior_qualified=True,
    runtime_qualified=False, hardware_permissions_qualified=False,
    physical_ownership_verified=False, no_writable_aliases_verified=False,
    write_protect_verified=False, page_table_installation=False, cr3_reload=False,
    default_runtime_changed=False, guest_executions=0,
    new_subject_compiler_invocations=0, new_native_gate_calls=0,
    full_linux_acceptance="HOLD",
)
RECORD_FIELDS = {
    "sequence", "group", "category", "case", "operation", "lengths",
    "pointers", "result_u64", "before", "after",
}


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        assert key not in result, ("duplicate JSON key", key)
        result[key] = value
    return result


def reject_constant(value):
    raise AssertionError(("nonfinite JSON number", value))


def loads(raw):
    return json.loads(raw, object_pairs_hook=unique_pairs, parse_constant=reject_constant)


def save(path, value):
    Path(path).write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")


def compact(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def source_paths():
    return sorted(set(native.source_paths()) | {Path(__file__).resolve(), Path(oracle.__file__).resolve()})


def exact(left, right):
    return oracle.exact(left, right)


def snapshot_inputs(output):
    inputs = {}
    for path in source_paths():
        name = str(path.relative_to(ROOT))
        row = native.identity(path)
        raw = path.read_bytes()
        assert native.sha(raw) == row["sha256"]
        target = output / "inputs" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        inputs[name] = row
    return inputs


def validate_pointers(pointers):
    assert type(pointers) is list and len(pointers) == 3
    for address in pointers:
        oracle.integer(address, oracle.GUARD + 1)
    ranges = [(p - oracle.GUARD, p - oracle.GUARD + n)
              for p, n in zip(pointers, oracle.BACKING_SIZES, strict=True)]
    for left in range(3):
        assert ranges[left][1] <= 1 << 64
        for right in range(left + 1, 3):
            assert ranges[left][1] <= ranges[right][0] or ranges[right][1] <= ranges[left][0]
    return pointers


class Buffers:
    """Three separate allocations remain alive throughout the entire subject run."""
    def __init__(self):
        self.arrays = [ctypes.create_string_buffer(n) for n in oracle.BACKING_SIZES]
        self.bases = [ctypes.addressof(array) for array in self.arrays]
        self.pointers = validate_pointers([base + oracle.GUARD for base in self.bases])

    def reset(self, full):
        for base, raw, size in zip(self.bases, full, oracle.BACKING_SIZES, strict=True):
            assert len(raw) == size
            ctypes.memmove(base, raw, size)

    def patch(self, patches):
        for root, offset, data in patches:
            assert 0 <= root < 3 and 0 <= offset <= oracle.SIZES[root]
            assert offset + len(data) <= oracle.SIZES[root]
            ctypes.memmove(self.pointers[root] + offset, data, len(data))

    def snapshot(self):
        return tuple(ctypes.string_at(base, size)
                     for base, size in zip(self.bases, oracle.BACKING_SIZES, strict=True))


class Subject:
    def __init__(self, report, output):
        self.report = report
        raw = Path(report["graph"]["linked"]["path"]).read_bytes()
        assert native.sha(raw) == report["graph"]["linked"]["shared_sha256"]
        (output / "subject-library.so").write_bytes(raw)
        object_raw = Path(report["object"]["path"]).read_bytes()
        assert native.sha(object_raw) == report["object"]["object_sha256"]
        (output / "subject-object.o").write_bytes(object_raw)
        self.raw = raw
        self.obj = native.elf(raw)
        self.text = self.obj["sections"][".text"]
        self.fd = os.memfd_create("kernel-config-plan-qualified-subject",
                                  os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        assert os.write(self.fd, raw) == len(raw)
        seal_mask = fcntl.F_SEAL_SEAL | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW | fcntl.F_SEAL_WRITE
        fcntl.fcntl(self.fd, fcntl.F_ADD_SEALS, seal_mask)
        self.seals = fcntl.fcntl(self.fd, fcntl.F_GET_SEALS)
        assert self.seals == seal_mask == 15
        self.lib = ctypes.CDLL(f"/proc/self/fd/{self.fd}")
        self.functions = {}
        addresses = {}
        for operation, name in oracle.EXPORTS.items():
            function = getattr(self.lib, name)
            function.argtypes = [ctypes.c_void_p, ctypes.c_size_t] * 3
            function.restype = ctypes.c_uint64
            self.functions[operation] = function
            addresses[name] = ctypes.cast(function, ctypes.c_void_p).value
        first = oracle.EXPORTS["prepare"]
        self.load_bias = addresses[first] - self.obj["symbols"][first]["value"]
        for name, address in addresses.items():
            assert address == self.load_bias + self.obj["symbols"][name]["value"]
        self.addresses = addresses
        before = self.loaded_text()
        assert before == self.text["data"]
        (output / "loaded-text-before.bin").write_bytes(before)

    def loaded_text(self):
        return ctypes.string_at(self.load_bias + self.text["address"], self.text["size"])

    def call(self, operation, pointers, lengths):
        arguments = []
        for pointer, length in zip(pointers, lengths, strict=True):
            arguments.extend((pointer, length))
        return self.functions[operation](*arguments)

    def finish(self, output):
        after = self.loaded_text()
        assert after == self.text["data"]
        assert os.pread(self.fd, len(self.raw), 0) == self.raw
        assert fcntl.fcntl(self.fd, fcntl.F_GET_SEALS) == self.seals
        (output / "loaded-text-after.bin").write_bytes(after)
        result = dict(
            library_sha256=native.sha(self.raw), text_bytes=len(after),
            text_sha256=native.sha(after), load_bias=self.load_bias,
            export_addresses=self.addresses, linux_memfd_seals=self.seals,
            complete_loaded_text_unchanged=True, ctypes_result_bits=64,
            pointer_word_bits=ctypes.sizeof(ctypes.c_void_p) * 8,
        )
        os.close(self.fd)
        return result


def totals_empty():
    return dict(
        native_calls=0, groups=0, prepare_calls=0, check_calls=0,
        accepted=0, refused=0, same_allocation_followup_calls=0,
        complete_backing_bytes_compared=0, guard_bytes_compared=0,
        category_calls={}, category_groups={}, status_counts={},
    )


def account(totals, item, call, result, first):
    totals["native_calls"] += 1
    totals[call["operation"] + "_calls"] += 1
    totals["accepted" if result == 0 else "refused"] += 1
    totals["same_allocation_followup_calls"] += int(not first)
    totals["complete_backing_bytes_compared"] += 2 * sum(oracle.BACKING_SIZES)
    totals["guard_bytes_compared"] += 2 * 3 * 2 * oracle.GUARD
    category = item["category"]
    totals["category_calls"][category] = totals["category_calls"].get(category, 0) + 1
    totals["status_counts"][str(result)] = totals["status_counts"].get(str(result), 0) + 1
    if first:
        totals["groups"] += 1
        totals["category_groups"][category] = totals["category_groups"].get(category, 0) + 1


def coverage(totals):
    groups = totals["category_groups"]
    assert groups["all-configuration-placements"] == 478
    assert groups["nonempty-every-output-byte"] == 4224
    assert groups["every-leaf-mismatch"] == 512
    assert groups["every-receipt-word-mismatch"] == 16
    assert groups["invalid-shapes"] == 12
    assert groups["same-allocation-lifecycle"] == 1
    assert totals["accepted"] + totals["refused"] == totals["native_calls"]
    return dict(
        configuration_positions=478, output_nonzero_byte_positions=4224,
        corrupted_leaf_indices=512, corrupted_receipt_word_indices=16,
        shape_variants=12, full_leaf_entries_per_accepted_plan=512,
        full_receipt_words_per_accepted_plan=16,
        actual_allocations=3, subject_allocator_calls=0,
        all_calls_use_same_three_live_disjoint_allocations=True,
        backing_capacities=list(oracle.CAPACITIES),
        guard_bytes_each_side=oracle.GUARD,
        no_reset_between_group_followup_calls_except_declared_patches=True,
    )


def negatives(wanted):
    mutations = []
    def one(name, transform):
        changed = copy.deepcopy(wanted)
        transform(changed)
        mutations.append((name, changed))
    one("sequence-bool", lambda r: r.__setitem__("sequence", False))
    one("sequence-float", lambda r: r.__setitem__("sequence", 0.0))
    one("result-bool", lambda r: r.__setitem__("result_u64", False))
    one("result-float", lambda r: r.__setitem__("result_u64", 0.0))
    one("result-negative", lambda r: r.__setitem__("result_u64", -1))
    one("result-overflow", lambda r: r.__setitem__("result_u64", 1 << 64))
    for index in range(3):
        one(f"length-{index}-bool",
            lambda r, i=index: r["lengths"].__setitem__(i, True))
        one(f"length-{index}-float",
            lambda r, i=index: r["lengths"].__setitem__(i, float(r["lengths"][i])))
        one(f"pointer-{index}-bool",
            lambda r, i=index: r["pointers"].__setitem__(i, True))
        one(f"pointer-{index}-float",
            lambda r, i=index: r["pointers"].__setitem__(i, float(r["pointers"][i])))
    one("pointer-relocation", lambda r: r["pointers"].__setitem__(0, r["pointers"][0] + 8))
    one("missing-field", lambda r: r.pop("operation"))
    one("extra-field", lambda r: r.__setitem__("extra", 0))
    one("wrong-operation", lambda r: r.__setitem__("operation", "check"))
    one("wrong-group", lambda r: r.__setitem__("group", "forged"))
    for name, side, root, position in (
        ("before-request", "before", 0, oracle.GUARD),
        ("before-prefix-guard", "before", 1, 0),
        ("before-suffix-guard", "before", 2, oracle.BACKING_SIZES[2] - 1),
        ("after-table-first", "after", 1, oracle.GUARD),
        ("after-table-last", "after", 1, oracle.GUARD + 4095),
        ("after-receipt-last", "after", 2, oracle.GUARD + 127),
        ("after-extra-capacity-byte", "after", 1, oracle.GUARD + 4096),
        ("after-prefix-guard", "after", 0, 0),
        ("after-suffix-guard", "after", 1, oracle.BACKING_SIZES[1] - 1),
    ):
        def alter(row, s=side, r=root, p=position):
            raw = bytearray.fromhex(row[s][r])
            raw[p] ^= 1
            row[s][r] = raw.hex()
        one(name, alter)
    one("hex-whitespace", lambda r: r["after"].__setitem__(0, r["after"][0] + " "))
    one("truncated-root", lambda r: r["after"].__setitem__(1, r["after"][1][:-2]))
    result = []
    for name, changed in mutations:
        refused = False
        try:
            oracle.validate_row(changed, wanted)
        except (AssertionError, TypeError, ValueError):
            refused = True
        assert refused, name
        result.append(dict(name=name, rejected=True))
    for name, raw in (
        ("duplicate-json-key", '{"a":1,"a":1}'),
        ("nonfinite-json-number", '{"a":NaN}'),
    ):
        refused = False
        try:
            loads(raw)
        except (AssertionError, ValueError):
            refused = True
        assert refused, name
        result.append(dict(name=name, rejected=True))
    return dict(
        schema="heptakernel.default-task-kernel-config-plan-saved-controls.v1",
        controls=result, rejected=len(result),
        new_subject_calls=0, new_compiler_invocations=0, new_guest_executions=0,
    )


def run_calls(subject, output):
    buffers = Buffers()
    totals = totals_empty()
    sequence = 0
    digest = hashlib.sha256()
    uncompressed_bytes = 0
    first_wanted = None
    target = output / "calls.jsonl.gz"
    with target.open("wb") as raw_stream:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw_stream, mtime=0, compresslevel=6) as stream:
            for item in oracle.cases():
                state = item["initial"]
                buffers.reset(state)
                for number, call in enumerate(item["steps"]):
                    state = oracle.patch(state, call["patches"])
                    buffers.patch(call["patches"])
                    before = buffers.snapshot()
                    assert exact(before, state)
                    result = subject.call(call["operation"], buffers.pointers, call["lengths"])
                    after = buffers.snapshot()
                    wanted, state = oracle.row_expectation(
                        sequence, item, call, before, buffers.pointers)
                    row = dict(wanted, result_u64=result,
                               before=[raw.hex() for raw in before],
                               after=[raw.hex() for raw in after])
                    assert set(row) == RECORD_FIELDS
                    oracle.validate_row(row, wanted)
                    encoded = compact(row)
                    stream.write(encoded)
                    digest.update(encoded)
                    uncompressed_bytes += len(encoded)
                    if first_wanted is None:
                        first_wanted = wanted
                    account(totals, item, call, result, number == 0)
                    sequence += 1
    assert first_wanted is not None
    controls = negatives(first_wanted)
    save(output / "saved-record-controls.json", controls)
    return dict(
        pointers=buffers.pointers, totals=totals, coverage=coverage(totals),
        trace=dict(path=str(target), rows=sequence, uncompressed_bytes=uncompressed_bytes,
                   uncompressed_sha256=digest.hexdigest(), compressed=native.identity(target)),
        controls=controls,
    )


def replay(output, observation):
    pointers = validate_pointers(observation["pointers"])
    assert exact(observation["trace"]["compressed"], native.identity(output / "calls.jsonl.gz"))
    assert observation["trace"]["path"] == str(output / "calls.jsonl.gz")
    totals = totals_empty()
    digest = hashlib.sha256()
    size = 0
    sequence = 0
    first_wanted = None
    with gzip.open(output / "calls.jsonl.gz", "rb") as stream:
        for item in oracle.cases():
            state = item["initial"]
            for number, call in enumerate(item["steps"]):
                state = oracle.patch(state, call["patches"])
                wanted, state = oracle.row_expectation(sequence, item, call, state, pointers)
                raw = stream.readline()
                assert raw, ("missing row", sequence)
                row = loads(raw)
                assert compact(row) == raw
                oracle.validate_row(row, wanted)
                if first_wanted is None:
                    first_wanted = wanted
                account(totals, item, call, wanted["result_u64"], number == 0)
                digest.update(raw)
                size += len(raw)
                sequence += 1
        assert stream.read(1) == b"", "extra saved rows"
    assert exact(observation["totals"], totals)
    assert exact(observation["coverage"], coverage(totals))
    assert exact(observation["trace"]["rows"], sequence)
    assert exact(observation["trace"]["uncompressed_bytes"], size)
    assert observation["trace"]["uncompressed_sha256"] == digest.hexdigest()
    controls = negatives(first_wanted)
    assert exact(observation["controls"], controls)
    assert exact(loads((output / "saved-record-controls.json").read_bytes()), controls)
    return totals


def verify_runtime(report, native_report, output):
    runtime = report["runtime"]
    keys = {
        "library_sha256", "text_bytes", "text_sha256", "load_bias", "export_addresses",
        "linux_memfd_seals", "complete_loaded_text_unchanged",
        "ctypes_result_bits", "pointer_word_bits",
    }
    assert type(runtime) is dict and runtime.keys() == keys
    raw = (output / "subject-library.so").read_bytes()
    assert raw == Path(native_report["graph"]["linked"]["path"]).read_bytes()
    assert (output / "subject-object.o").read_bytes() == Path(native_report["object"]["path"]).read_bytes()
    assert native.sha(raw) == runtime["library_sha256"]
    obj = native.elf(raw)
    text = obj["sections"][".text"]
    assert exact(runtime["text_bytes"], text["size"])
    assert runtime["text_sha256"] == native.sha(text["data"])
    for suffix in ("before", "after"):
        assert (output / ("loaded-text-" + suffix + ".bin")).read_bytes() == text["data"]
    oracle.integer(runtime["load_bias"], 1)
    assert type(runtime["export_addresses"]) is dict
    assert set(runtime["export_addresses"]) == set(oracle.EXPORTS.values())
    for name, address in runtime["export_addresses"].items():
        oracle.integer(address, 1)
        assert address == runtime["load_bias"] + obj["symbols"][name]["value"]
    assert exact([runtime[k] for k in (
        "linux_memfd_seals", "complete_loaded_text_unchanged", "ctypes_result_bits", "pointer_word_bits"
    )], [15, True, 64, 64])


def verify(report):
    assert report["schema"] == SCHEMA and report["status"] == "PASS"
    assert exact(report["boundaries"], BOUNDARIES)
    output = Path(report["output"])
    assert Path(report["source_root"]) == ROOT
    inputs = report["source_inputs"]
    assert set(inputs) == {str(path.relative_to(ROOT)) for path in source_paths()}
    for name, row in inputs.items():
        assert exact(row, native.identity(ROOT / name))
        assert (output / "inputs" / name).read_bytes() == (ROOT / name).read_bytes()
    native_path = Path(report["native_report"]["path"])
    assert exact(report["native_report"], native.identity(native_path))
    native_bytes = native_path.read_bytes()
    assert (output / "native-report.json").read_bytes() == native_bytes
    original = native.verify(loads(native_bytes))
    assert exact(report["native_stack"], original["stack"])
    assert exact(report["native_graph"], dict(objects=1, abi_records=2, external_calls=0,
        object_capacity=24, abi_record_capacity=1024))
    assert exact(report["python"], native.identity(Path(report["python"]["path"])))
    actual = {
        str(path.relative_to(output))
        for path in output.rglob("*") if path.is_file() and path != output / "report.json"
    }
    assert actual == set(report["output_files"])
    for name, row in report["output_files"].items():
        assert exact(row, native.identity(output / name))
    verify_runtime(report, original, output)
    totals = replay(output, report["observation"])
    assert exact(report["subject_entries_called"], totals["native_calls"])
    return report


def run(args):
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="FAIL", output=str(output), source_root=str(ROOT),
                  boundaries=BOUNDARIES)
    try:
        native_path = args.native_report.resolve()
        native_bytes = native_path.read_bytes()
        original = native.verify(loads(native_bytes))
        report["native_report"] = native.identity(native_path)
        (output / "native-report.json").write_bytes(native_bytes)
        report["native_stack"] = original["stack"]
        report["native_graph"] = dict(objects=1, abi_records=2, external_calls=0,
            object_capacity=24, abi_record_capacity=1024)
        report["python"] = native.identity(Path(sys.executable).resolve())
        report["source_inputs"] = snapshot_inputs(output)
        assert ctypes.sizeof(ctypes.c_void_p) == 8 and sys.byteorder == "little"
        subject = Subject(original, output)
        report["observation"] = run_calls(subject, output)
        report["runtime"] = subject.finish(output)
        report["subject_entries_called"] = report["observation"]["totals"]["native_calls"]
        report["status"] = "PASS"
        report["output_files"] = {
            str(path.relative_to(output)): native.identity(path)
            for path in sorted(output.rglob("*"))
            if path.is_file() and path != output / "report.json"
        }
        verify(report)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error))
        raise
    finally:
        save(output / "report.json", report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-report", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--verify", type=Path)
    args = parser.parse_args()
    if args.verify:
        if args.native_report or args.output:
            parser.error("--verify is exclusive")
        report = verify(loads(args.verify.read_bytes()))
    else:
        if not args.native_report or not args.output:
            parser.error("--native-report and --output are required")
        report = run(args)
    print(json.dumps(dict(
        status=report["status"], subject_entries_called=report["subject_entries_called"],
        controls=report["observation"]["controls"]["rejected"],
        coverage=report["observation"]["coverage"], guest_executions=0,
        new_subject_compiler_invocations=0, full_linux_acceptance="HOLD",
    ), sort_keys=True))


if __name__ == "__main__":
    main()
