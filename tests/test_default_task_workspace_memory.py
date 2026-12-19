#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary workspace behavior with whole buffers, guards and retained roots."""
from __future__ import annotations

import argparse
from collections import Counter
import ctypes as C
import gzip
import hashlib
import json
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Workspace qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import default_task_workspace_memory_build_support as native
import default_task_workspace_memory_cases as cases
import default_task_workspace_memory_oracle as oracle

SCHEMA = "heptakernel.default-task-workspace-memory-host.v1"
PREPARED_SCHEMA = "heptakernel.default-task-workspace-memory-prepared.v1"
DOC = ROOT / "docs/native-default-task-workspace-memory-host.md"
GUARD = 64
OBJECT_PINS = {
    "caller": "eb2c5251d4728ffc08180fd3982a3b566fac63048c0b955b0de3735693113634",
    "e820": "cc6d747a078c94fdb64dd9f7fa13a6e4f3919312aa6fcd066859d68ce17e0a27",
    "reservation": "f1e356561bd48419e693619a25a969d7d1a6935900a96478c6ce5ea9644bccc5",
}
MODEL_PINS = {
    "default_task_workspace_memory_oracle": "9f67f67ba75e24257eff0e10fa1d1c0673a86f5f4ab9e43861cdf9c8b088115d",
    "default_task_workspace_memory_cases": "6bf4925216c943453c0e5400c8964ab1dc2f06f7d17e02e3270e0f37edf83bba",
    "default_task_pool_pair_oracle": "0806276596431574f1948bd6660f9a482ef4eae491234a85a490a75186e8d8d4",
}
sha = native.sha


def identity(path):
    path = Path(path).resolve()
    before = path.stat()
    digest, count = hashlib.sha256(), 0
    with path.open("rb") as stream:
        while block := stream.read(1024 * 1024):
            digest.update(block)
            count += len(block)
    after = path.stat()
    fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
    assert all(getattr(before, key) == getattr(after, key) for key in fields), path
    assert count == before.st_size
    return dict(path=str(path), bytes=count, sha256=digest.hexdigest())


def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def line(stream, value):
    stream.write((json.dumps(value, sort_keys=True) + "\n").encode())
    stream.flush()


def read_line(stream):
    raw = stream.readline()
    assert raw and raw.endswith(b"\n"), "missing or truncated journal row"
    return json.loads(raw)


def encoded(value):
    assert type(value) is int and 0 <= value <= oracle.MASK
    return dict(u64_decimal=str(value), little_endian_hex=value.to_bytes(8, "little").hex())


def decoded(value):
    number = int(value["u64_decimal"])
    assert str(number) == value["u64_decimal"] and encoded(number) == value
    return number


def scope():
    return dict(runtime_qualified=False, hardware_firmware_provenance_qualified=False,
        physical_RAM_ownership_qualified=False, exclusive_workspace_lease_qualified=False,
        mapping_activated=False, retirement_qualified=False, old_vm_consumers_compatible=False,
        resident_fit_proved=False, full_image_four_stack_proofs_done=False,
        actual_physical_page_accesses=0, actual_physical_zero_completions=0,
        actual_mapping_activations=0, actual_workspace_leases=0, actual_live_commits=0,
        actual_task_activations=0, actual_syscall_completions=0, privileged_subject_calls=0,
        invalid_pointer_probes=0, protected_memory_probes=0, deliberate_fault_executions=0,
        modified_machine_code_executions=0, independently_observed_original_provider_calls=0,
        allocation_retirement_is_kernel_resource_reclamation=False,
        ordinary_record_readiness_is_physical_authority=False,
        physical_address_fields_dereferenced=False, guest_executions=0,
        full_linux_acceptance="HOLD")


def verify_model_inputs():
    for name, digest in MODEL_PINS.items():
        path = ROOT / "tests" / (name + ".py")
        assert sha(path.read_bytes()) == digest, (name, "model SHA")
        module = sys.modules[name]
        assert Path(module.__file__).resolve() == path.resolve()
    assert oracle.SOURCE_SHA256 == native.SOURCE_SHA256
    assert oracle.ABI_SHA256 == native.ABI_SHA256
    assert oracle.BOOT_MODEL_SHA256 == MODEL_PINS["default_task_pool_pair_oracle"]
    assert oracle.EXPORTS == dict(zip(oracle.SIZES, native.CALLER_EXPORTS, strict=True))
    assert cases.EXPECTED_CALLS == 43772
    assert cases.EXPECTED_ENTRIES == {"admit": 1348, "check": 42424}


def source_paths():
    return sorted(set(native.source_paths()) | {
        Path(__file__).resolve(), DOC,
        *(ROOT / "tests" / (name + ".py") for name in MODEL_PINS)})


def save_sources(output):
    verify_model_inputs()
    result = {}
    for path in source_paths():
        name = str(path.relative_to(ROOT))
        raw = path.read_bytes()
        result[name] = identity(path)
        target = output / "inputs" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        assert target.read_bytes() == raw
    return result


def reread_sources(output, rows):
    verify_model_inputs()
    assert set(rows) == {str(path.relative_to(ROOT)) for path in source_paths()}
    for name, row in rows.items():
        assert identity(ROOT / name) == row
        raw = (output / "inputs" / name).read_bytes()
        assert len(raw) == row["bytes"] and sha(raw) == row["sha256"]


def files(output):
    return {str(path.relative_to(output)): identity(path) for path in sorted(output.rglob("*"))
            if path.is_file() and path != output / "report.json"}


def verify_files(output, rows):
    assert set(rows) == {str(path.relative_to(output)) for path in output.rglob("*")
                         if path.is_file() and path != output / "report.json"}
    for row in rows.values():
        assert identity(row["path"]) == row


def common(index, row):
    return dict(index=index, name=row["name"], lifetime=row["lifetime"],
        entry=row["entry"], category=row["category"], root_ids=list(row["root_ids"]),
        reused=list(row["reused"]), release_after=list(row["release_after"]),
        declared_lengths=list(row["lengths"]), row_protocol=row["row_protocol"],
        candidate_record_origin=row["candidate_record_origin"])


def validate(row, result, after):
    expected, wanted, info = oracle.predict(row["entry"], row["before"], row["lengths"])
    assert result == expected, (row["name"], encoded(result), encoded(expected))
    assert tuple(after) == wanted, (row["name"], "complete output bytes")
    for index in oracle.READONLY[row["entry"]]:
        assert after[index] == row["before"][index]
    for size, before, actual in zip(oracle.SIZES[row["entry"]], row["before"], after, strict=True):
        assert actual[size:] == before[size:], (row["name"], "allocation tail")
    if tuple(row["lengths"]) != oracle.SIZES[row["entry"]]:
        assert result == oracle.errno(-22) and tuple(after) == row["before"]
    assert info["model_only"] is True and info["physical_addresses_are_data"] is True
    assert info["model_provider_path"] in ([], [oracle.E820], [oracle.E820, oracle.RESERVATION])
    assert [item["symbol"] for item in info["model_provider_results"]] == info["model_provider_path"]
    assert all(0 <= item["raw_u32"] < 1 << 32 and len(bytes.fromhex(item["reply_hex"])) == 16
               for item in info["model_provider_results"])
    assert info["original_import_calls_independently_counted"] is False
    for name in ("actual_original_provider_calls", "actual_physical_accesses", "actual_mapping_activations",
                 "actual_workspace_leases", "actual_zero_completions", "actual_live_commits", "guest_executions"):
        assert info[name] == 0
    assert info["runtime_qualified"] is False and info["full_linux_acceptance"] == "HOLD"
    return info


def inventory_row(index, row, result, after, info):
    return dict(**common(index, row), result=encoded(result), model_only_path=info,
        roots=[dict(bytes=len(before), before_sha256=sha(before), after_sha256=sha(value))
               for before, value in zip(row["before"], after, strict=True)])


class Ledger:
    """Keep complete active bytes and addresses; retired IDs carry no payload."""
    def __init__(self):
        self.states, self.locations = {}, {}
        self.retired, self.names, self.lifetimes = set(), set(), set()
        self.current = self.pending = None
        self.calls = self.arguments = self.reuses = self.allocations = 0
        self.max_roots = self.max_bytes = self.dormant_retirements = 0
        self.entries, self.categories, self.returns = Counter(), Counter(), Counter()

    def before(self, row, locations=None):
        assert self.pending is None and row["row_protocol"] == cases.PROTOCOL
        assert row["name"] not in self.names and row["category"] in cases.EXPECTED_CATEGORIES
        self.names.add(row["name"])
        if self.current is None:
            assert not self.states and not self.locations and row["lifetime"] not in self.lifetimes
            self.current = row["lifetime"]
            self.lifetimes.add(self.current)
        assert row["lifetime"] == self.current
        ids, before, lengths = row["root_ids"], row["before"], row["lengths"]
        sizes = oracle.SIZES[row["entry"]]
        assert len(ids) == len(set(ids)) == len(before) == len(lengths) == len(sizes)
        assert all(isinstance(key, str) and key for key in ids)
        fresh, reused = [], []
        for key, raw, length, size in zip(ids, before, lengths, sizes, strict=True):
            assert isinstance(raw, bytes) and type(length) is int and 0 <= length <= oracle.MASK
            assert len(raw) >= max(length, size)
            if key in self.states:
                assert self.states[key] == raw, (row["name"], key, "complete prior bytes")
                reused.append(key)
            else:
                assert key not in self.retired
                fresh.append(key)
        assert tuple(reused) == row["reused"]
        if locations is not None:
            assert set(locations) == set(ids)
            for key, raw in zip(ids, before, strict=True):
                value = locations[key]
                pointer = int(value["pointer"], 16)
                low, high = (int(part, 16) for part in value["range"])
                assert value == dict(pointer=hex(pointer), range=[hex(low), hex(high)])
                assert pointer >= GUARD and low == pointer - GUARD and high == pointer + len(raw) + GUARD
                if key in self.locations:
                    assert self.locations[key] == value, (row["name"], key, "actual address reuse")
                else:
                    assert key in fresh
                    self.locations[key] = value
            assert set(self.locations) == set(self.states) | set(fresh)
            intervals = sorted(tuple(int(part, 16) for part in value["range"])
                               for value in self.locations.values())
            assert all(left[1] <= right[0] for left, right in zip(intervals, intervals[1:]))
        else:
            assert not self.locations
        self.pending = dict(name=row["name"], ids=ids, fresh=fresh, reused=reused)

    def after(self, row, result, after):
        assert self.pending is not None and self.pending["name"] == row["name"]
        assert tuple(map(len, after)) == tuple(map(len, row["before"]))
        for key, raw in zip(self.pending["ids"], after, strict=True):
            self.states[key] = bytes(raw)
        self.calls += 1
        self.arguments += len(row["root_ids"])
        self.reuses += len(self.pending["reused"])
        self.allocations += len(self.pending["fresh"])
        self.entries[row["entry"]] += 1
        self.categories[row["category"]] += 1
        self.returns[str(result)] += 1
        self.max_roots = max(self.max_roots, len(self.states))
        self.max_bytes = max(self.max_bytes, sum(map(len, self.states.values())))
        released = row["release_after"]
        if released:
            assert tuple(self.states) == released and len(released) == len(set(released))
            self.dormant_retirements += len(set(released) - set(row["root_ids"]))
            self.retired.update(released)
            self.states.clear()
            self.locations.clear()
            self.current = None
        self.pending = None
        return released

    def finish(self):
        assert self.pending is self.current is None and not self.states and not self.locations
        assert self.calls == len(self.names) == cases.EXPECTED_CALLS
        assert self.entries == cases.EXPECTED_ENTRIES and self.categories == cases.EXPECTED_CATEGORIES
        assert self.arguments == cases.EXPECTED_ARGUMENTS and self.reuses == cases.EXPECTED_REUSES
        assert self.allocations == len(self.retired) == cases.EXPECTED_ALLOCATIONS
        assert len(self.lifetimes) == cases.EXPECTED_LIFETIMES
        assert self.max_roots == cases.EXPECTED_MAX_LIVE_ROOTS
        assert self.max_bytes == cases.EXPECTED_MAX_LIVE_PAYLOAD_BYTES
        assert self.dormant_retirements == cases.EXPECTED_RETIRED_NONARGUMENT_ROOTS
        return dict(complete_entries=self.calls, root_arguments=self.arguments,
            distinct_allocations=self.allocations, root_reuses=self.reuses,
            retired_root_ids=len(self.retired), completed_lifetimes=len(self.lifetimes),
            max_live_roots=self.max_roots, max_live_payload_bytes=self.max_bytes,
            retired_nonargument_roots=self.dormant_retirements,
            by_entry=dict(self.entries), by_category=dict(self.categories), return_counts=dict(self.returns),
            all_lifetimes_retired=True, retired_ids_never_reused=True,
            same_lifetime_complete_byte_continuity=True,
            payload_history_retained_only_for_active_roots=True)


def inventory(rows, path, *, reread=False, progress=None):
    ledger = Ledger()
    with Path(path).open("rb" if reread else "xb") as stream:
        for index, row in enumerate(rows):
            ledger.before(row)
            result, after, info = oracle.predict(row["entry"], row["before"], row["lengths"])
            assert validate(row, result, after) == info
            value = inventory_row(index, row, result, after, info)
            if reread:
                assert read_line(stream) == value
            else:
                line(stream, value)
            ledger.after(row, result, after)
            if progress is not None and (index + 1) % 128 == 0:
                write_json(progress, dict(phase="model-only-inventory", complete_rows=index + 1,
                    actual_subject_calls=0, guest_executions=0))
        if reread:
            assert stream.read(1) == b""
    return ledger.finish()


def prepare(output):
    output.mkdir(parents=True, exist_ok=False)
    result = dict(schema=PREPARED_SCHEMA, status="FAIL", output=str(output),
        actual_subject_calls=0, subject_library_loaded=False, host_qualified=False,
        preparation_is_not_native_execution=True, **scope())
    write_json(output / "report.json", result)
    try:
        verify_model_inputs()
        rows, design = cases.campaign()
        result.update(source_inputs=save_sources(output), design=design,
                      python=identity(Path(sys.executable).resolve()))
        (output / "seed.bin").write_bytes(cases.DEFAULT_SEED)
        result["model_only_inventory"] = inventory(rows, output / "case-inventory.jsonl",
                                                    progress=output / "progress.json")
        result.update(seed=identity(output / "seed.bin"), case_inventory=identity(output / "case-inventory.jsonl"))
        reread_sources(output, result["source_inputs"])
        write_json(output / "progress.json", dict(phase="prepared", complete_rows=cases.EXPECTED_CALLS,
            actual_subject_calls=0, guest_executions=0))
        result["status"] = "PREPARED"
    except BaseException as error:
        result["error"] = repr(error)
        raise
    finally:
        result["output_files"] = files(output)
        write_json(output / "report.json", result)
    return result


def verify_prepared(output):
    result = json.loads((output / "report.json").read_bytes())
    assert result["schema"] == PREPARED_SCHEMA and result["status"] == "PREPARED"
    assert result["output"] == str(output)
    assert result["actual_subject_calls"] == 0 and result["subject_library_loaded"] is False
    assert result["host_qualified"] is False and result["preparation_is_not_native_execution"] is True
    assert all(result[key] == value for key, value in scope().items())
    reread_sources(output, result["source_inputs"])
    for name in ("python", "seed", "case_inventory"):
        assert identity(result[name]["path"]) == result[name]
    assert (output / "seed.bin").read_bytes() == cases.DEFAULT_SEED
    rows, design = cases.campaign((output / "seed.bin").read_bytes())
    assert result["design"] == design
    assert inventory(rows, output / "case-inventory.jsonl", reread=True) == result["model_only_inventory"]
    verify_files(output, result["output_files"])
    return result, rows, design


def verify_native(built):
    assert native.verify(built) == built
    assert tuple(OBJECT_PINS) == native.LINK_ORDER == ("caller", "e820", "reservation")
    assert {role: built[role]["object_sha256"] for role in native.LINK_ORDER} == OBJECT_PINS
    assert built["graph"]["object_sha256"] == list(OBJECT_PINS.values())
    gate = built["graph"]["prelink"]
    assert (gate["objects"], gate["records"], gate["relocations"], gate["object_capacity"]) == (3, 6, 2, 24)
    assert (built["native_object_count"], built["preserved_original_objects"],
            built["ordinary_export_count"], built["preserved_original_exports"]) == (3, 2, 4, 2)
    assert (built["component_empty_PATH_compiles"], built["reference_empty_PATH_compiles"],
            built["total_subject_object_compiles"], built["original_native_gate_calls_with_subject_inputs"]) == (6, 4, 10, 3)
    assert built["native_text_binding"]["metadata"]["bytes"] == 2016
    stack = built["stack"]
    assert (stack["fixed_stack_bytes"], stack["minimum_capacity_multiple"],
            stack["additional_reserve_bytes"], stack["external_call_return_bytes"]) == (65536, 3, 4096, 8)
    assert stack["complete_export_count"] == stack["export_analysis_attempts"] == 4
    assert stack["all_declared_complete_export_graphs_analyzed"] is True
    assert stack["analysis_failures"] == stack["policy_failures"] == {}
    assert stack["required_stack_bytes"] == 35152
    for row in stack["exports"].values():
        assert row["status"] == "PASS" and row["complete_graph_analyzed"] is row["policy_passed"] is True
        assert row["with_one_call_return_bytes"] == row["export_stack_bytes"] + 8
        assert row["required_stack_bytes"] == 3 * row["with_one_call_return_bytes"] + 4096 <= 65536
    return built


class Root:
    def __init__(self, payload):
        initial = self.guarded(payload)
        self.owner = C.create_string_buffer(initial, len(initial))
        self.pointer = C.addressof(self.owner) + GUARD

    @staticmethod
    def guarded(payload):
        return b"\x69" * GUARD + bytes(payload) + b"\xb7" * GUARD

    def complete(self):
        return self.owner.raw

    def location(self):
        base = C.addressof(self.owner)
        return dict(pointer=hex(self.pointer), range=[hex(base), hex(base + len(self.owner))])


def payloads(guarded):
    result = []
    for raw in guarded:
        assert raw[:GUARD] == b"\x69" * GUARD and raw[-GUARD:] == b"\xb7" * GUARD
        result.append(raw[GUARD:-GUARD])
    return tuple(result)


class Loaded:
    def __init__(self, built, snapshot):
        self.path = Path(built["shared_library"]["path"])
        self.original = self.path.read_bytes()
        assert sha(self.original) == built["shared_library"]["sha256"]
        assert snapshot["payloads"] == [self.original] and snapshot["seals"] == 15
        self.snapshot = snapshot
        self.parsed = native.elf(self.original)
        self.library = C.CDLL(str(snapshot["paths"][0]))
        self.functions = {}
        for entry, name in oracle.EXPORTS.items():
            function = getattr(self.library, name)
            function.argtypes = [C.c_void_p, C.c_uint64] * len(oracle.SIZES[entry])
            function.restype = C.c_uint64
            self.functions[entry] = function
        bases = {C.cast(getattr(self.library, name), C.c_void_p).value
                 - self.parsed["symbols"][name]["value"] for name in native.EXPORTS}
        assert len(bases) == 1
        self.base = bases.pop()
        self.text = self.parsed["sections"][".text"]
        assert native.text_bindings([built[role] for role in native.LINK_ORDER], self.path) == built["native_text_binding"]
        self.reread()

    def reread(self):
        assert self.path.read_bytes() == self.original
        assert self.snapshot["paths"][0].read_bytes() == self.original
        for name in native.EXPORTS:
            assert C.cast(getattr(self.library, name), C.c_void_p).value == self.base + self.parsed["symbols"][name]["value"]
        assert C.string_at(self.base + self.text["address"], self.text["size"]) == self.text["data"]

    def receipt(self):
        return dict(subject_library=identity(self.path), subject_library_loaded=True,
            linux_memfd_seals=15, complete_loaded_text_bytes=self.text["size"],
            complete_loaded_text_sha256=sha(self.text["data"]), all_four_exports_bound=True,
            complete_three_whole_objects_bound=True, two_original_provider_objects_preserved=True,
            no_subject_machine_code_changes=True, graph_prelink_capacity=24,
            dynamic_calls_limited_to_two_workspace_exports=True)


def dormant_snapshot(owners, row):
    passed = set(row["root_ids"])
    return {key: dict(location=root.location(), guarded_hex=root.complete().hex())
            for key, root in owners.items() if key not in passed}


def check_dormant(row, before, after, ledger):
    wanted = set(ledger.states) - set(row["root_ids"])
    assert set(before) == set(after) == wanted
    payload_bytes = guard_bytes = 0
    for key in wanted:
        assert before[key] == after[key]
        value = before[key]
        assert set(value) == {"location", "guarded_hex"}
        assert value["location"] == ledger.locations[key]
        raw = bytes.fromhex(value["guarded_hex"])
        assert raw == Root.guarded(ledger.states[key]), (row["name"], key, "dormant bytes")
        payload_bytes += 2 * len(ledger.states[key])
        guard_bytes += 4 * GUARD
    return payload_bytes, guard_bytes


def retirement_row(index, row, released, complete):
    return dict(index=index, name=row["name"], lifetime=row["lifetime"],
        released_root_ids=list(released),
        complete_guarded_sha256={key: sha(complete[key]) for key in released},
        full_after_read_again_before_release=True, byte_validation_completed=True,
        every_released_root_full_after_journaled=True,
        release_is_test_allocation_management_only=True)


def execute(rows, output, loaded, report, prepared_inventory):
    paths = {name: output / name for name in
             ("roots.jsonl.gz", "attempts.jsonl", "returns.jsonl", "retirements.jsonl")}
    ledger, owners, imports = Ledger(), {}, Counter()
    payload_bytes = guard_bytes = dormant_bytes = dormant_guards = 0
    with gzip.GzipFile(filename=str(paths["roots.jsonl.gz"]), mode="wb", compresslevel=6, mtime=0) as journal, \
            paths["attempts.jsonl"].open("xb") as attempts, paths["returns.jsonl"].open("xb") as returns, \
            paths["retirements.jsonl"].open("xb") as retirements, Path(prepared_inventory).open("rb") as expected:
        for index, row in enumerate(rows):
            for key, raw in zip(row["root_ids"], row["before"], strict=True):
                if key not in owners:
                    assert key not in ledger.retired
                    owners[key] = Root(raw)
            roots = [owners[key] for key in row["root_ids"]]
            locations = {key: root.location() for key, root in zip(row["root_ids"], roots, strict=True)}
            ledger.before(row, locations)
            assert set(owners) == set(ledger.locations)
            before_guarded = tuple(root.complete() for root in roots)
            assert before_guarded == tuple(Root.guarded(raw) for raw in row["before"])
            idle_before = dormant_snapshot(owners, row)
            key = common(index, row)
            line(journal, dict(**key, stage="before", locations=locations,
                               guarded_hex=[raw.hex() for raw in before_guarded], dormant=idle_before))
            loaded.reread()
            report["attempted_subject_calls"] += 1
            line(attempts, dict(**key, locations=locations,
                                before_guarded_sha256=list(map(sha, before_guarded))))
            write_json(output / "progress.json", dict(phase="before_call", **key,
                attempted_subject_calls=report["attempted_subject_calls"],
                completed_subject_calls=report["actual_subject_calls"], guest_executions=0))
            arguments = []
            for root, length in zip(roots, row["lengths"], strict=True):
                assert length <= len(root.owner) - 2 * GUARD
                arguments.extend((root.pointer, length))
            del root
            actual = int(loaded.functions[row["entry"]](*arguments))
            report["actual_subject_calls"] += 1
            after_guarded = tuple(root.complete() for root in roots)
            idle_after = dormant_snapshot(owners, row)
            line(journal, dict(**key, stage="after", locations=locations,
                               guarded_hex=[raw.hex() for raw in after_guarded],
                               dormant=idle_after, result=encoded(actual)))
            line(returns, dict(**key, locations=locations, result=encoded(actual),
                               after_guarded_sha256=list(map(sha, after_guarded))))
            write_json(output / "progress.json", dict(phase="returned_before_validation", **key,
                attempted_subject_calls=report["attempted_subject_calls"],
                completed_subject_calls=report["actual_subject_calls"], result=encoded(actual), guest_executions=0))
            after = payloads(after_guarded)
            info = validate(row, actual, after)
            assert read_line(expected) == inventory_row(index, row, actual, after, info)
            idle_payload, idle_guard = check_dormant(row, idle_before, idle_after, ledger)
            dormant_bytes += idle_payload
            dormant_guards += idle_guard
            payload_bytes += sum(map(len, row["before"])) + sum(map(len, after))
            guard_bytes += 4 * GUARD * len(roots)
            imports.update(info["model_provider_path"])
            loaded.reread()
            released = ledger.after(row, actual, after)
            if released:
                assert set(released) == set(owners)
                complete = {key: owners[key].complete() for key in released}
                recorded = dict(zip(row["root_ids"], after_guarded, strict=True))
                recorded.update({key: bytes.fromhex(value["guarded_hex"]) for key, value in idle_after.items()})
                assert complete == recorded
                line(retirements, retirement_row(index, row, released, complete))
                for key in released:
                    del owners[key]
            roots = []
        assert expected.read(1) == b""
    assert not owners
    continuity = ledger.finish()
    assert report["actual_subject_calls"] == report["attempted_subject_calls"] == cases.EXPECTED_CALLS
    return dict(files={name: identity(path) for name, path in paths.items()},
        actual_calls=report["actual_subject_calls"], continuity=continuity,
        actual_by_entry=continuity["by_entry"], actual_by_category=continuity["by_category"],
        actual_return_counts=continuity["return_counts"], allocated_roots=continuity["distinct_allocations"],
        actual_root_reuses=continuity["root_reuses"], final_live_root_count=0,
        complete_payload_bytes=payload_bytes, complete_guard_bytes=guard_bytes,
        complete_dormant_payload_bytes=dormant_bytes, complete_dormant_guard_bytes=dormant_guards,
        model_import_path_counts=dict(imports), original_import_calls_independently_counted=False,
        no_fixture_instrumentation_of_original_providers=True,
        all_live_allocation_intervals_nonoverlapping=True, every_reuse_keeps_exact_actual_address=True,
        new_ids_may_reuse_only_retired_allocation_addresses=True,
        every_release_after_complete_after_journal_and_validation=True)


def replay(rows, output, execution, prepared_inventory):
    assert set(execution["files"]) == {"roots.jsonl.gz", "attempts.jsonl", "returns.jsonl", "retirements.jsonl"}
    for row in execution["files"].values():
        assert identity(row["path"]) == row
    ledger, imports = Ledger(), Counter()
    payload_bytes = guard_bytes = dormant_bytes = dormant_guards = 0
    with gzip.open(output / "roots.jsonl.gz", "rb") as journal, \
            (output / "attempts.jsonl").open("rb") as attempts, \
            (output / "returns.jsonl").open("rb") as returns, \
            (output / "retirements.jsonl").open("rb") as retirements, \
            Path(prepared_inventory).open("rb") as expected:
        for index, row in enumerate(rows):
            before_record, after_record = read_line(journal), read_line(journal)
            attempt, returned = read_line(attempts), read_line(returns)
            key = common(index, row)
            for value in (before_record, after_record, attempt, returned):
                assert all(value[name] == item for name, item in key.items())
            assert before_record["stage"] == "before" and after_record["stage"] == "after"
            locations = before_record["locations"]
            assert after_record["locations"] == attempt["locations"] == returned["locations"] == locations
            ledger.before(row, locations)
            before_guarded = tuple(bytes.fromhex(raw) for raw in before_record["guarded_hex"])
            after_guarded = tuple(bytes.fromhex(raw) for raw in after_record["guarded_hex"])
            assert before_guarded == tuple(Root.guarded(raw) for raw in row["before"])
            assert len(after_guarded) == len(before_guarded) == len(row["root_ids"])
            assert list(map(sha, before_guarded)) == attempt["before_guarded_sha256"]
            assert list(map(sha, after_guarded)) == returned["after_guarded_sha256"]
            actual = decoded(returned["result"])
            assert after_record["result"] == returned["result"]
            after = payloads(after_guarded)
            assert tuple(map(len, after)) == tuple(map(len, row["before"]))
            info = validate(row, actual, after)
            assert read_line(expected) == inventory_row(index, row, actual, after, info)
            idle_payload, idle_guard = check_dormant(row, before_record["dormant"], after_record["dormant"], ledger)
            dormant_bytes += idle_payload
            dormant_guards += idle_guard
            payload_bytes += sum(map(len, row["before"])) + sum(map(len, after))
            guard_bytes += 4 * GUARD * len(row["root_ids"])
            imports.update(info["model_provider_path"])
            released = ledger.after(row, actual, after)
            if released:
                complete = dict(zip(row["root_ids"], after_guarded, strict=True))
                complete.update({key: bytes.fromhex(value["guarded_hex"])
                                 for key, value in after_record["dormant"].items()})
                assert set(complete) == set(released)
                assert read_line(retirements) == retirement_row(index, row, released, complete)
        for stream in (journal, attempts, returns, retirements, expected):
            assert stream.read(1) == b""
    continuity = ledger.finish()
    assert continuity == execution["continuity"]
    assert execution["actual_calls"] == cases.EXPECTED_CALLS
    assert execution["actual_by_entry"] == continuity["by_entry"]
    assert execution["actual_by_category"] == continuity["by_category"]
    assert execution["actual_return_counts"] == continuity["return_counts"]
    assert execution["allocated_roots"] == continuity["distinct_allocations"]
    assert execution["actual_root_reuses"] == continuity["root_reuses"]
    assert execution["model_import_path_counts"] == dict(imports)
    assert execution["final_live_root_count"] == 0
    for field, value in (("complete_payload_bytes", payload_bytes), ("complete_guard_bytes", guard_bytes),
                         ("complete_dormant_payload_bytes", dormant_bytes),
                         ("complete_dormant_guard_bytes", dormant_guards)):
        assert execution[field] == value
    for field in ("no_fixture_instrumentation_of_original_providers", "all_live_allocation_intervals_nonoverlapping",
                  "every_reuse_keeps_exact_actual_address", "new_ids_may_reuse_only_retired_allocation_addresses",
                  "every_release_after_complete_after_journal_and_validation"):
        assert execution[field] is True
    assert execution["original_import_calls_independently_counted"] is False
    return dict(status="PASS", complete_calls=cases.EXPECTED_CALLS,
        complete_distinct_allocations=continuity["distinct_allocations"],
        complete_root_reuses=continuity["root_reuses"], completed_lifetimes=continuity["completed_lifetimes"],
        max_live_roots=continuity["max_live_roots"], max_live_payload_bytes=continuity["max_live_payload_bytes"],
        complete_payload_bytes=payload_bytes, complete_guard_bytes=guard_bytes,
        complete_dormant_payload_bytes=dormant_bytes, complete_dormant_guard_bytes=dormant_guards,
        retired_nonargument_roots=continuity["retired_nonargument_roots"],
        attempted_returned_and_retirement_journals_fully_replayed=True,
        full_live_and_dormant_bytes_replayed=True, no_reset_of_reused_roots=True,
        address_reuse_allowed_only_after_retirement=True, release_after_complete_validation=True,
        additional_subject_calls=0, additional_guest_executions=0)


def copy_file(source, target):
    with Path(source).open("rb") as incoming, Path(target).open("xb") as outgoing:
        while block := incoming.read(1024 * 1024):
            outgoing.write(block)
    before, after = identity(source), identity(target)
    assert (before["bytes"], before["sha256"]) == (after["bytes"], after["sha256"])


def run(output, native_report, prepared):
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="FAIL", output=str(output), host_qualified=False,
        attempted_subject_calls=0, actual_subject_calls=0,
        count_status="incomplete; attempts, returns and progress retain the known boundary", **scope())
    write_json(output / "report.json", report)
    try:
        verify_model_inputs()
        assert C.sizeof(C.c_void_p) == C.sizeof(C.c_uint64) == 8
        prepared_report, rows, design = verify_prepared(prepared)
        built = verify_native(json.loads(native_report.read_bytes()))
        report.update(native_report=identity(native_report), prepared_report=identity(prepared / "report.json"),
            prepared_case_inventory=prepared_report["case_inventory"], design=design,
            source_inputs=save_sources(output), python=identity(Path(sys.executable).resolve()),
            original_object_pins=OBJECT_PINS, object_sha256=built["graph"]["object_sha256"],
            standalone_stack=built["stack"], native_text_binding=built["native_text_binding"])
        copy_file(prepared / "case-inventory.jsonl", output / "case-inventory.jsonl")
        report["case_inventory"] = identity(output / "case-inventory.jsonl")
        write_json(output / "report.json", report)
        library = built["shared_library"]
        with native.unified.sealed_objects([Path(library["path"])], [library["sha256"]]) as snapshot:
            loaded = Loaded(built, snapshot)
            report["library"] = loaded.receipt()
            report["execution"] = execute(rows, output, loaded, report, output / "case-inventory.jsonl")
            assert report["execution"]["continuity"] == prepared_report["model_only_inventory"]
            report["complete_readback"] = replay(rows, output, report["execution"], output / "case-inventory.jsonl")
            loaded.reread()
            assert report["library"] == loaded.receipt()
        assert verify_native(built) == built
        assert identity(native_report) == report["native_report"]
        assert identity(prepared / "report.json") == report["prepared_report"]
        assert identity(output / "case-inventory.jsonl") == report["case_inventory"]
        reread_sources(output, report["source_inputs"])
        write_json(output / "progress.json", dict(phase="complete",
            attempted_subject_calls=report["attempted_subject_calls"], completed_subject_calls=report["actual_subject_calls"],
            all_retained_lifetimes_retired=True, final_live_root_count=0, guest_executions=0))
        report.update(status="PASS", host_qualified=True, count_status="complete-all-normal-returns")
    except BaseException as error:
        report.update(status="FAIL", host_qualified=False, error=repr(error))
        raise
    finally:
        report["output_files"] = files(output)
        write_json(output / "report.json", report)
    return report


def verify_saved(output):
    report = json.loads((output / "report.json").read_bytes())
    assert report["schema"] == SCHEMA and report["status"] == "PASS"
    assert report["output"] == str(output)
    assert report["host_qualified"] is True and report["count_status"] == "complete-all-normal-returns"
    assert all(report[key] == value for key, value in scope().items())
    reread_sources(output, report["source_inputs"])
    assert identity(report["native_report"]["path"]) == report["native_report"]
    built = verify_native(json.loads(Path(report["native_report"]["path"]).read_bytes()))
    assert report["original_object_pins"] == OBJECT_PINS
    assert report["object_sha256"] == built["graph"]["object_sha256"]
    assert report["standalone_stack"] == built["stack"]
    assert report["native_text_binding"] == built["native_text_binding"]
    assert identity(report["prepared_report"]["path"]) == report["prepared_report"]
    prepared_report, rows, design = verify_prepared(Path(report["prepared_report"]["path"]).parent)
    assert report["design"] == design
    assert report["prepared_case_inventory"] == prepared_report["case_inventory"]
    assert identity(output / "case-inventory.jsonl") == report["case_inventory"]
    assert (report["case_inventory"]["bytes"], report["case_inventory"]["sha256"]) == (
        prepared_report["case_inventory"]["bytes"], prepared_report["case_inventory"]["sha256"])
    assert report["attempted_subject_calls"] == report["actual_subject_calls"] == cases.EXPECTED_CALLS
    assert report["execution"]["continuity"] == prepared_report["model_only_inventory"]
    library = report["library"]
    assert library["subject_library"] == built["shared_library"]
    text = native.elf(Path(built["shared_library"]["path"]).read_bytes())["sections"][".text"]
    assert library["complete_loaded_text_bytes"] == text["size"]
    assert library["complete_loaded_text_sha256"] == sha(text["data"])
    assert library["linux_memfd_seals"] == 15 and library["graph_prelink_capacity"] == 24
    for field in ("subject_library_loaded", "all_four_exports_bound", "complete_three_whole_objects_bound",
                  "two_original_provider_objects_preserved", "no_subject_machine_code_changes",
                  "dynamic_calls_limited_to_two_workspace_exports"):
        assert library[field] is True
    assert report["complete_readback"] == replay(rows, output, report["execution"], output / "case-inventory.jsonl")
    assert report["python"] == identity(Path(sys.executable).resolve())
    verify_files(output, report["output_files"])
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--prepare-only", action="store_true")
    parser.add_argument("--replay-only", action="store_true")
    parser.add_argument("--native-report", type=Path)
    parser.add_argument("--prepared", type=Path)
    args = parser.parse_args()
    output = args.output.resolve()
    assert not (args.prepare_only and args.replay_only)
    if args.prepare_only:
        assert args.native_report is None and args.prepared is None
        result = prepare(output)
    elif args.replay_only:
        assert args.native_report is None and args.prepared is None
        result = verify_saved(output)
    else:
        assert args.native_report is not None and args.prepared is not None
        result = run(output, args.native_report.resolve(), args.prepared.resolve())
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
