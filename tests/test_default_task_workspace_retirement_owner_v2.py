#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary retirement proposal behavior for the explicit complete owner-v2 graph."""
from __future__ import annotations
import argparse
from collections import Counter
import ctypes as C
import lzma
import hashlib
import importlib
import json
from pathlib import Path
import re
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Workspace-retirement owner-v2 behavior qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import default_task_workspace_retirement_owner_v2_build_support as native
import default_task_workspace_retirement_owner_v2_host_support as custody
import default_task_workspace_retirement_owner_v2_cases as cases
import default_task_workspace_retirement_owner_v2_oracle as oracle

SCHEMA = "heptakernel.default-task-workspace-retirement-owner-v2-host.v1"
PREPARED_SCHEMA = "heptakernel.default-task-workspace-retirement-owner-v2-prepared.v1"
GUARD = 64
# Freeze only from the complete actual seven-object owner-v2 qualification.
# A tested object's own bytes must never supply its admission pin.
CALLER_SHA256 = "25e31bae7a263ba54c904107e94fa44d09a709561d36897af5a066003f56ed18"
MAPPING_SHA256 = "054f69da6442c741e8c9d5d07d9305694ec25ab35ffe866622797a18384eab91"
RAM_SHA256 = "eb2c5251d4728ffc08180fd3982a3b566fac63048c0b955b0de3735693113634"
PAGING_SHA256 = "9f147417d27aea95c423f5a7d0dee07ec4af366975094993e13949d02dbcd067"
OWNER_SHA256 = "6f070917552a0e9e28525476ef281d28673b6ef4d5572a97c0c72529327aace8"
E820_SHA256 = "cc6d747a078c94fdb64dd9f7fa13a6e4f3919312aa6fcd066859d68ce17e0a27"
RESERVATION_SHA256 = "f1e356561bd48419e693619a25a969d7d1a6935900a96478c6ce5ea9644bccc5"
SYMBOLS = dict(zip(oracle.SIZES, native.CALLER_EXPORTS, strict=True))
READONLY = {"check": (0,), "prepare": (0,), "validate": (0, 1)}
MODEL_EFFECTS = (
    "phase_header_admitted", "mapping_admitted", "both_retired_unmapped",
    "record_cleared", "complete_input_snapshot_copied", "record_header_written",
    "model_state_checked", "model_record_prepared", "model_record_validated",
    "complete_snapshot_compared", "ramwork_recomputed", "ramwork_changed", "record_changed")
EXPECTED_ARGUMENTS = 46412
EXPECTED_MAX_LIVE_ROOTS = 4
EXPECTED_MAX_LIVE_PAYLOAD_BYTES = 1084416
sha = native.sha
DOC = ROOT / "docs/native-default-task-workspace-retirement-owner-v2-host.md"
MODEL_DOC = ROOT / "tests/fixtures/default_task_workspace_retirement_a441_model.md"
WORKFLOW = ROOT / ".github/workflows/native-default-task-workspace-mapping-behavior.yml"
COMPILE_WORKFLOW = ROOT / ".github/workflows/native-default-task-workspace-mapping-compile.yml"
COMPILE_DOC = ROOT / "docs/native-default-task-workspace-mapping-compile.md"
MODEL_SOURCE_SHA256 = {
    "default_task_workspace_retirement_owner_v2_oracle": "879a3f8be0c0a7639ead656fddc52649ba71e48186fcaa74bd746ca4ac9eec13",
    "default_task_workspace_retirement_owner_v2_cases": "c053946dddc39f0629c494f00cd4453b0119355db7a334b5ef1d0dd1b58f1897",
    "default_task_workspace_mapping_oracle": "dd626ca35aea94afbd8ce52a681cfe53ba3f4f43ebbbcac02b36fb60bf70ef98",
    "default_task_workspace_mapping_cases": "3be4761c110caac27fe46d5baec1b719223fad06172c1af2824cc6629350bf23",
    "default_task_pool_pair_oracle": "0806276596431574f1948bd6660f9a482ef4eae491234a85a490a75186e8d8d4",
    "default_task_pool_pair_cases": "e42c7d1bcc5319989d42c5f765a0e1a4835bf8dcf6e15ef039fd52a3a8d6da85",
    "default_task_domain_owner_oracle": "6582a7ddeb7a5b5e02c28a11665e2843e5508525b4b2a5d2d886a131ee5059d3",
    "default_task_domain_owner_cases": "61604418f13b82c14ed4dcea63b579510e26d14bc46111d7ce4a23ab8c9ff1a1",
    "default_task_domain_paging_oracle": "26ca34225d4df3e6fdac36661fdbfbf8a25aeeff6def4149fd609a353cb85b9e",
    "default_task_domain_paging_cases": "507bc0f16ff8d2aa9f4c357bbfc62a1fa2787709128d3f93d3ddbf36e34e25b4",
    "default_task_workspace_memory_oracle": "880ade1b980ccc2b422f54e769c07a3bfd7993065bebe54b15a44e00694c335b",
    "default_task_workspace_memory_cases": "2bfee58abad49696985a53a869849a55daa399e32222c897f9d1c7a0524e49d2"
}
MODEL_DEPENDENCIES = tuple(ROOT / "tests" / (name + ".py") for name in MODEL_SOURCE_SHA256)
MODEL_DOCUMENTS = tuple(ROOT / name for name in oracle.MODEL_DOCUMENT_IDENTITIES)
MODEL_ROLE_TO_NATIVE = dict(
    caller="caller", workspace_mapping="workspace_mapping", workspace_ram="workspace_ram",
    initial_paging="initial_paging", domain_owner="domain_owner", e820="e820", reservation="reservation")


def identity(path):
    """Read every file byte with bounded hashing memory and the original identity schema."""
    path = Path(path).resolve()
    before = path.stat()
    digest, count = hashlib.sha256(), 0
    with path.open("rb") as stream:
        while True:
            part = stream.read(1024 * 1024)
            if not part:
                break
            digest.update(part)
            count += len(part)
    after = path.stat()
    fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
    assert all(getattr(before, name) == getattr(after, name) for name in fields), path
    assert count == before.st_size
    return dict(path=str(path), bytes=count, sha256=digest.hexdigest())


def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def json_line(stream, value):
    stream.write((json.dumps(value, sort_keys=True) + "\n").encode("utf-8"))
    stream.flush()


def read_line(stream):
    raw = stream.readline()
    assert raw.endswith(b"\n") and raw, "truncated or missing journal row"
    return json.loads(raw)


def verify_xz_stream(path):
    """Validate one complete bounded XZ member and the complete physical file."""
    path = Path(path).resolve()
    before = identity(path)
    decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=64 * 1024 * 1024)
    consumed = 0
    with path.open("rb") as stream:
        while not decoder.eof:
            if decoder.needs_input:
                block = stream.read(65536)
                assert block, "truncated or missing XZ end marker"
                consumed += len(block)
            else:
                block = b""
            decoder.decompress(block, max_length=65536)
        assert not decoder.unused_data, "bytes or another member after XZ end"
        assert stream.read(1) == b"", "bytes or another member after XZ end"
    assert consumed == before["bytes"], "XZ physical byte count differs"
    assert identity(path) == before
    return before


def encoded(value):
    assert type(value) is int and 0 <= value <= oracle.MASK
    return dict(u64_decimal=str(value), little_endian_hex=value.to_bytes(8, "little").hex())


def decoded(value):
    number = int(value["u64_decimal"])
    assert str(number) == value["u64_decimal"] and encoded(number) == value
    return number



def object_pins():
    pins = dict(caller=CALLER_SHA256, workspace_mapping=MAPPING_SHA256,
                workspace_ram=RAM_SHA256, initial_paging=PAGING_SHA256,
                domain_owner=OWNER_SHA256, e820=E820_SHA256, reservation=RESERVATION_SHA256)
    assert tuple(pins) == native.LINK_ORDER == (
        "caller", "workspace_mapping", "workspace_ram", "initial_paging",
        "domain_owner", "e820", "reservation")
    assert all(re.fullmatch("[0-9a-f]{64}", value) for value in pins.values()), (
        "actual complete seven-object evidence must precede subject loading")
    return pins



def source_paths():
    custody.verify_variant_derivation()
    return sorted(set(native.source_paths()) | set(custody.source_paths()) | {
        Path(__file__).resolve(), DOC, MODEL_DOC, WORKFLOW, COMPILE_WORKFLOW, COMPILE_DOC,
        Path(oracle.__file__).resolve(), Path(cases.__file__).resolve(),
        *MODEL_DEPENDENCIES, *MODEL_DOCUMENTS,
        *(ROOT / name for name in oracle.source_identities())})



def verify_model_inputs():
    custody.verify_variant_derivation()
    assert identity(Path(__file__)) == native.identity(Path(__file__))
    assert oracle.SIZES == dict(check=(320320, 24576), prepare=(320320, 369728, 24576),
                                validate=(320320, 369728, 24576))
    assert tuple(SYMBOLS) == ("check", "prepare", "validate") and SYMBOLS == oracle.EXPORTS
    assert READONLY == {"check": (0,), "prepare": (0,), "validate": (0, 1)}
    assert len(native.CALLER_EXPORTS) == 3 and len(native.EXPORTS) == 14
    for path in (native.SOURCE, native.LEGACY_ABI):
        row = oracle.SOURCE_IDENTITIES[str(path.relative_to(ROOT))]
        assert sha(path.read_bytes()) == row["sha256"]
    binding = native.source_binding()
    assert binding["changed_provider_role"] == "domain_owner"
    assert binding["original_other_six_object_pins_retained"] is True
    assert binding["original_owner_source_and_locks_preserved"] is True
    assert tuple(MODEL_ROLE_TO_NATIVE.values()) == native.LINK_ORDER
    assert set(MODEL_ROLE_TO_NATIVE) == set(oracle.NATIVE_OBJECT_PINS)
    assert all(value == "PENDING" for value in oracle.NATIVE_OBJECT_PINS.values())
    assert (cases.EXPECTED_CALLS, cases.EXPECTED_REUSES, cases.EXPECTED_ALLOCATIONS,
            cases.EXPECTED_LIFETIMES) == (18849, 800, 45612, 18529)
    assert cases.EXPECTED_ENTRIES == dict(check=10135, prepare=1048, validate=7666)
    assert len(cases.EXPECTED_CATEGORIES) == 25
    assert sum(cases.EXPECTED_CATEGORIES.values()) == cases.EXPECTED_CALLS
    assert EXPECTED_ARGUMENTS == cases.EXPECTED_ARGUMENT_ROOTS == 46412
    assert EXPECTED_ARGUMENTS == sum(len(oracle.SIZES[name]) * count
                                     for name, count in cases.EXPECTED_ENTRIES.items())
    assert EXPECTED_MAX_LIVE_ROOTS == cases.MAX_LIVE_ROOTS == 4
    assert EXPECTED_MAX_LIVE_PAYLOAD_BYTES == cases.MAX_LIVE_PAYLOAD_BYTES == 1084416
    assert (cases.EXPECTED_DORMANT_ROOTS, cases.EXPECTED_DORMANT_LIFETIMES) == (64, 48)
    assert cases.EXPECTED_ARGUMENT_BYTES == 9723497224
    assert cases.ROW_PROTOCOL == "retained-lifetime-v1"
    assert len(MODEL_SOURCE_SHA256) == len(MODEL_DEPENDENCIES) == 12
    assert len(MODEL_DOCUMENTS) == 5
    assert cases.MODEL_SHA256 == MODEL_SOURCE_SHA256["default_task_workspace_retirement_owner_v2_oracle"]
    assert cases.MODEL_GIT_BLOB == "a4468a19a0e1d4783051940432e8cab0b2c401fc"
    for name, expected in MODEL_SOURCE_SHA256.items():
        module = importlib.import_module(name)
        path = ROOT / "tests" / (name + ".py")
        assert Path(module.__file__).resolve() == path.resolve()
        assert sha(path.read_bytes()) == expected, name
    own = {"tests/default_task_workspace_retirement_owner_v2_" + name + ".py"
           for name in ("oracle", "cases")}
    dependencies = {"tests/" + name + ".py" for name in MODEL_SOURCE_SHA256} - own
    assert set(oracle.MODEL_SOURCE_IDENTITIES) == dependencies
    for path, row in oracle.MODEL_SOURCE_IDENTITIES.items():
        assert row["sha256"] == MODEL_SOURCE_SHA256[Path(path).stem]
        raw = (ROOT / path).read_bytes()
        assert len(raw) == row["bytes"] and sha(raw) == row["sha256"]
        assert hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() == row["git_blob_sha1"]
    complete = oracle.verify_source_files(ROOT)
    assert len(complete) == 32
    assert sum(row["bytes"] for row in complete.values()) == 981945
    assert set(complete) == set(oracle.source_identities())


def save_sources(output):
    rows = {}
    for path in source_paths():
        name = str(path.relative_to(ROOT))
        raw = path.read_bytes()
        rows[name] = identity(path)
        saved = output / "inputs" / name
        saved.parent.mkdir(parents=True, exist_ok=True)
        saved.write_bytes(raw)
        assert saved.read_bytes() == raw
    return rows


def reread_sources(output, rows):
    verify_model_inputs()
    assert set(rows) == {str(path.relative_to(ROOT)) for path in source_paths()}
    for name, row in rows.items():
        assert identity(ROOT / name) == row
        raw = (output / "inputs" / name).read_bytes()
        assert len(raw) == row["bytes"] and sha(raw) == row["sha256"]


def model_trace(value):
    """Keep every model integer exact in serialized diagnostics; never a native call count."""
    if type(value) is int:
        return encoded(value)
    if isinstance(value, (list, tuple)):
        return [model_trace(item) for item in value]
    if isinstance(value, dict):
        assert all(isinstance(key, str) for key in value)
        return {key: model_trace(item) for key, item in value.items()}
    assert value is None or isinstance(value, (str, bool))
    return value



def nested_trace_keys(info):
    """Attribute only the original pure model paths, never observed native imports."""
    assert info["observed_import_calls"] is False
    assert [row["name"] for row in info["provider_results"]] == info["model_import_path"]
    result = []
    for row in info["provider_results"]:
        assert row["name"] == "native_default_task_workspace_mapping_check"
        assert row["name"] in native.IMPORTS and row["observed_import"] is False
        mapping = row["nested_model"]
        assert mapping["observed_import_calls"] is False
        assert [item["name"] for item in mapping["provider_results"]] == mapping["model_import_path"]
        for item in mapping["provider_results"]:
            assert item["role"] in ("paging0", "paging1", "ram")
            assert item["name"] in native.mapping.IMPORTS and item["observed_import"] is False
            path = row["name"] + " -> direct -> " + item["name"]
            result.append(path)
            detail = item["nested_model"]
            assert detail["observed_import_calls"] is False
            for symbol in detail["model_import_path"]:
                assert symbol in native.EXPORTS
                result.append(path + " -> direct -> " + symbol)
    return result


def inventory_row(ordinal, row, result, after, info):
    return dict(index=ordinal, name=row["name"], entry=row["entry"], category=row["category"],
        declared_lengths=list(row["lengths"]), root_ids=list(row["root_ids"]),
        reused=list(row["reused"]), lifetime=row["lifetime"],
        release_after=list(row["release_after"]), row_protocol=row["row_protocol"],
        result=encoded(result), model_only_path=model_trace(info),
        roots=[dict(bytes=len(before), before_sha256=sha(before), after_sha256=sha(next_raw))
               for before, next_raw in zip(row["before"], after, strict=True)])


def inventory(rows, path, *, reread=False, progress=None):
    ledger = LifetimeLedger()
    mode = "rb" if reread else "xb"
    with Path(path).open(mode) as stream:
        for ordinal, row in enumerate(rows):
            ledger.before(row)
            result, after, info = oracle.predict(row["entry"], row["before"], row["lengths"])
            value = inventory_row(ordinal, row, result, after, info)
            if reread:
                assert read_line(stream) == value
            else:
                json_line(stream, value)
            ledger.after(row, after, result)
            if progress is not None:
                write_json(progress, dict(phase="model-only-inventory", complete_rows=ordinal + 1,
                    additional_subject_calls=0, guest_executions=0))
        if reread:
            assert stream.read(1) == b""
    return ledger.finish()


def prepare(output):
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=PREPARED_SCHEMA, status="FAIL", output=str(output),
        actual_subject_calls=0, compiler_executions=0, guest_executions=0,
        privileged_subject_calls=0, host_qualified=False, runtime_qualified=False,
        source_control_compilations=0, preparation_is_not_native_execution=True,
        subject_library_loaded=False, model_inventory_is_not_actual_call_count=True,
        storage_protocol=cases.ROW_PROTOCOL)
    write_json(output / "report.json", report)
    try:
        verify_model_inputs()
        report["source_binding"] = native.source_binding()
        report["source_inputs"] = save_sources(output)
        seed = cases.DEFAULT_SEED
        (output / "seed.bin").write_bytes(seed)
        rows, design = cases.campaign(seed)
        summary = inventory(rows, output / "case-inventory.jsonl", progress=output / "progress.json")
        report.update(status="PREPARED", design=design, seed=identity(output / "seed.bin"),
            case_inventory=identity(output / "case-inventory.jsonl"), model_only_inventory=summary,
            actual_completed_model_inventory_rows=summary["complete_entries"],
            design_is_authored_descriptor_not_execution_receipt=True,
            python=identity(Path(sys.executable).resolve()))
        reread_sources(output, report["source_inputs"])
        write_json(output / "report.json", report)
        assert verify_prepared(output)[0] == report
    except BaseException as error:
        report.update(status="FAIL", error=repr(error))
        raise
    finally:
        write_json(output / "report.json", report)
    return report


def verify_prepared(output):
    output = Path(output).resolve()
    report = json.loads((output / "report.json").read_bytes())
    assert report["schema"] == PREPARED_SCHEMA and report["status"] == "PREPARED"
    verify_model_inputs()
    assert report["output"] == str(output)
    assert report["source_binding"] == native.source_binding()
    for name in ("actual_subject_calls", "compiler_executions", "guest_executions",
                 "privileged_subject_calls", "source_control_compilations"):
        assert report[name] == 0
    assert report["host_qualified"] is report["runtime_qualified"] is False
    assert report["preparation_is_not_native_execution"] is True
    assert report["subject_library_loaded"] is False and report["model_inventory_is_not_actual_call_count"] is True
    assert report["storage_protocol"] == cases.ROW_PROTOCOL
    assert report["actual_completed_model_inventory_rows"] == cases.EXPECTED_CALLS
    assert report["design_is_authored_descriptor_not_execution_receipt"] is True
    reread_sources(output, report["source_inputs"])
    for name in ("seed", "case_inventory", "python"):
        assert identity(report[name]["path"]) == report[name]
    seed = (output / "seed.bin").read_bytes()
    assert seed == cases.DEFAULT_SEED
    rows, design = cases.campaign(seed)
    assert report["design"] == design
    assert inventory(rows, output / "case-inventory.jsonl", reread=True) == report["model_only_inventory"]
    return report, rows, design


class LifetimeLedger:
    """Full-byte continuity for active roots; retired identities contain no payload."""
    def __init__(self):
        self.states, self.locations = {}, {}
        self.retired, self.names, self.lifetimes = set(), set(), set()
        self.lifetime = self.pending = None
        self.calls = self.arguments = self.reuses = self.allocations = 0
        self.max_live_roots = self.max_live_bytes = 0
        self.retired_nonargument_roots = self.lifetimes_with_nonargument_retirement = 0
        self.entries, self.categories, self.results = Counter(), Counter(), Counter()

    def before(self, row, locations=None):
        assert self.pending is None
        assert row["row_protocol"] == cases.ROW_PROTOCOL
        assert row["entry"] in oracle.SIZES and row["category"] in cases.EXPECTED_CATEGORIES
        assert row["name"] not in self.names
        self.names.add(row["name"])
        lifetime = row["lifetime"]
        assert isinstance(lifetime, str) and lifetime
        if self.lifetime is None:
            assert not self.states and not self.locations and lifetime not in self.lifetimes
            self.lifetime = lifetime
            self.lifetimes.add(lifetime)
        assert lifetime == self.lifetime
        ids = tuple(row["root_ids"])
        assert len(ids) == len(set(ids)) == len(row["before"]) == len(row["lengths"]) == len(oracle.SIZES[row["entry"]])
        assert all(isinstance(value, str) and value for value in ids)
        reused, fresh = [], []
        for root_id, payload, length, size in zip(ids, row["before"], row["lengths"],
                                                 oracle.SIZES[row["entry"]], strict=True):
            assert isinstance(payload, bytes)
            assert type(length) is int and 0 <= length <= oracle.MASK
            assert len(payload) >= max(size, length)
            if root_id in self.states:
                assert self.states[root_id] == payload, (row["name"], root_id, "full prior bytes")
                reused.append(root_id)
            else:
                assert root_id not in self.retired, (row["name"], root_id, "retired identity")
                fresh.append(root_id)
        assert tuple(reused) == tuple(row["reused"])
        if locations is not None:
            assert set(locations) == set(ids)
            for root_id, payload in zip(ids, row["before"], strict=True):
                value = locations[root_id]
                pointer = int(value["pointer"], 16)
                lo, hi = (int(word, 16) for word in value["range"])
                assert value == dict(pointer=hex(pointer), range=[hex(lo), hex(hi)])
                assert pointer >= GUARD and lo == pointer - GUARD
                assert hi == pointer + len(payload) + GUARD
                if root_id in self.locations:
                    assert self.locations[root_id] == value, (row["name"], root_id, "same address")
                else:
                    assert root_id in fresh
                    self.locations[root_id] = value
            assert set(self.locations) == set(self.states) | set(fresh)
            intervals = sorted(tuple(int(x, 16) for x in value["range"])
                               for value in self.locations.values())
            assert all(left[1] <= right[0] for left, right in zip(intervals, intervals[1:]))
        else:
            assert not self.locations
        self.pending = dict(name=row["name"], ids=ids, reused=tuple(reused), fresh=tuple(fresh))

    def after(self, row, after, result):
        assert self.pending is not None and self.pending["name"] == row["name"]
        assert tuple(map(len, after)) == tuple(map(len, row["before"]))
        assert 0 <= result <= oracle.MASK
        for root_id, payload in zip(self.pending["ids"], after, strict=True):
            self.states[root_id] = bytes(payload)
        self.calls += 1
        self.arguments += len(row["root_ids"])
        self.reuses += len(self.pending["reused"])
        self.allocations += len(self.pending["fresh"])
        self.entries[row["entry"]] += 1
        self.categories[row["category"]] += 1
        self.results[str(result)] += 1
        self.max_live_roots = max(self.max_live_roots, len(self.states))
        self.max_live_bytes = max(self.max_live_bytes, sum(map(len, self.states.values())))
        released = tuple(row["release_after"])
        if released:
            assert released == tuple(self.states), (row["name"], "all live roots retire together")
            assert len(released) == len(set(released))
            dormant = len(set(released) - set(self.pending["ids"]))
            self.retired_nonargument_roots += dormant
            self.lifetimes_with_nonargument_retirement += int(dormant != 0)
            self.retired.update(released)
            self.states.clear()
            self.locations.clear()
            self.lifetime = None
        self.pending = None
        return released

    def finish(self):
        assert self.pending is self.lifetime is None and not self.states and not self.locations
        assert self.calls == len(self.names) == cases.EXPECTED_CALLS
        assert self.arguments == EXPECTED_ARGUMENTS
        assert self.entries == cases.EXPECTED_ENTRIES and self.categories == cases.EXPECTED_CATEGORIES
        assert self.reuses == cases.EXPECTED_REUSES
        assert self.allocations == len(self.retired) == cases.EXPECTED_ALLOCATIONS
        assert self.max_live_roots == EXPECTED_MAX_LIVE_ROOTS
        assert self.max_live_bytes == EXPECTED_MAX_LIVE_PAYLOAD_BYTES
        assert len(self.lifetimes) == cases.EXPECTED_LIFETIMES == 18529
        assert sum(self.results.values()) == self.calls
        assert all(str(int(value)) == value and 0 <= int(value) <= oracle.MASK
                   for value in self.results)
        assert self.retired_nonargument_roots == cases.EXPECTED_DORMANT_ROOTS == 64
        assert self.lifetimes_with_nonargument_retirement == cases.EXPECTED_DORMANT_LIFETIMES == 48
        return dict(complete_entries=self.calls, root_arguments=self.arguments,
            root_reuses=self.reuses, distinct_allocations=self.allocations,
            retired_root_ids=len(self.retired), completed_lifetimes=len(self.lifetimes),
            max_live_roots=self.max_live_roots, max_live_payload_bytes=self.max_live_bytes,
            max_live_guard_bytes=2 * GUARD * self.max_live_roots,
            retired_nonargument_roots=self.retired_nonargument_roots,
            lifetimes_with_nonargument_retirement=self.lifetimes_with_nonargument_retirement,
            by_entry=dict(sorted(self.entries.items())), by_category=dict(sorted(self.categories.items())),
            return_counts=dict(sorted(self.results.items())), all_lifetimes_retired=True,
            same_lifetime_complete_byte_continuity=True, retired_ids_never_reused=True,
            payload_history_retained_only_for_active_roots=True)


class Root:
    def __init__(self, payload):
        self.length = len(payload)
        initial = self.guarded(payload)
        self.owner = C.create_string_buffer(initial, len(initial))
        self.address = C.addressof(self.owner)
        self.pointer = self.address + GUARD

    @staticmethod
    def guarded(payload):
        return b"\x69" * GUARD + bytes(payload) + b"\xb7" * GUARD

    def complete(self):
        return self.owner.raw

    def payload(self):
        raw = self.complete()
        assert raw[:GUARD] == b"\x69" * GUARD and raw[-GUARD:] == b"\xb7" * GUARD
        return raw[GUARD:-GUARD]

    def location(self):
        return dict(pointer=hex(self.pointer),
                    range=[hex(self.address), hex(self.address + len(self.owner))])


class Loaded:
    """Load the admitted immutable ordinary library, never a substituted provider."""
    def __init__(self, built, snapshot):
        self.path = Path(built["shared_library"]["path"])
        self.original = self.path.read_bytes()
        assert sha(self.original) == built["shared_library"]["sha256"]
        assert snapshot["payloads"] == [self.original] and snapshot["seals"] == 15
        self.snapshot = snapshot
        self.parsed = native.elf(self.original)
        self.library = C.CDLL(str(snapshot["paths"][0]))
        self.functions = {}
        for entry, name in SYMBOLS.items():
            function = getattr(self.library, name)
            function.argtypes = [C.c_void_p, C.c_uint64] * len(oracle.SIZES[entry])
            function.restype = C.c_uint64
            self.functions[entry] = function
        bases = {C.cast(getattr(self.library, name), C.c_void_p).value
                 - self.parsed["symbols"][name]["value"] for name in native.EXPORTS}
        assert len(bases) == 1
        self.base = bases.pop()
        self.text = self.parsed["sections"][".text"]
        self.binding = native.text_bindings([built[role] for role in native.LINK_ORDER], self.path)
        assert self.binding == built["native_text_binding"]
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
            complete_loaded_text_sha256=sha(self.text["data"]), all_fourteen_exports_bound=True,
            complete_seven_whole_objects_bound=True, six_original_objects_preserved=True,
            all_fourteen_original_export_signatures_preserved=True, no_subject_machine_code_changes=True,
            graph_prelink_capacity=24, dynamic_calls_limited_to_three_retirement_exports=True)



def verify_native(built):
    assert native.verify(built) == built
    pins = object_pins()
    assert {role: built[role]["object_sha256"] for role in native.LINK_ORDER} == pins
    assert built["graph"]["object_sha256"] == [pins[role] for role in native.LINK_ORDER]
    assert (built["native_object_count"], built["ordinary_export_count"],
            built["preserved_original_objects"], built["new_versioned_provider_objects"],
            built["preserved_original_export_signatures"]) == (7, 14, 6, 1, 14)
    gate = built["graph"]["prelink"]
    assert (gate["objects"], gate["records"], gate["relocations"], gate["object_capacity"], gate["code"]) == (7, 20, 7, 24, 0)
    assert gate["admitted_object_sha256"] == [pins[role] for role in native.LINK_ORDER]
    assert built["native_text_binding"]["metadata"]["bytes"] == 6624
    assert built["native_text_binding"]["metadata"]["record_counts"] == [4, 4, 4, 3, 3, 1, 1]
    assert (built["component_empty_PATH_compiles"], built["reference_empty_PATH_compiles"],
            built["total_subject_object_compiles"], built["original_native_gate_calls_with_subject_inputs"]) == (14, 30, 44, 8)
    assert built["reference_compile_breakdown"] == dict(mapping=28, owner_v2=2)
    assert built["reference_gate_breakdown"] == dict(mapping=6, owner_v2=1, combined=1)
    counts = built["count_inventory"]
    assert counts == native.count_inventory(built)
    assert (counts["original_mapping_subject_compilations"], counts["original_mapping_native_gates"],
            counts["owner_v2_subject_compilations"], counts["owner_v2_native_gates"],
            counts["complete_combination_subject_compilations"], counts["complete_combination_native_gates"],
            counts["total_subject_compilations"], counts["total_native_gates"]) == (28, 6, 2, 1, 14, 1, 44, 8)
    assert counts["original_seven_gate_structure_retained"] is True
    assert counts["extra_owner_v2_standalone_gate"] == 1
    assert counts["subject_entry_calls"] == counts["guest_executions"] == 0
    old = counts["original_mapping_inventory"]
    assert (old["total_fresh_objects"], old["total_subject_object_compiles"],
            old["original_native_gate_calls_with_subject_inputs"]) == (14, 28, 6)
    assert [row["label"] for row in old["graphs"]] == [
        "e820-reference", "reservation-reference", "ram-reference", "owner-reference",
        "paging-reference", "combined"]
    assert len(old["compiles"]) == len({row["stdout"]["path"] for row in old["compiles"]}) == 28
    bounds = built["stack"]
    assert len(bounds["exports"]) == bounds["complete_export_count"] == bounds["export_analysis_attempts"] == 14
    assert (bounds["fixed_stack_bytes"], bounds["minimum_capacity_multiple"],
            bounds["additional_reserve_bytes"], bounds["external_call_return_bytes"]) == (65536, 3, 4096, 8)
    assert bounds["required_stack_bytes"] <= 65536
    assert bounds["all_declared_export_analyses_attempted"] is True
    assert bounds["aggregate_rejection_after_all_export_attempts"] is True
    assert bounds["analysis_failures"] == bounds["policy_failures"] == {}
    for value in bounds["exports"].values():
        assert value["status"] == "PASS" and value["complete_graph_analyzed"] is value["policy_passed"] is True
        assert value["with_one_call_return_bytes"] == value["export_stack_bytes"] + 8
        assert value["required_stack_bytes"] == 3 * value["with_one_call_return_bytes"] + 4096 <= 65536
    return built



def validate_output(row, result, after, before):
    wanted, expected, info = oracle.predict(row["entry"], before, row["lengths"])
    assert result == wanted, (row["name"], encoded(result), encoded(wanted))
    assert after == expected, (row["name"], list(map(sha, after)), list(map(sha, expected)))
    for index in READONLY[row["entry"]]:
        assert after[index] == before[index]
    for size, original, actual in zip(oracle.SIZES[row["entry"]], before, after, strict=True):
        assert actual[size:] == original[size:], (row["name"], "complete allocation tail")
    if row["entry"] == "prepare" and result:
        assert after[1] == before[1], (row["name"], "complete supplied old record")
    if tuple(row["lengths"]) != oracle.SIZES[row["entry"]]:
        assert result == (-22) & oracle.MASK and after == before
    assert all(isinstance(info[name], bool) for name in MODEL_EFFECTS)
    assert info["model_only"] is True and info["physical_addresses_are_data"] is True
    assert info["readonly_roots_unchanged"] is info["all_allocation_tails_unchanged"] is True
    assert info["modeled_direct_provider_calls"] == len(info["model_import_path"])
    assert [value["name"] for value in info["provider_results"]] == info["model_import_path"]
    assert all(symbol in native.IMPORTS for symbol in info["model_import_path"])
    for value in info["provider_results"]:
        assert value["observed_import"] is False
        number = int(value["return_u64_decimal"])
        assert str(number) == value["return_u64_decimal"] and 0 <= number <= oracle.MASK
        assert number.to_bytes(8, "little").hex() == value["return_u64_le_hex"]
    nested_trace_keys(info)
    assert info["private_table_bodies_written"] in (0, 2)
    for key in ("model_current_word_comparisons", "model_candidate_word_comparisons",
                "model_current_ad_words"):
        assert len(info[key]) == 2 and all(0 <= count <= 3072 for count in info[key])
    assert 0 <= info["model_record_header_words_compared"] <= 32
    if result == 0:
        packet = before[0][:oracle.INPUT_BYTES]
        assert info["phase_header_admitted"] is info["mapping_admitted"] is info["model_state_checked"] is True
        assert info["current_tables_admitted"] == [True, True]
        assert info["model_current_word_comparisons"] == [3072, 3072]
        if row["entry"] != "check":
            assert info["both_retired_unmapped"] is True and info["phase_pair"] == [1, 1]
            record = after[1][:oracle.RECORD_BYTES]
            assert record == oracle.canonical_record(packet)
            assert record[:256] == oracle.canonical_header()
            assert record[oracle.SNAPSHOT_AT:oracle.SNAPSHOT_AT + oracle.INPUT_BYTES] == packet
            assert all(oracle.u64(record, index * 8) == 0 for index in range(24, 32))
            for task, offset in enumerate(oracle.CANDIDATE_OFFSETS):
                for index in range(oracle.TABLE_WORDS):
                    source = oracle.MAPPED_OFFSETS[task] if oracle.WORKSPACE_FIRST <= index < oracle.WORKSPACE_AFTER else oracle.CURRENT_OFFSETS[task]
                    assert oracle.u64(record, offset + index * 8) == oracle.u64(packet, source + index * 8)
                for index in (*oracle.LOADER_WORDS, *oracle.GUARD_WORDS):
                    assert oracle.u64(record, offset + index * 8) == 0
            assert info["model_record_prepared" if row["entry"] == "prepare"
                        else "model_record_validated"] is True
            if row["entry"] == "validate":
                assert info["model_record_header_words_compared"] == 32
                assert info["model_candidate_word_comparisons"] == [3072, 3072]
    for name in ("observed_import_calls", "intermediate_publication_observed",
                 "actual_boot_authenticated", "actual_task_authenticated",
                 "actual_physical_ownership", "actual_mapping_activated",
                 "actual_guard_page_installed", "actual_workspace_lease",
                 "actual_zero_completed", "actual_alias_retirement", "actual_cr3_observed",
                 "actual_commit", "actual_syscall_completed", "legacy_privileged_compatibility",
                 "nested_mapping_snapshot_is_independent_current_authority"):
        assert info[name] is False
    assert info["readonly_nested_views_overlap_as_data"] is True
    # These remain model non-observations. All seven real objects are linked.
    for name in ("actual_native_entries", "actual_provider_entries",
                 "actual_privileged_entries", "actual_guest_executions",
                 "new_fault_or_protected_memory_probes", "modified_machine_code_executions"):
        assert info[name] == 0
    return info


def dormant_snapshot(owners, row):
    passed = set(row["root_ids"])
    return {root_id: dict(**root.location(), guarded_hex=root.complete().hex())
            for root_id, root in owners.items() if root_id not in passed}


def verify_dormant(row, before, after, ledger):
    expected = set(ledger.states) - set(row["root_ids"])
    assert set(before) == set(after) == expected
    payload = guards = 0
    for root_id in expected:
        original = bytes.fromhex(before[root_id]["guarded_hex"])
        actual = bytes.fromhex(after[root_id]["guarded_hex"])
        assert original == actual == Root.guarded(ledger.states[root_id]), (row["name"], root_id, "dormant root")
        for name in ("pointer", "range"):
            assert before[root_id][name] == after[root_id][name] == ledger.locations[root_id][name]
        payload += 2 * len(ledger.states[root_id])
        guards += 4 * GUARD
    return payload, guards


def payloads_from_guarded(values):
    payloads = tuple(raw[GUARD:-GUARD] for raw in values)
    assert values == tuple(Root.guarded(raw) for raw in payloads)
    return payloads


def journal_common(ordinal, row):
    return dict(index=ordinal, name=row["name"], entry=row["entry"], category=row["category"],
        lifetime=row["lifetime"], root_ids=list(row["root_ids"]), reused=list(row["reused"]),
        declared_lengths=list(row["lengths"]), release_after=list(row["release_after"]),
        row_protocol=row["row_protocol"])


def execute(rows, output, loaded, report, prepared_inventory):
    owners, ledger = {}, LifetimeLedger()
    direct, indirect, logical = Counter(), Counter(), Counter()
    payload_bytes = guard_bytes = dormant_payload_bytes = dormant_guard_bytes = 0
    names = ("roots.jsonl.xz", "attempts.jsonl.xz", "returns.jsonl.xz", "retirements.jsonl.xz")
    paths = {name: output / name for name in names}
    with lzma.open(paths["roots.jsonl.xz"], "wb", format=lzma.FORMAT_XZ, preset=3) as journal, \
            lzma.open(paths["attempts.jsonl.xz"], "xb", format=lzma.FORMAT_XZ, preset=3) as attempts, \
            lzma.open(paths["returns.jsonl.xz"], "xb", format=lzma.FORMAT_XZ, preset=3) as returns, \
            lzma.open(paths["retirements.jsonl.xz"], "xb", format=lzma.FORMAT_XZ, preset=3) as retirements, \
            Path(prepared_inventory).open("rb") as expected_file:
        for ordinal, row in enumerate(rows):
            for root_id, before in zip(row["root_ids"], row["before"], strict=True):
                if root_id not in owners:
                    assert root_id not in ledger.retired
                    owners[root_id] = Root(before)
            roots = [owners[root_id] for root_id in row["root_ids"]]
            locations = {root_id: root.location() for root_id, root in zip(row["root_ids"], roots, strict=True)}
            common = journal_common(ordinal, row)
            before_guarded = tuple(root.complete() for root in roots)
            dormant_before = dormant_snapshot(owners, row)
            before_record = dict(**common, stage="before", locations=locations,
                guarded_hex=[raw.hex() for raw in before_guarded], dormant=dormant_before)
            # Every active actual allocation is saved before any byte assertion.
            json_line(journal, before_record)
            assert before_guarded == tuple(Root.guarded(raw) for raw in row["before"])
            ledger.before(row, locations)
            assert set(owners) == set(ledger.states) | set(ledger.pending["fresh"])
            verify_dormant(row, dormant_before, dormant_before, ledger)
            assert all(0 <= length <= root.length for root, length in zip(roots, row["lengths"], strict=True))
            loaded.reread()
            report["attempted_subject_calls"] += 1
            attempt = dict(**common, locations=locations,
                before_guarded_sha256=[sha(raw) for raw in before_guarded],
                dormant_before_guarded_sha256={key: sha(bytes.fromhex(value["guarded_hex"]))
                                              for key, value in dormant_before.items()})
            json_line(attempts, attempt)
            write_json(output / "progress.json", dict(phase="before_call", **common,
                attempted_subject_calls=report["attempted_subject_calls"],
                completed_subject_calls=report["actual_subject_calls"], guest_executions=0))
            arguments = [value for root, length in zip(roots, row["lengths"], strict=True)
                         for value in (root.pointer, length)]
            actual = int(loaded.functions[row["entry"]](*arguments))
            report["actual_subject_calls"] += 1
            after_guarded = tuple(root.complete() for root in roots)
            dormant_after = dormant_snapshot(owners, row)
            after_record = dict(**common, stage="after", locations=locations,
                guarded_hex=[raw.hex() for raw in after_guarded], dormant=dormant_after,
                result=encoded(actual))
            # Return and all active root bytes precede assertions and retirement.
            json_line(journal, after_record)
            returned = dict(**common, result=encoded(actual),
                after_guarded_sha256=[sha(raw) for raw in after_guarded],
                dormant_after_guarded_sha256={key: sha(bytes.fromhex(value["guarded_hex"]))
                                             for key, value in dormant_after.items()})
            json_line(returns, returned)
            write_json(output / "progress.json", dict(phase="returned_before_validation", **common,
                attempted_subject_calls=report["attempted_subject_calls"],
                completed_subject_calls=report["actual_subject_calls"],
                result=encoded(actual), guest_executions=0))
            after = payloads_from_guarded(after_guarded)
            info = validate_output(row, actual, after, row["before"])
            assert read_line(expected_file) == inventory_row(ordinal, row, actual, after, info)
            idle_payload, idle_guards = verify_dormant(row, dormant_before, dormant_after, ledger)
            dormant_payload_bytes += idle_payload
            dormant_guard_bytes += idle_guards
            payload_bytes += sum(map(len, row["before"])) + sum(map(len, after))
            guard_bytes += 4 * GUARD * len(roots)
            direct.update(info["model_import_path"])
            indirect.update(nested_trace_keys(info))
            for name in MODEL_EFFECTS:
                logical[name] += int(info[name])
            loaded.reread()
            released = ledger.after(row, after, actual)
            if released:
                assert set(released) == set(owners)
                complete = {key: owners[key].complete() for key in released}
                passed = dict(zip(row["root_ids"], after_guarded, strict=True))
                for key, raw in complete.items():
                    recorded = passed[key] if key in passed else bytes.fromhex(dormant_after[key]["guarded_hex"])
                    assert raw == recorded
                json_line(retirements, dict(index=ordinal, name=row["name"], lifetime=row["lifetime"],
                    released_root_ids=list(released),
                    complete_guarded_sha256={key: sha(raw) for key, raw in complete.items()},
                    every_released_root_full_after_journaled=True, byte_validation_completed=True,
                    release_is_test_allocation_management_only=True))
                for key in released:
                    del owners[key]
            roots = []
        assert expected_file.read(1) == b""
    assert not owners
    continuity = ledger.finish()
    assert report["actual_subject_calls"] == report["attempted_subject_calls"] == cases.EXPECTED_CALLS
    return dict(files={name: identity(path) for name, path in paths.items()},
        actual_calls=report["actual_subject_calls"], actual_root_reuses=continuity["root_reuses"],
        allocated_roots=continuity["distinct_allocations"], actual_by_entry=continuity["by_entry"],
        actual_by_category=continuity["by_category"], actual_return_counts=continuity["return_counts"],
        continuity=continuity, complete_payload_bytes=payload_bytes, complete_guard_bytes=guard_bytes,
        complete_dormant_payload_bytes=dormant_payload_bytes,
        complete_dormant_guard_bytes=dormant_guard_bytes,
        model_effects_from_complete_root_readback=dict(sorted(logical.items())),
        model_import_path_counts=dict(sorted(direct.items())),
        model_nested_import_path_counts=dict(sorted(indirect.items())),
        original_import_calls_independently_counted=False,
        no_fixture_instrumentation_of_original_providers=True,
        all_live_allocation_intervals_nonoverlapping=True,
        every_reuse_keeps_exact_actual_address=True,
        new_ids_may_reuse_only_retired_allocation_addresses=True,
        every_release_after_complete_after_journal_and_validation=True,
        final_live_root_count=0)


def replay(rows, output, execution, prepared_inventory):
    for value in execution["files"].values():
        assert identity(value["path"]) == value
        assert verify_xz_stream(value["path"]) == value
    assert set(execution["files"]) == {"roots.jsonl.xz", "attempts.jsonl.xz", "returns.jsonl.xz", "retirements.jsonl.xz"}
    ledger = LifetimeLedger()
    direct, indirect, logical = Counter(), Counter(), Counter()
    payload_bytes = guard_bytes = dormant_payload_bytes = dormant_guard_bytes = 0
    with lzma.open(output / "roots.jsonl.xz", "rb", format=lzma.FORMAT_XZ) as journal, \
            lzma.open(output / "attempts.jsonl.xz", "rb", format=lzma.FORMAT_XZ) as attempts, \
            lzma.open(output / "returns.jsonl.xz", "rb", format=lzma.FORMAT_XZ) as returns, \
            lzma.open(output / "retirements.jsonl.xz", "rb", format=lzma.FORMAT_XZ) as retirements, \
            Path(prepared_inventory).open("rb") as expected_file:
        for ordinal, row in enumerate(rows):
            before_record, after_record = read_line(journal), read_line(journal)
            attempt, returned = read_line(attempts), read_line(returns)
            common = journal_common(ordinal, row)
            for record in (before_record, after_record, attempt, returned):
                assert all(record[name] == value for name, value in common.items())
            assert before_record["stage"] == "before" and after_record["stage"] == "after"
            locations = before_record["locations"]
            assert after_record["locations"] == attempt["locations"] == locations
            ledger.before(row, locations)
            before_guarded = tuple(bytes.fromhex(raw) for raw in before_record["guarded_hex"])
            after_guarded = tuple(bytes.fromhex(raw) for raw in after_record["guarded_hex"])
            assert before_guarded == tuple(Root.guarded(raw) for raw in row["before"])
            assert len(after_guarded) == len(before_guarded) == len(oracle.SIZES[row["entry"]])
            assert list(map(sha, before_guarded)) == attempt["before_guarded_sha256"]
            assert list(map(sha, after_guarded)) == returned["after_guarded_sha256"]
            actual = decoded(returned["result"])
            assert after_record["result"] == returned["result"]
            after = payloads_from_guarded(after_guarded)
            assert tuple(map(len, after)) == tuple(map(len, row["before"]))
            info = validate_output(row, actual, after, row["before"])
            assert read_line(expected_file) == inventory_row(ordinal, row, actual, after, info)
            dormant_before, dormant_after = before_record["dormant"], after_record["dormant"]
            assert {key: sha(bytes.fromhex(value["guarded_hex"])) for key, value in dormant_before.items()} == attempt["dormant_before_guarded_sha256"]
            assert {key: sha(bytes.fromhex(value["guarded_hex"])) for key, value in dormant_after.items()} == returned["dormant_after_guarded_sha256"]
            idle_payload, idle_guards = verify_dormant(row, dormant_before, dormant_after, ledger)
            dormant_payload_bytes += idle_payload
            dormant_guard_bytes += idle_guards
            payload_bytes += sum(map(len, row["before"])) + sum(map(len, after))
            guard_bytes += 4 * GUARD * len(after)
            direct.update(info["model_import_path"])
            indirect.update(nested_trace_keys(info))
            for name in MODEL_EFFECTS:
                logical[name] += int(info[name])
            released = ledger.after(row, after, actual)
            if released:
                closed = read_line(retirements)
                passed = dict(zip(row["root_ids"], after_guarded, strict=True))
                complete = {key: (passed[key] if key in passed else bytes.fromhex(dormant_after[key]["guarded_hex"]))
                            for key in released}
                assert closed == dict(index=ordinal, name=row["name"], lifetime=row["lifetime"],
                    released_root_ids=list(released), complete_guarded_sha256={key: sha(raw) for key, raw in complete.items()},
                    every_released_root_full_after_journaled=True, byte_validation_completed=True,
                    release_is_test_allocation_management_only=True)
        assert all(stream.read(1) == b"" for stream in (journal, attempts, returns, retirements, expected_file))
    for value in execution["files"].values():
        assert identity(value["path"]) == value
    continuity = ledger.finish()
    assert continuity == execution["continuity"]
    assert continuity["by_entry"] == execution["actual_by_entry"]
    assert continuity["by_category"] == execution["actual_by_category"]
    assert continuity["return_counts"] == execution["actual_return_counts"]
    assert continuity["root_reuses"] == execution["actual_root_reuses"]
    assert continuity["distinct_allocations"] == execution["allocated_roots"]
    assert execution["actual_calls"] == continuity["complete_entries"] == cases.EXPECTED_CALLS
    assert payload_bytes == execution["complete_payload_bytes"]
    assert guard_bytes == execution["complete_guard_bytes"]
    assert dormant_payload_bytes == execution["complete_dormant_payload_bytes"]
    assert dormant_guard_bytes == execution["complete_dormant_guard_bytes"]
    assert dict(sorted(direct.items())) == execution["model_import_path_counts"]
    assert dict(sorted(indirect.items())) == execution["model_nested_import_path_counts"]
    assert dict(sorted(logical.items())) == execution["model_effects_from_complete_root_readback"]
    for name in ("no_fixture_instrumentation_of_original_providers", "all_live_allocation_intervals_nonoverlapping",
                 "every_reuse_keeps_exact_actual_address", "new_ids_may_reuse_only_retired_allocation_addresses",
                 "every_release_after_complete_after_journal_and_validation"):
        assert execution[name] is True
    assert execution["original_import_calls_independently_counted"] is False
    assert execution["final_live_root_count"] == 0
    return dict(status="PASS", complete_calls=continuity["complete_entries"],
        complete_root_reuses=continuity["root_reuses"],
        complete_distinct_allocations=continuity["distinct_allocations"],
        completed_lifetimes=continuity["completed_lifetimes"], retired_root_ids=continuity["retired_root_ids"],
        max_live_roots=continuity["max_live_roots"], max_live_payload_bytes=continuity["max_live_payload_bytes"],
        max_live_guard_bytes=continuity["max_live_guard_bytes"],
        retired_nonargument_roots=continuity["retired_nonargument_roots"],
        lifetimes_with_nonargument_retirement=continuity["lifetimes_with_nonargument_retirement"],
        complete_payload_bytes=payload_bytes, complete_guard_bytes=guard_bytes,
        complete_dormant_payload_bytes=dormant_payload_bytes, complete_dormant_guard_bytes=dormant_guard_bytes,
        full_live_and_dormant_bytes_replayed=True, no_reset_of_reused_roots=True,
        release_after_complete_validation=True, address_reuse_allowed_only_after_retirement=True,
        attempted_returned_and_retirement_journals_fully_replayed=True,
        additional_subject_calls=0, additional_guest_executions=0)


def scope():
    return dict(runtime_qualified=False, resident_fit_proved=False, old_vm_consumers_compatible=False,
        hardware_firmware_provenance_qualified=False, physical_RAM_ownership_qualified=False,
        exclusive_bootstrap_authority_qualified=False, task_current_authority_qualified=False,
        both_actual_CR3_roots_bound=False, hardware_guard_pages_qualified=False,
        exclusive_workspace_lease_qualified=False, physical_zero_before_retain_qualified=False,
        mapping_activated=False, retirement_qualified=False, old_retirement_compatible=False,
        initial_mapping_after_retirement_preserves_retired_aliases=False,
        ordinary_table_data_is_mapping_authority=False,
        ordinary_table_data_is_allocation_authority=False,
        ordinary_table_data_is_publication_authority=False,
        ordinary_table_data_is_commit_authorization=False,
        proposal_publication_is_atomic=False, intermediate_publication_observed=False,
        whole_input_snapshot_is_atomic=False,
        old_allocate_zero_retain_order_implemented=False,
        original_provider_calls_independently_counted=False,
        actual_physical_page_accesses=0, actual_zeroing_operations=0,
        actual_physical_publications=0, actual_live_vm_commits=0, actual_syscall_completions=0,
        actual_cr3_writes=0, actual_tlb_invalidations=0, actual_table_installs=0,
        actual_workspace_leases=0, actual_loader_alias_retirements=0,
        actual_task_activations=0, actual_user_copyouts=0, actual_resource_reclamations=0,
        guest_executions=0, deliberate_fault_executions=0, protected_memory_probes=0,
        invalid_pointer_probes=0, modified_machine_code_executions=0,
        source_control_compilations=0, separately_compiled_c_fixtures=0,
        independently_observed_original_provider_calls=0, new_linux_reference_executions=0,
        arbitrary_high_provider_returns_injected=False,
        physical_address_results_dereferenced=False,
        ordinary_boot_context_config_and_table_records_are_controlled_data=True,
        allocation_retirement_is_hia_reclamation=False,
        raw_model_history_is_actual_execution=False,
        synthetic_refusal_then_reinvoke_is_data_only=True,
        runtime_retry_safety_qualified=False, runtime_failure_requires_failstop=True,
        model_non_observation_counters_are_not_absent_native_imports=True,
        model_u64_diagnostics_are_exact_decimal_and_bytes=True, full_linux_acceptance="HOLD")


def output_files(output):
    return {str(path.relative_to(output)): identity(path) for path in sorted(output.rglob("*"))
            if path.is_file() and path != output / "report.json"}


def verify_output_files(output, files):
    assert set(files) == {str(path.relative_to(output)) for path in output.rglob("*")
                          if path.is_file() and path != output / "report.json"}
    for name, value in files.items():
        assert identity(output / name) == value


def copy_file(source, target):
    with Path(source).open("rb") as incoming, Path(target).open("xb") as outgoing:
        while True:
            block = incoming.read(1024 * 1024)
            if not block:
                break
            outgoing.write(block)
    before, after = identity(source), identity(target)
    assert (before["bytes"], before["sha256"]) == (after["bytes"], after["sha256"])


def verify_saved(output):
    output = Path(output).resolve()
    report = json.loads((output / "report.json").read_bytes())
    assert report["schema"] == SCHEMA and report["status"] == "PASS"
    assert report["output"] == str(output)
    assert all(report[name] == value for name, value in scope().items())
    assert report["host_qualified"] is True and report["count_status"] == "complete-all-normal-returns"
    reread_sources(output, report["source_inputs"])
    assert identity(report["native_report"]["path"]) == report["native_report"]
    built = verify_native(json.loads(Path(report["native_report"]["path"]).read_bytes()))
    assert report["fixed_object_pins"] == object_pins()
    assert report["object_sha256"] == built["graph"]["object_sha256"]
    assert report["standalone_stack"] == built["stack"]
    assert report["native_text_binding"] == built["native_text_binding"]
    assert identity(report["prepared_report"]["path"]) == report["prepared_report"]
    prepared, rows, design = verify_prepared(Path(report["prepared_report"]["path"]).parent)
    assert report["design"] == design
    assert report["prepared_case_inventory"] == prepared["case_inventory"]
    assert report["case_inventory"] == identity(output / "case-inventory.jsonl")
    assert (report["case_inventory"]["bytes"], report["case_inventory"]["sha256"]) == (
        prepared["case_inventory"]["bytes"], prepared["case_inventory"]["sha256"])
    assert report["actual_subject_calls"] == report["attempted_subject_calls"] == cases.EXPECTED_CALLS
    assert report["execution"]["actual_calls"] == cases.EXPECTED_CALLS
    assert report["execution"]["continuity"] == prepared["model_only_inventory"]
    assert report["execution"]["complete_payload_bytes"] == 2 * cases.EXPECTED_ARGUMENT_BYTES
    assert report["execution"]["complete_guard_bytes"] == 4 * GUARD * EXPECTED_ARGUMENTS
    assert report["library"]["subject_library"] == built["shared_library"]
    text = native.elf(Path(built["shared_library"]["path"]).read_bytes())["sections"][".text"]
    assert report["library"]["complete_loaded_text_bytes"] == text["size"]
    assert report["library"]["complete_loaded_text_sha256"] == sha(text["data"])
    assert report["library"]["linux_memfd_seals"] == 15 and report["library"]["graph_prelink_capacity"] == 24
    for name in ("subject_library_loaded", "all_fourteen_exports_bound", "complete_seven_whole_objects_bound",
                 "six_original_objects_preserved", "all_fourteen_original_export_signatures_preserved",
                 "no_subject_machine_code_changes", "dynamic_calls_limited_to_three_retirement_exports"):
        assert report["library"][name] is True
    assert report["complete_readback"] == replay(rows, output, report["execution"], output / "case-inventory.jsonl")
    assert report["python"] == identity(Path(sys.executable).resolve())
    verify_output_files(output, report["output_files"])
    return report


def run(output, native_report, prepared_directory):
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="FAIL", output=str(output), host_qualified=False,
        actual_subject_calls=0, attempted_subject_calls=0,
        count_status="incomplete; original attempts, returns and progress retain the known boundary", **scope())
    write_json(output / "report.json", report)
    try:
        # A PENDING author pin can never be replaced by the bytes under test.
        pins = object_pins()
        assert C.sizeof(C.c_void_p) == C.sizeof(C.c_uint64) == 8
        prepared, rows, design = verify_prepared(prepared_directory)
        built = verify_native(json.loads(native_report.read_bytes()))
        report.update(native_report=identity(native_report),
            prepared_report=identity(prepared_directory / "report.json"), design=design,
            prepared_case_inventory=prepared["case_inventory"],
            source_inputs=save_sources(output), python=identity(Path(sys.executable).resolve()),
            fixed_object_pins=pins, object_sha256=built["graph"]["object_sha256"],
            standalone_stack=built["stack"], native_text_binding=built["native_text_binding"])
        copy_file(prepared_directory / "case-inventory.jsonl", output / "case-inventory.jsonl")
        report["case_inventory"] = identity(output / "case-inventory.jsonl")
        write_json(output / "report.json", report)
        library = built["shared_library"]
        with native.unified.sealed_objects([Path(library["path"])], [library["sha256"]]) as snapshot:
            loaded = Loaded(built, snapshot)
            report["library"] = loaded.receipt()
            report["execution"] = execute(rows, output, loaded, report, output / "case-inventory.jsonl")
            assert report["execution"]["continuity"] == prepared["model_only_inventory"]
            assert report["execution"]["complete_payload_bytes"] == 2 * cases.EXPECTED_ARGUMENT_BYTES
            assert report["execution"]["complete_guard_bytes"] == 4 * GUARD * EXPECTED_ARGUMENTS
            report["complete_readback"] = replay(rows, output, report["execution"], output / "case-inventory.jsonl")
            loaded.reread()
            assert report["library"] == loaded.receipt()
        assert verify_native(built) == built
        assert identity(native_report) == report["native_report"]
        assert identity(prepared_directory / "report.json") == report["prepared_report"]
        assert identity(output / "case-inventory.jsonl") == report["case_inventory"]
        reread_sources(output, report["source_inputs"])
        write_json(output / "progress.json", dict(phase="complete",
            attempted_subject_calls=report["attempted_subject_calls"],
            completed_subject_calls=report["actual_subject_calls"],
            all_retained_lifetimes_retired=True, final_live_root_count=0, guest_executions=0))
        report.update(status="PASS", host_qualified=True, count_status="complete-all-normal-returns")
    except BaseException as error:
        report.update(status="FAIL", host_qualified=False, error=repr(error))
        raise
    finally:
        report["output_files"] = output_files(output)
        write_json(output / "report.json", report)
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
        result = verify_saved(output)  # No CDLL construction or additional subject entry.
    else:
        assert args.native_report is not None and args.prepared is not None
        result = run(output, args.native_report.resolve(), args.prepared.resolve())
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
