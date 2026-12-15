#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary allocated-buffer VM-transition behavior with retained lifetimes."""
from __future__ import annotations
import argparse
from collections import Counter
import ctypes as C
import gzip
import hashlib
import json
from pathlib import Path
import re
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("VM-transition behavior qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import default_task_domain_vm_transition_build_support as native
import default_task_domain_vm_transition_cases as cases
import default_task_domain_vm_transition_oracle as oracle

SCHEMA = "heptakernel.default-task-domain-vm-transition-host.v1"
PREPARED_SCHEMA = "heptakernel.default-task-domain-vm-transition-prepared.v1"
GUARD = 64
# Freeze only after a complete actual eight-object static qualification.
# No pin may be learned from the object being tested.
CALLER_SHA256 = "5f1efa3c73b07f99441f75797fc1131ad5a4846cb3c0d743e6ced405d7614abf"
REQUEST_SHA256 = "63b7f40f05001e05b9c17c411452a84e354d6c91299ee89bcee7a9bb1bae439b"
STATE_SHA256 = "75fe023fc19e516146b153b2cb0e7d8c90147ab97de467789213f876b688fca4"
PAGING_SHA256 = "9f147417d27aea95c423f5a7d0dee07ec4af366975094993e13949d02dbcd067"
OWNER_SHA256 = "7f33a01e310bb1f9134031e96f47b923c20e9998069d8ab776f65efb58e6eb40"
MAP_SHA256 = "c7829e836aaf7419f9fcf3a240babbf89c14f4453bd30f9ecff3704ebdedaad9"
PAGES_SHA256 = "e302b7c3687e6e12a050c02193689c1899ce2af2e7cccf0f29883ccf8cb8a3d7"
SHADOW_SHA256 = "615325d79697a32b44c27c26f312c4ee3dbdc7edb2a77b9e0a42134d1ca492ac"
SYMBOLS = dict(zip(oracle.SIZES, native.CALLER_EXPORTS, strict=True))
READONLY = {"prepare": (0, 1), "validate": (0, 1)}
MODEL_EFFECTS = ("transition_prepared", "transition_validated", "current_admitted",
                 "private_proposal_written", "private_work_recomputed", "recompute_attempted",
                 "private_context_copied", "private_stage_consistent", "model_report_ready")
sha = native.sha
DOC = ROOT / "docs/native-default-task-domain-vm-transition-host.md"
MODEL_DOC = ROOT / "docs/native-default-task-domain-vm-transition-model.md"
WORKFLOW = ROOT / ".github/workflows/native-default-task-domain-vm-transition-behavior.yml"
COMPILE_WORKFLOW = ROOT / ".github/workflows/native-default-task-domain-vm-transition-compile.yml"
COMPILE_DOC = ROOT / "docs/native-default-task-domain-vm-transition-compile.md"
MODEL_SOURCE_SHA256 = {
    "default_task_domain_vm_transition_oracle": "0e99e9e237bacf8cff378c645b69d215f4d14508370f00fd889ebcfff271357d",
    "default_task_domain_vm_transition_cases": "36d3bc7982b6a0290c56b06e76b1afbcc1109683da92773f4cf69e8dfece55d8",
    "default_task_domain_vm_request_oracle": "6c2fcb642f7172140757d8daaa745ac3b8880dd611876474401c093d01a9ae4f",
    "default_task_domain_vm_request_cases": "e03440a718b04023ad09508179d32eb1b3937794bb0a6f1267874a42ca8635c5",
    "default_task_domain_vm_state_oracle": "2761c513443bcfeaa752da97187d6e3138bae570e3302314750b3fe8883f9d14",
    "default_task_domain_vm_state_cases": "af7b3234e294a931789ab496224f2ab04821961bb68ce87f4c62d099199bca7a",
    "default_task_domain_paging_oracle": "26ca34225d4df3e6fdac36661fdbfbf8a25aeeff6def4149fd609a353cb85b9e",
    "default_task_domain_paging_cases": "507bc0f16ff8d2aa9f4c357bbfc62a1fa2787709128d3f93d3ddbf36e34e25b4",
    "default_task_domain_owner_oracle": "6582a7ddeb7a5b5e02c28a11665e2843e5508525b4b2a5d2d886a131ee5059d3",
    "default_task_domain_owner_cases": "61604418f13b82c14ed4dcea63b579510e26d14bc46111d7ce4a23ab8c9ff1a1",
    "default_task_pool_pair_oracle": "0806276596431574f1948bd6660f9a482ef4eae491234a85a490a75186e8d8d4",
    "default_task_pool_pair_cases": "e42c7d1bcc5319989d42c5f765a0e1a4835bf8dcf6e15ef039fd52a3a8d6da85",
}
MODEL_DEPENDENCIES = tuple(ROOT / "tests" / (name + ".py") for name in MODEL_SOURCE_SHA256)
MODEL_DOCUMENTS = tuple(ROOT / "docs" / ("native-default-task-" + name + "-model.md")
    for name in ("pool-pair", "domain-owner", "domain-paging", "domain-vm-state", "domain-vm-request"))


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


def encoded(value):
    assert type(value) is int and 0 <= value <= oracle.MASK
    return dict(u64_decimal=str(value), little_endian_hex=value.to_bytes(8, "little").hex())


def decoded(value):
    number = int(value["u64_decimal"])
    assert str(number) == value["u64_decimal"] and encoded(number) == value
    return number


def object_pins():
    pins = dict(caller=CALLER_SHA256, request=REQUEST_SHA256, state=STATE_SHA256,
                paging=PAGING_SHA256, owner=OWNER_SHA256, map=MAP_SHA256,
                pages=PAGES_SHA256, shadow=SHADOW_SHA256)
    assert tuple(pins) == native.LINK_ORDER == (
        "caller", "request", "state", "paging", "owner", "map", "pages", "shadow")
    assert all(re.fullmatch("[0-9a-f]{64}", value) for value in pins.values()), (
        "actual complete eight-object compile evidence must replace every PENDING pin before subject loading")
    return pins


def source_paths():
    return sorted(set(native.source_paths()) | {
        Path(__file__).resolve(), DOC, MODEL_DOC, WORKFLOW, COMPILE_WORKFLOW, COMPILE_DOC,
        Path(oracle.__file__).resolve(), Path(cases.__file__).resolve(), *MODEL_DEPENDENCIES, *MODEL_DOCUMENTS})


def verify_model_inputs():
    assert identity(Path(__file__)) == native.identity(Path(__file__))
    assert oracle.SIZES == dict(prepare=(128, 122880, 524288), validate=(128, 122880, 1048576))
    assert tuple(SYMBOLS) == ("prepare", "validate") and SYMBOLS == oracle.EXPORTS
    assert len(native.CALLER_EXPORTS) == 2 and len(native.EXPORTS) == 15
    assert oracle.SOURCE_SHA256 == native.SOURCE_SHA256 and oracle.ABI_SHA256 == native.ABI_SHA256
    assert oracle.REQUEST_SOURCE_SHA256 == native.REQUEST_SOURCE_SHA256 == native.request.SOURCE_SHA256
    assert oracle.REQUEST_ABI_SHA256 == native.REQUEST_ABI_SHA256 == native.request.ABI_SHA256
    assert oracle.STATE_SOURCE_SHA256 == native.state.SOURCE_SHA256
    assert oracle.STATE_ABI_SHA256 == native.state.ABI_SHA256
    assert oracle.MAP_SOURCE_SHA256 == native.request.EXPECTED_MAP_SOURCE_SHA256
    assert oracle.PMM_SOURCE_SHA256 == native.PMM_SOURCE_SHA256
    assert oracle.SHADOW_SOURCE_SHA256 == native.SHADOW_SOURCE_SHA256
    assert (cases.EXPECTED_CALLS, cases.EXPECTED_REUSES, cases.EXPECTED_ALLOCATIONS,
            cases.EXPECTED_ARGUMENTS, cases.EXPECTED_LIFETIMES) == (6136, 4308, 14100, 18408, 4684)
    assert cases.EXPECTED_ENTRIES == dict(prepare=1444, validate=4692)
    assert len(cases.EXPECTED_CATEGORIES) == 26
    assert sum(cases.EXPECTED_RETURNS.values()) == cases.EXPECTED_CALLS
    assert (cases.EXPECTED_MAX_LIVE_ROOTS, cases.EXPECTED_MAX_LIVE_PAYLOAD_BYTES) == (5, 1294672)
    assert (cases.EXPECTED_RETIRED_NONARGUMENT_ROOTS,
            cases.EXPECTED_LIFETIMES_WITH_NONARGUMENT_RETIREMENT) == (48, 32)
    assert len(MODEL_SOURCE_SHA256) == len(MODEL_DEPENDENCIES) == 12
    assert len(MODEL_DOCUMENTS) == 5
    assert cases.ORACLE_SHA256 == MODEL_SOURCE_SHA256["default_task_domain_vm_transition_oracle"]
    for name, expected in MODEL_SOURCE_SHA256.items():
        path = ROOT / "tests" / (name + ".py")
        assert Path(sys.modules[name].__file__).resolve() == path.resolve()
        assert sha(path.read_bytes()) == expected, name
    own = {"tests/default_task_domain_vm_transition_" + name + ".py" for name in ("oracle", "cases")}
    dependencies = {"tests/" + name + ".py" for name in MODEL_SOURCE_SHA256} - own
    assert set(oracle.MODEL_DEPENDENCIES) == set(oracle.MODEL_SOURCE_IDENTITIES) == dependencies
    for path, row in oracle.MODEL_SOURCE_IDENTITIES.items():
        assert row["sha256"] == MODEL_SOURCE_SHA256[Path(path).stem]
        native.source_row(dict(path=path, **row))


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
    """Flatten model-only nested provenance for counting, retaining full paths in the journal."""
    result = []
    for row in info["model_nested_provider_paths"]:
        assert set(row) in ({"via", "direct"}, {"via", "direct", "transitive"})
        assert row["via"] in (oracle.REQUEST, oracle.STAGE)
        for kind in ("direct", "transitive"):
            for symbol in row.get(kind, []):
                assert symbol in native.EXPORTS
                result.append(row["via"] + " -> " + kind + " -> " + symbol)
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
        storage_protocol=cases.PROTOCOL)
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
    assert report["storage_protocol"] == cases.PROTOCOL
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
        assert row["row_protocol"] == cases.PROTOCOL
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
        assert len(ids) == len(set(ids)) == len(row["before"]) == len(row["lengths"]) == 3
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
        self.arguments += 3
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
        assert self.arguments == cases.EXPECTED_ARGUMENTS
        assert self.entries == cases.EXPECTED_ENTRIES and self.categories == cases.EXPECTED_CATEGORIES
        assert self.reuses == cases.EXPECTED_REUSES
        assert self.allocations == len(self.retired) == cases.EXPECTED_ALLOCATIONS
        assert self.max_live_roots == cases.EXPECTED_MAX_LIVE_ROOTS
        assert self.max_live_bytes == cases.EXPECTED_MAX_LIVE_PAYLOAD_BYTES
        assert len(self.lifetimes) == cases.EXPECTED_LIFETIMES == 4684
        assert self.results == cases.EXPECTED_RETURNS
        assert self.retired_nonargument_roots == cases.EXPECTED_RETIRED_NONARGUMENT_ROOTS == 48
        assert self.lifetimes_with_nonargument_retirement == cases.EXPECTED_LIFETIMES_WITH_NONARGUMENT_RETIREMENT == 32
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
            function.argtypes = [C.c_void_p, C.c_uint64] * 3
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
            complete_loaded_text_sha256=sha(self.text["data"]), all_fifteen_exports_bound=True,
            complete_eight_whole_objects_bound=True, seven_original_provider_objects_preserved=True,
            all_thirteen_original_provider_exports_preserved=True, no_subject_machine_code_changes=True,
            graph_prelink_capacity=24, dynamic_calls_limited_to_two_transition_exports=True)


def verify_native(built):
    assert native.verify(built) == built
    pins = object_pins()
    assert {role: built[role]["object_sha256"] for role in native.LINK_ORDER} == pins
    assert built["graph"]["object_sha256"] == [pins[role] for role in native.LINK_ORDER]
    assert (built["native_object_count"], built["ordinary_export_count"],
            built["preserved_original_objects"], built["preserved_original_exports"]) == (8, 15, 7, 13)
    gate = built["graph"]["prelink"]
    assert (gate["objects"], gate["records"], gate["relocations"], gate["object_capacity"]) == (8, 26, 14, 24)
    assert built["native_text_binding"]["metadata"]["bytes"] == 8576
    assert (built["component_empty_PATH_compiles"], built["reference_empty_PATH_compiles"],
            built["total_subject_object_compiles"], built["original_native_gate_calls_with_subject_inputs"]) == (16, 28, 44, 8)
    assert built["reference_compile_breakdown"] == dict(request=24, pages=2, shadow=2)
    assert built["reference_gate_breakdown"] == dict(request=5, pages=1, shadow=1, combined=1)
    bounds = built["stack"]
    assert len(bounds["exports"]) == bounds["complete_export_count"] == bounds["export_analysis_attempts"] == 15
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
    if row["entry"] == "validate":
        assert after[2][:oracle.PROPOSAL_BYTES] == before[2][:oracle.PROPOSAL_BYTES]
    if tuple(row["lengths"]) != oracle.SIZES[row["entry"]]:
        assert result == (-22) & oracle.MASK and after == before
    assert all(isinstance(info[name], bool) for name in MODEL_EFFECTS)
    assert info["model_only"] is True and info["physical_addresses_are_data"] is True
    assert info["modeled_direct_provider_calls"] == len(info["model_import_path"])
    assert [value["symbol"] for value in info["model_provider_results"]] == info["model_import_path"]
    assert all(symbol in native.IMPORTS for symbol in info["model_import_path"])
    for value in info["model_provider_results"]:
        assert value["native_result_width"] in (32, 64)
        assert 0 <= value["result_u64"] < 1 << value["native_result_width"]
    nested_trace_keys(info)
    steps = info["model_step_results"]
    assert len(steps) == info["model_pmm_attempted_steps"] <= 64
    assert 0 <= info["pending_zero_obligations"] <= info["model_pmm_accepted_steps"] <= len(steps)
    assert info["model_count_records"] in (0, 1, 2)
    for index, step in enumerate(steps):
        assert step["ordinal"] == index
        assert step["proposal_offset"] == oracle.ROWS_AT + index * oracle.ROW_STRIDE
        assert step["before_metadata_source"] == (
            oracle.INITIAL_METADATA_AT if index == 0
            else oracle.ROWS_AT + (index - 1) * oracle.ROW_STRIDE + 128)
        assert step["full_after_metadata_saved"] is True
    # These assertions inspect returned ordinary data, including all 64 rows;
    # neither readiness nor a pending-zero row authenticates physical completion.
    if info["model_report_ready"]:
        offset = 0 if row["entry"] == "prepare" else oracle.PROPOSAL_BYTES
        ready = after[2][offset:offset + oracle.PROPOSAL_BYTES]
        cases._assert_ready(ready, before[0], before[1])
        assert all(oracle.u64(ready, at) == 0 for at in (136, 144, 152, 160, 248))
    if result == 0:
        cases._assert_ready(after[2][:oracle.PROPOSAL_BYTES], before[0], before[1])
    for name in ("observed_import_calls", "commit_authorized", "stage_commit_authorized",
                 "zero_obligations_are_completion", "physical_page_ownership_qualified",
                 "actual_activation", "intermediate_publication_observed",
                 "whole_current_snapshot_is_atomic", "failed_private_effects_are_rollback"):
        assert info[name] is False
    # These are the oracle's explicit non-observation counters. The ordinary
    # original PMM/map/shadow code remains in the actually called native graph.
    for name in ("actual_pmm_calls", "actual_physical_accesses", "actual_zeroing_operations",
                 "actual_publications", "actual_live_commits", "actual_syscall_completions",
                 "guest_executions"):
        assert info[name] == 0
    assert info["full_linux_acceptance"] == "HOLD"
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
    names = ("roots.jsonl.gz", "attempts.jsonl", "returns.jsonl", "retirements.jsonl")
    paths = {name: output / name for name in names}
    with gzip.GzipFile(filename=str(paths["roots.jsonl.gz"]), mode="wb", compresslevel=6, mtime=0) as journal, \
            paths["attempts.jsonl"].open("xb") as attempts, \
            paths["returns.jsonl"].open("xb") as returns, \
            paths["retirements.jsonl"].open("xb") as retirements, \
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
    assert set(execution["files"]) == {"roots.jsonl.gz", "attempts.jsonl", "returns.jsonl", "retirements.jsonl"}
    ledger = LifetimeLedger()
    direct, indirect, logical = Counter(), Counter(), Counter()
    payload_bytes = guard_bytes = dormant_payload_bytes = dormant_guard_bytes = 0
    with gzip.open(output / "roots.jsonl.gz", "rb") as journal, \
            (output / "attempts.jsonl").open("rb") as attempts, \
            (output / "returns.jsonl").open("rb") as returns, \
            (output / "retirements.jsonl").open("rb") as retirements, \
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
            assert len(after_guarded) == len(before_guarded) == 3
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
        physical_page_ownership_qualified=False, exclusive_bootstrap_authority_qualified=False,
        task_activation_qualified=False, default_wait4_qualified=False, scheduler_qualified=False,
        hardware_observation_provenance_qualified=False, atomic_ownership_qualified=False,
        conditional_proposal_is_actual_syscall_completion=False,
        conditional_proposal_is_allocation_authority=False,
        conditional_proposal_is_publication_authority=False,
        conditional_proposal_is_commit_authorization=False,
        pending_zero_is_physical_zero_completion=False,
        old_allocate_zero_retain_order_implemented=False,
        stage_admission_is_commit_authorization=False, physical_current_root_verified=False,
        proposal_publication_is_atomic=False, intermediate_publication_observed=False,
        whole_current_snapshot_is_atomic=False, failed_private_effects_are_rollback=False,
        ordinary_metadata_provider_operations_in_native_graph=True,
        original_provider_calls_independently_counted=False,
        actual_physical_page_accesses=0, actual_zeroing_operations=0,
        actual_physical_publications=0, actual_live_vm_commits=0, actual_syscall_completions=0,
        actual_task_activations=0, actual_user_copyouts=0, actual_resource_reclamations=0,
        guest_executions=0, deliberate_fault_executions=0, protected_memory_probes=0,
        invalid_pointer_probes=0, modified_machine_code_executions=0,
        source_control_compilations=0, separately_compiled_c_fixtures=0,
        independently_observed_original_provider_calls=0, new_linux_reference_executions=0,
        physical_address_results_dereferenced=False,
        ordinary_request_current_and_proposal_records_are_controlled_data=True,
        allocation_retirement_is_hia_reclamation=False,
        raw_model_history_is_actual_execution=False,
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
    assert report["original_object_pins"] == object_pins()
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
    assert report["library"]["subject_library"] == built["shared_library"]
    text = native.elf(Path(built["shared_library"]["path"]).read_bytes())["sections"][".text"]
    assert report["library"]["complete_loaded_text_bytes"] == text["size"]
    assert report["library"]["complete_loaded_text_sha256"] == sha(text["data"])
    assert report["library"]["linux_memfd_seals"] == 15 and report["library"]["graph_prelink_capacity"] == 24
    for name in ("subject_library_loaded", "all_fifteen_exports_bound", "complete_eight_whole_objects_bound",
                 "seven_original_provider_objects_preserved", "all_thirteen_original_provider_exports_preserved",
                 "no_subject_machine_code_changes", "dynamic_calls_limited_to_two_transition_exports"):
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
            original_object_pins=pins, object_sha256=built["graph"]["object_sha256"],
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
