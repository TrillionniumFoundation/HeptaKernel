#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""48 ordinary functional calls and complete no-call replay for retirement327.

Only complete admitted ordinary objects and correctly sized allocated buffers
are used. There are no provider substitutions, deliberate faults or guests.
"""
from __future__ import annotations
import argparse
import collections
import copy
import ctypes as C
import fcntl
import json
import os
from pathlib import Path
import struct
import sys
import time
import traceback
import types

if sys.flags.optimize or not __debug__:
    raise SystemExit("Native observations require assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import directory_workspace327_retirement_build_support as native
import directory_workspace327_retirement_reference as model
import directory_workspace327_runtime_support as common
import hia_object_snapshot as snapshots

sha, identity, write_json = native.sha, native.identity, native.write_json
SCHEMA = "heptakernel.directory-workspace327-retirement-native-observations.v1"
SAVED_SCHEMA = "heptakernel.directory-workspace327-retirement-saved-observations.v1"
OBS_SCHEMA = "heptakernel.directory-workspace327-retirement-observation.v1"
EXPORTS = dict(zip(("check", "prepare", "validate"), native.CALLER_EXPORTS, strict=True))
SIZES = dict(check=(320320, 24576), prepare=(320320, 369728, 24576), validate=(320320, 369728, 24576))
ENTRIES = dict(check=40, prepare=4, validate=4)
COUNT = 48
GUARD = common.GUARD


def module_closure(module):
    pending = [module]
    found = {}
    while pending:
        current = pending.pop()
        if current.__name__ in found:
            continue
        path = getattr(current, "__file__", None)
        if not path or not Path(path).resolve().is_relative_to(ROOT):
            continue
        found[current.__name__] = current
        pending.extend(value for value in vars(current).values() if isinstance(value, types.ModuleType))
    return found


_MODULES = {**module_closure(model), **module_closure(native), common.__name__: common,
            snapshots.__name__: snapshots}
_FUNCTIONS = {
    name: {key: (value, value.__code__, value.__globals__, getattr(value, "__wrapped__", None))
           for key, value in vars(module).items() if isinstance(value, types.FunctionType)}
    for name, module in _MODULES.items()
}


def observer_binding():
    bindings = {}
    for name, module in _MODULES.items():
        rows = {}
        for key, (function, code, function_globals, wrapped) in _FUNCTIONS[name].items():
            actual = getattr(module, key)
            assert actual is function and actual.__code__ is code, (name, key)
            assert actual.__globals__ is function_globals
            assert getattr(actual, "__wrapped__", None) is wrapped
            rows[key] = dict(module=actual.__module__, name=actual.__name__,
                             filename=code.co_filename, first_line=code.co_firstlineno,
                             globals_module_name=function_globals.get("__name__"),
                             original_function_globals_identity_preserved=True)
        bindings[name] = rows
    expected_modules = module_closure(model)
    assert "author_directory_workspace327_retirement" not in expected_modules
    assert "directory_workspace327_retirement_build_support" not in expected_modules
    assert "directory_workspace327_retirement" not in expected_modules
    assert common.GUARD == 4096 and common.MAX_BUFFER >= 369728
    assert (snapshots.ADD_SEALS, snapshots.GET_SEALS, snapshots.ALL_SEALS) == (1033, 1034, 15)
    contract = json.loads(native.ABI.read_bytes())
    assert model.INPUT_MAGIC == contract["input_magic"]
    assert model.RECORD_MAGIC == contract["record_magic"]
    assert model.EXPORTS == EXPORTS and model.SIZES == SIZES
    return dict(schema="heptakernel.directory-workspace327-retirement-observer-source.v1",
                independent_model_binding=model.source_binding(),
                published_contract=identity(native.ABI),
                independent_model_modules=sorted(expected_modules), live_function_bindings=bindings,
                complete_python_sources=[identity(Path(module.__file__).resolve()) for _, module in sorted(_MODULES.items())],
                hia_interpreted_for_expectations=False, original_modules_mutated=False,
                guard_bytes_per_side=GUARD, host_ordinary_buffers_only=True)


def scope():
    return dict(guest_executions=0, privileged_subject_operations=0, physical_page_accesses=0,
                physical_zero_completions=0, actual_cr3_writes=0, actual_tlb_invalidations=0,
                actual_loader_alias_retirements=0, physical_mapping_activations=0,
                exclusive_workspace_leases=0, syscall_completions=0, injected_provider_executions=0,
                deliberate_faults=0, synthetic_observation_controls=0, negative_gate_calls=0,
                initial_mapping_prepare_calls=0,
                initial_mapping_record_origin="independent Python mapping and ownership models",
                default_runtime_integrated=False, full_linux_acceptance="HOLD",
                imported_call_counts_measured=False, ordinary_allocated_buffers_only=True)


class FrozenLibrary:
    """Retain one sealed complete file through every normal call and readback."""
    def __init__(self, built):
        self.fd = None
        self.closed = False
        self.reread_count = 0
        self.receipt = built["shared_library"]
        self.path = Path(self.receipt["path"])
        assert identity(self.path) == self.receipt
        self.raw = self.path.read_bytes()
        parsed = native.elf(self.raw)
        assert self.raw[:6] == b"\x7fELF\x02\x01"
        assert struct.unpack_from("<HHI", self.raw, 16) == (3, 62, 1)
        self.section = parsed["sections"][".text"]
        try:
            self.fd = os.memfd_create("directory-workspace327-retirement", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
            offset = 0
            while offset < len(self.raw):
                count = os.write(self.fd, self.raw[offset:])
                assert count > 0
                offset += count
            seals = snapshots.ALL_SEALS
            assert seals == 15
            fcntl.fcntl(self.fd, snapshots.ADD_SEALS, seals)
            assert os.pread(self.fd, len(self.raw) + 1, 0) == self.raw
            assert os.fstat(self.fd).st_size == len(self.raw)
            assert fcntl.fcntl(self.fd, snapshots.GET_SEALS) == seals
            self.library = C.CDLL("/proc/self/fd/" + str(self.fd), mode=os.RTLD_NOW | os.RTLD_LOCAL)
            self.functions = {}
            bases = set()
            for entry, name in EXPORTS.items():
                function = getattr(self.library, name)
                function.argtypes = [C.c_void_p, C.c_size_t] * len(SIZES[entry])
                function.restype = C.c_uint64
                self.functions[entry] = function
                bases.add(C.cast(function, C.c_void_p).value - parsed["symbols"][name]["value"])
            assert len(bases) == 1
            self.base = bases.pop()
            for name in native.EXPORTS:
                assert C.cast(getattr(self.library, name), C.c_void_p).value == self.base + parsed["symbols"][name]["value"]
            self.proof = dict(schema="heptakernel.directory-workspace327-retirement-sealed-library.v1",
                              file=self.receipt, linux_memfd_seals=seals, full_sealed_file_sha256=sha(self.raw),
                              descriptor_retained_for_complete_campaign=True,
                              loaded_text_bytes=self.section["size"], loaded_text_sha256=sha(self.section["data"]),
                              load_base_hex=hex(self.base), function_addresses={
                                  entry: hex(C.cast(function, C.c_void_p).value)
                                  for entry, function in self.functions.items()},
                              linked_text_binding=built["native_text_binding"], deliberate_mutation_attempts=0)
            self.reread()
        except BaseException:
            if self.fd is not None:
                os.close(self.fd)
                self.fd = None
            raise

    def reread(self):
        assert not self.closed and self.fd is not None
        assert fcntl.fcntl(self.fd, snapshots.GET_SEALS) == snapshots.ALL_SEALS == 15
        assert os.fstat(self.fd).st_size == len(self.raw)
        assert os.pread(self.fd, len(self.raw) + 1, 0) == self.raw
        assert self.path.read_bytes() == self.raw and identity(self.path) == self.receipt
        assert C.string_at(self.base + self.section["address"], self.section["size"]) == self.section["data"]
        self.reread_count += 1

    def close(self):
        if not self.closed:
            self.reread()
            self.functions.clear()
            os.close(self.fd)
            self.fd = None
            self.closed = True


class CaseFlow:
    """Keep the actual observed roots for retained continuations in both modes."""
    def __init__(self):
        self.fixture = model.fixture()
        self.actual = {}
        self.previous = {}
        self.rows = list(model.cases())
        assert len(self.rows) == COUNT
        assert collections.Counter(row["entry"] for row in self.rows) == ENTRIES

    def before(self, case, sequence):
        assert set(case) == model.CASE_KEYS and case["wanted_status"] == 0
        mode = case["ad_mode"]
        entry = case["entry"]
        ids = tuple(case["root_ids"])
        assert len(ids) == len(SIZES[entry]) and len(set(ids)) == len(ids)
        updates = {}
        if case["construction"] == "fresh" and entry == "prepare":
            assert sequence > 36 and case["step"] == 0 and tuple(case["phases"]) == (1, 1)
            input_raw = model.make_input(self.fixture["mapping_record"], phases=(1, 1), ad_mode=mode)
            roots = (input_raw, self.fixture["proposal"], self.fixture["ramwork"])
            self.previous[mode] = ids
        elif case["construction"] == "retain":
            assert entry == "validate" and case["step"] == 1 and ids == self.previous[mode]
            roots = tuple(self.actual[key] for key in ids)
        elif case["construction"] == "fresh":
            assert entry == "check" and sequence <= 36 and case["step"] == 0
            input_raw = model.make_input(self.fixture["mapping_record"], phases=tuple(case["phases"]), ad_mode=mode)
            roots = (input_raw, self.fixture["ramwork"])
        else:
            assert case["construction"] == "actual-candidates" and entry == "check" and case["step"] == 2
            assert sequence > 36 and tuple(case["phases"]) == (2, 2)
            previous = self.previous[mode]
            assert ids == (previous[0], previous[2])
            assert tuple(case["dormant_root_ids"]) == (previous[1],)
            input_raw = model.continuation_input(self.actual[previous[0]], self.actual[previous[1]])
            roots = (input_raw, self.actual[previous[2]])
            updates[ids[0]] = dict(before=self.actual[previous[0]], after=input_raw,
                                   actual_proposal_id=previous[1], actual_proposal=self.actual[previous[1]])
        assert tuple(map(len, roots)) == SIZES[entry]
        assert tuple(case["lengths"]) == SIZES[entry]
        for key, raw in zip(ids, roots, strict=True):
            if key in self.actual and key not in updates:
                assert self.actual[key] == raw, (case["name"], key, "retained before bytes")
            if case["construction"] == "fresh":
                assert key not in self.actual
        assert all(key in self.actual for key in case["dormant_root_ids"])
        return roots, ids, updates

    def observed(self, ids, roots):
        for key, raw in zip(ids, roots, strict=True):
            self.actual[key] = raw

    def release(self, case):
        for key in case["release_ids"]:
            assert key in self.actual
            del self.actual[key]


def allocate(roots, ids, updates, retained, count, cas):
    result = []
    observed_updates = []
    for raw, key in zip(roots, ids, strict=True):
        if key in retained:
            root = retained[key]
            root.check()
            if key in updates:
                update = updates[key]
                old = root.bytes()
                assert old == update["before"] and raw == update["after"]
                proposal = retained[update["actual_proposal_id"]]
                proposal.check()
                assert proposal.bytes() == update["actual_proposal"]
                before_guards = root.guards()
                C.memmove(root.address, raw, len(raw))
                assert root.bytes() == raw and root.guards() == before_guards
                observed_updates.append(dict(root_id=key, allocation_index=root.index, address_hex=hex(root.address),
                    before=cas.put(old), after=cas.put(root.bytes()), actual_proposal_id=update["actual_proposal_id"],
                    actual_proposal=cas.put(proposal.bytes()), guards=[cas.put(side) for side in root.guards()],
                    purpose="ordinary retained input rebuilt from actual candidate tables"))
            else:
                assert root.bytes() == raw
        else:
            count += 1
            root = common.Root(raw, count)
            retained[key] = root
        result.append(root)
    spans = sorted((root.address - GUARD, root.address + root.size + GUARD) for root in retained.values())
    assert all(left[1] <= right[0] for left, right in zip(spans, spans[1:]))
    assert len(observed_updates) == len(updates)
    return result, count, observed_updates


def dormant_snapshot(case, retained, cas):
    observed = {}
    for key in case["dormant_root_ids"]:
        root = retained[key]
        root.check()
        observed[key] = dict(allocation_index=root.index, address_hex=hex(root.address),
                            complete_bytes=cas.put(root.bytes()), guards=[cas.put(raw) for raw in root.guards()])
    return observed


def expected(entry, before):
    result = model.expected(entry, before[0], None if entry == "check" else before[1], before[-1])
    code, after, detail = result
    assert type(code) is int and code == 0
    assert isinstance(after, tuple) and tuple(map(len, after)) == SIZES[entry]
    assert all(type(raw) is bytes for raw in after)
    assert after[0] == before[0]
    if entry == "validate":
        assert after[1] == before[1]
    return code, after, detail


def observe(case, sequence, roots, updates, retained, cas, library, journal, report):
    before = tuple(root.bytes() for root in roots)
    before_guards = [[cas.put(raw) for raw in root.guards()] for root in roots]
    code, wanted, detail = expected(case["entry"], before)
    row = dict(schema=OBS_SCHEMA, sequence=sequence, name=case["name"], entry=case["entry"],
               case_descriptor=json.loads(json.dumps(case)), lengths_decimal=[str(length) for length in case["lengths"]],
               root_ids=list(case["root_ids"]), before=[cas.put(raw) for raw in before],
               guards_before=before_guards, allocation_indices=[root.index for root in roots],
               addresses_hex=[hex(root.address) for root in roots],
               expected_model_detail=json.loads(json.dumps(detail)),
               host_input_updates=updates, dormant_before=dormant_snapshot(case, retained, cas),
               release_ids=list(case["release_ids"]))
    arguments = []
    for root, length in zip(roots, case["lengths"], strict=True):
        assert length == root.size
        root.check()
        arguments.extend((root.address, length))
    library.reread()
    journal.write(json.dumps(dict(event="ENTER", sequence=sequence, name=case["name"], entry=case["entry"],
                                  addresses_hex=row["addresses_hex"], lengths_decimal=row["lengths_decimal"]), sort_keys=True) + "\n")
    journal.flush()
    report["actual_subject_call_attempts"] += 1
    returned = library.functions[case["entry"]](*arguments)
    report["actual_subject_returns"] += 1
    journal.write(json.dumps(dict(event="RETURN", sequence=sequence, name=case["name"], entry=case["entry"],
                                  return_u64_decimal=str(returned)), sort_keys=True) + "\n")
    journal.flush()
    actual = tuple(root.bytes() for root in roots)
    row.update(return_u64_decimal=str(returned), after=[cas.put(raw) for raw in actual],
               guards_after=[[cas.put(raw) for raw in root.guards()] for root in roots],
               dormant_after=dormant_snapshot(case, retained, cas), normal_return_observed=True)
    library.reread()
    return row, actual, code, wanted


def compare(case, row, before, updates, dormant, allocation_bindings, cas):
    assert row["schema"] == OBS_SCHEMA and row["name"] == case["name"] and row["entry"] == case["entry"]
    assert row["case_descriptor"] == json.loads(json.dumps(case))
    assert row["lengths_decimal"] == [str(length) for length in case["lengths"]]
    assert row["root_ids"] == list(case["root_ids"]) and row["release_ids"] == list(case["release_ids"])
    assert tuple(cas.get(ref) for ref in row["before"]) == before
    code, after, detail = expected(case["entry"], before)
    assert row["return_u64_decimal"] == str(code) == "0"
    actual = tuple(cas.get(ref) for ref in row["after"])
    assert actual == after, (case["name"], "complete after roots")
    assert row["expected_model_detail"] == json.loads(json.dumps(detail))
    assert row["normal_return_observed"] is True
    assert len(row["allocation_indices"]) == len(row["addresses_hex"]) == len(before)
    for index, sides_before, sides_after in zip(row["allocation_indices"], row["guards_before"], row["guards_after"], strict=True):
        assert type(index) is int and index > 0
        guards = (common.cases.pattern(GUARD, (index * 7 + 19) % 255),
                  common.cases.pattern(GUARD, (index * 11 + 53) % 255))
        assert tuple(cas.get(ref) for ref in sides_before) == tuple(cas.get(ref) for ref in sides_after) == guards
    spans = sorted((int(address, 16) - GUARD, int(address, 16) + len(raw) + GUARD)
                   for address, raw in zip(row["addresses_hex"], before, strict=True))
    assert all(0 < start < end for start, end in spans)
    assert all(left[1] <= right[0] for left, right in zip(spans, spans[1:]))
    assert len(row["host_input_updates"]) == len(updates)
    for actual_update, (key, wanted_update) in zip(row["host_input_updates"], updates.items(), strict=True):
        index, address = allocation_bindings[key]
        assert actual_update["root_id"] == key
        assert actual_update["allocation_index"] == index and actual_update["address_hex"] == address
        assert actual_update["actual_proposal_id"] == wanted_update["actual_proposal_id"]
        assert actual_update["purpose"] == "ordinary retained input rebuilt from actual candidate tables"
        assert cas.get(actual_update["before"]) == wanted_update["before"]
        assert cas.get(actual_update["after"]) == wanted_update["after"]
        assert cas.get(actual_update["actual_proposal"]) == wanted_update["actual_proposal"]
        guards = (common.cases.pattern(GUARD, (index * 7 + 19) % 255),
                  common.cases.pattern(GUARD, (index * 11 + 53) % 255))
        assert tuple(cas.get(ref) for ref in actual_update["guards"]) == guards
    assert set(row["dormant_before"]) == set(row["dormant_after"]) == set(case["dormant_root_ids"]) == set(dormant)
    assert row["dormant_before"] == row["dormant_after"]
    for key, raw in dormant.items():
        observed = row["dormant_before"][key]
        index, address = allocation_bindings[key]
        assert observed["allocation_index"] == index and observed["address_hex"] == address
        assert cas.get(observed["complete_bytes"]) == raw
        guards = (common.cases.pattern(GUARD, (index * 7 + 19) % 255),
                  common.cases.pattern(GUARD, (index * 11 + 53) % 255))
        assert tuple(cas.get(ref) for ref in observed["guards"]) == guards
    return actual


def read_report(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    result = json.loads(raw)
    assert path.read_bytes() == raw
    return result, identity(path)


def run(args):
    output = Path(args.output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="RUNNING", output=str(output), **scope(),
                  actual_subject_call_attempts=0, actual_subject_returns=0, qualified_subject_observations=0,
                  actual_hia_compiler_processes=None, actual_native_gate_calls=None,
                  source_inputs={}, python=identity(Path(sys.executable).resolve()), python_version=sys.version)
    write_json(output / "report.json", report)
    start = time.monotonic()
    library = None
    try:
        report["observer_binding"] = observer_binding()
        report["source_inputs"] = native.snapshot_sources(output)
        if args.build_report:
            built, build_receipt = read_report(args.build_report)
            native.verify(built)
            created = False
        else:
            built = native.build(output / "build", core_compiler=args.core_compiler,
                                 disjoint_compiler_dir=args.disjoint_compiler_dir, views_compiler_dir=args.views_compiler_dir)
            build_receipt = identity(output / "build/report.json")
            created = True
        report.update(build_report=build_receipt, build_created_in_this_invocation=created,
                      upstream_build_actual_hia_compiler_processes=built["actual_hia_compiler_processes"],
                      upstream_build_actual_native_gate_calls=built["actual_native_gate_calls"],
                      actual_hia_compiler_processes=built["actual_hia_compiler_processes"] if created else 0,
                      actual_native_gate_calls=built["actual_native_gate_calls"] if created else 0)
        write_json(output / "report.json", report)
        flow = CaseFlow()
        cas = common.CAS(output, create=True)
        retained = {}
        allocations = 0
        entries = collections.Counter()
        seen = set()
        library = FrozenLibrary(built)
        (output / "loaded-text.before.bin").write_bytes(C.string_at(library.base + library.section["address"], library.section["size"]))
        with (output / "observations.jsonl").open("x") as trace, (output / "invocations.jsonl").open("x") as journal:
            for sequence, case in enumerate(flow.rows, 1):
                assert case["name"] not in seen
                seen.add(case["name"])
                before, ids, updates = flow.before(case, sequence)
                dormant = {key: flow.actual[key] for key in case["dormant_root_ids"]}
                roots, allocations, observed_updates = allocate(before, ids, updates, retained, allocations, cas)
                allocation_bindings = {key: (root.index, hex(root.address)) for key, root in retained.items()}
                report["current_case"] = case["name"]
                row, actual, code, wanted = observe(case, sequence, roots, observed_updates, retained, cas, library, journal, report)
                trace.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n")
                trace.flush()
                assert row["return_u64_decimal"] == str(code) and actual == wanted
                assert compare(case, row, before, updates, dormant, allocation_bindings, cas) == actual
                flow.observed(ids, actual)
                for key in case["release_ids"]:
                    retained[key].check()
                    assert retained[key].bytes() == flow.actual[key]
                    del retained[key]
                flow.release(case)
                report["qualified_subject_observations"] += 1
                entries[case["entry"]] += 1
                write_json(output / "report.json", report)
        assert len(seen) == COUNT and dict(entries) == ENTRIES
        assert report["actual_subject_call_attempts"] == report["actual_subject_returns"] == report["qualified_subject_observations"] == COUNT
        assert not retained and not flow.actual
        library.reread()
        (output / "loaded-text.after.bin").write_bytes(C.string_at(library.base + library.section["address"], library.section["size"]))
        assert (output / "loaded-text.before.bin").read_bytes() == (output / "loaded-text.after.bin").read_bytes() == library.section["data"]
        report["sealed_library"] = copy.deepcopy(library.proof)
        library.close()
        report["loaded_text_rereads"] = library.reread_count
        report["sealed_library"].update(loaded_text_before=identity(output / "loaded-text.before.bin"),
                                          loaded_text_after=identity(output / "loaded-text.after.bin"))
        write_json(output / "sealed-library.json", report["sealed_library"])
        assert report["observer_binding"] == observer_binding()
        native.verify_sources(report)
        assert identity(build_receipt["path"]) == build_receipt
        native.verify(json.loads(Path(build_receipt["path"]).read_bytes()))
        assert identity(Path(sys.executable).resolve()) == report["python"]
        report.update(status="PASS", entries=dict(entries), unique_names=len(seen), allocation_count=allocations,
                      source_inputs_unchanged=True, complete_linked_and_loaded_text_equal=True,
                      full_buffer_observations=COUNT, actual_retained_prepare_validate_sequences=4,
                      actual_candidate_continuations=4, ordinary_phase_pair_checks=36,
                      actual_retained_input_rebuilds=4, dormant_complete_observations=4,
                      all_retained_roots_released=True, all_retained_root_canaries_unchanged=True,
                      count_scope="48 direct exports; imported calls are not dynamically counted; seven positive gates belong to the fresh build",
                      trace=identity(output / "observations.jsonl"), invocations=identity(output / "invocations.jsonl"))
    except BaseException as error:
        report.update(status="FAIL", error=repr(error), traceback=traceback.format_exc())
        raise
    finally:
        if library is not None and not library.closed:
            try:
                library.close()
            except BaseException as error:
                report.update(status="FAIL", library_cleanup_error=repr(error))
        report["elapsed_seconds"] = time.monotonic() - start
        report["output_files"] = native.output_files(output)
        write_json(output / "report.json", report)
    return report


def verify_saved(report):
    assert report["schema"] == SCHEMA and report["status"] == "PASS"
    for name, value in scope().items():
        assert report[name] == value, (name, report[name], value)
    assert report["observer_binding"] == observer_binding()
    native.verify_sources(report)
    native.verify_outputs(report)
    assert identity(Path(sys.executable).resolve()) == report["python"]
    assert report["python_version"] == sys.version
    output = Path(report["output"])
    built, build_receipt = read_report(report["build_report"]["path"])
    assert report["build_report"] == build_receipt
    native.verify(built)
    assert report["upstream_build_actual_hia_compiler_processes"] == built["actual_hia_compiler_processes"] == 47
    assert report["upstream_build_actual_native_gate_calls"] == built["actual_native_gate_calls"] == 7
    assert report["actual_hia_compiler_processes"] == (47 if report["build_created_in_this_invocation"] else 0)
    assert report["actual_native_gate_calls"] == (7 if report["build_created_in_this_invocation"] else 0)
    assert report["actual_subject_call_attempts"] == report["actual_subject_returns"] == report["qualified_subject_observations"] == COUNT
    assert report["entries"] == ENTRIES and report["unique_names"] == COUNT
    assert report["full_buffer_observations"] == COUNT
    assert report["actual_retained_prepare_validate_sequences"] == report["actual_candidate_continuations"] == 4
    assert report["actual_retained_input_rebuilds"] == report["dormant_complete_observations"] == 4
    assert report["all_retained_roots_released"] is True
    assert report["ordinary_phase_pair_checks"] == 36
    assert report["all_retained_root_canaries_unchanged"] is True
    assert report["source_inputs_unchanged"] is report["complete_linked_and_loaded_text_equal"] is True
    assert identity(report["trace"]["path"]) == report["trace"]
    assert identity(report["invocations"]["path"]) == report["invocations"]
    rows = [json.loads(line) for line in (output / "observations.jsonl").read_text().splitlines()]
    journal = [json.loads(line) for line in (output / "invocations.jsonl").read_text().splitlines()]
    assert len(rows) == COUNT and len(journal) == 2 * COUNT
    flow = CaseFlow()
    cas = common.CAS(output)
    retained = {}
    allocation_indices = set()
    seen = set()
    all_cas = set()
    for sequence, (case, row) in enumerate(zip(flow.rows, rows, strict=True), 1):
        assert row["sequence"] == sequence
        assert row["name"] not in seen
        seen.add(row["name"])
        before, ids, updates = flow.before(case, sequence)
        dormant = {key: flow.actual[key] for key in case["dormant_root_ids"]}
        for key, index, address in zip(ids, row["allocation_indices"], row["addresses_hex"], strict=True):
            if key in retained:
                assert retained[key] == (index, address), (case["name"], key, "retained allocation")
            else:
                assert index not in allocation_indices
                assert index == len(allocation_indices) + 1
                allocation_indices.add(index)
                retained[key] = (index, address)
        actual = compare(case, row, before, updates, dormant, retained, cas)
        flow.observed(ids, actual)
        expected_enter = dict(event="ENTER", sequence=sequence, name=case["name"], entry=case["entry"],
                              addresses_hex=row["addresses_hex"], lengths_decimal=row["lengths_decimal"])
        expected_return = dict(event="RETURN", sequence=sequence, name=case["name"], entry=case["entry"],
                               return_u64_decimal=row["return_u64_decimal"])
        assert journal[2 * (sequence - 1):2 * sequence] == [expected_enter, expected_return]
        for key in ("before", "after"):
            all_cas.update(ref["path"] for ref in row[key])
        for key in ("guards_before", "guards_after"):
            all_cas.update(ref["path"] for pair in row[key] for ref in pair)
        for update in row["host_input_updates"]:
            all_cas.update(update[key]["path"] for key in ("before", "after", "actual_proposal"))
            all_cas.update(ref["path"] for ref in update["guards"])
        for key in ("dormant_before", "dormant_after"):
            for observed in row[key].values():
                all_cas.add(observed["complete_bytes"]["path"])
                all_cas.update(ref["path"] for ref in observed["guards"])
        for key in case["release_ids"]:
            assert key in retained and key in flow.actual
            del retained[key]
        flow.release(case)
    assert not retained and not flow.actual
    assert report["allocation_count"] == len(allocation_indices)
    assert all_cas == {str(path.relative_to(output)) for path in (output / "cas").iterdir()}
    library = report["sealed_library"]
    assert json.loads((output / "sealed-library.json").read_bytes()) == library
    assert library["schema"] == "heptakernel.directory-workspace327-retirement-sealed-library.v1"
    assert library["file"] == built["shared_library"] and library["linux_memfd_seals"] == 15
    assert library["full_sealed_file_sha256"] == built["shared_library"]["sha256"]
    assert library["descriptor_retained_for_complete_campaign"] is True and library["deliberate_mutation_attempts"] == 0
    assert library["linked_text_binding"] == built["native_text_binding"]
    parsed = native.elf(Path(built["shared_library"]["path"]).read_bytes())
    section = parsed["sections"][".text"]
    assert library["loaded_text_bytes"] == section["size"] and library["loaded_text_sha256"] == sha(section["data"])
    assert library["function_addresses"] == {
        entry: hex(int(library["load_base_hex"], 16) + parsed["symbols"][name]["value"])
        for entry, name in EXPORTS.items()}
    assert report["loaded_text_rereads"] == 2 * COUNT + 3
    for key in ("loaded_text_before", "loaded_text_after"):
        assert identity(library[key]["path"]) == library[key]
        assert Path(library[key]["path"]).read_bytes() == section["data"]
    return dict(status="PASS", complete_observations=COUNT, entries=ENTRIES,
                retained_sequences=4, actual_candidate_continuations=4, source_inputs=len(report["source_inputs"]),
                complete_graph_exports=built["stack"]["complete_export_count"],
                required_stack_bytes=built["stack"]["required_stack_bytes"],
                actual_new_compilations=0, actual_new_gate_calls=0, actual_subject_entry_calls=0,
                subject_library_loaded=False, complete_original_buffers_recomputed=True)


def save_verification(args):
    output = Path(args.output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    result = dict(schema=SAVED_SCHEMA, status="FAIL", output=str(output), **scope(),
                  actual_hia_compiler_processes=0, actual_native_gate_calls=0,
                  actual_subject_call_attempts=0, actual_subject_returns=0, subject_library_loaded=False)
    try:
        report, receipt = read_report(args.verify_only)
        result["source_report"] = receipt
        result["verification"] = verify_saved(report)
        assert identity(receipt["path"]) == receipt
        result["status"] = "PASS"
    except BaseException as error:
        result.update(error=repr(error), traceback=traceback.format_exc())
        raise
    finally:
        write_json(output / "report.json", result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--core-compiler", type=Path)
    parser.add_argument("--disjoint-compiler-dir", type=Path)
    parser.add_argument("--views-compiler-dir", type=Path)
    parser.add_argument("--build-report", type=Path)
    parser.add_argument("--verify-only", type=Path)
    args = parser.parse_args()
    if args.verify_only:
        if args.build_report or any((args.core_compiler, args.disjoint_compiler_dir, args.views_compiler_dir)):
            parser.error("Saved verification does not take build or compiler inputs")
        result = save_verification(args)
    else:
        if not args.build_report and not all((args.core_compiler, args.disjoint_compiler_dir, args.views_compiler_dir)):
            parser.error("Fresh qualification requires a build report or all three qualified compiler paths")
        result = run(args)
    print(json.dumps(dict(status=result["status"], report=str(args.output / "report.json"),
                         actual_compilations=result["actual_hia_compiler_processes"],
                         actual_gate_calls=result["actual_native_gate_calls"],
                         actual_subject_returns=result["actual_subject_returns"]), sort_keys=True))


if __name__ == "__main__":
    main()
