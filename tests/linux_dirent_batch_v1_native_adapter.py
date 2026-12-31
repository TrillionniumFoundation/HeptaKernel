# SPDX-License-Identifier: GPL-2.0-only
"""Three-owner legacy-dirent transport; exact saved observations, no target at import."""
from __future__ import annotations
import copy
import ctypes as C
import json
import mmap
from pathlib import Path
import sys
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import linux_dirent_batch_v1_cases as catalog
import linux_dirent_batch_v1_native_cases as controls
import linux_ucs2_v1_native_support as transport
import linux_ucs2_v1_replay_audit as audit
U64 = (1 << 64) - 1
ROLES = ("snapshot", "request", "output")
PARAMETERS = ["readonly-void-pointer", "unsigned-u64", "mutable-void-pointer",
              "unsigned-u64", "mutable-void-pointer", "unsigned-u64"]

def require(condition, message):
    if not condition:
        raise ValueError(message)

def same(a, b):
    return json.dumps(a, sort_keys=True, separators=(",", ":"), allow_nan=False) == json.dumps(
        b, sort_keys=True, separators=(",", ":"), allow_nan=False)

def word(value):
    require(type(value) is int and 0 <= value <= U64, "exact unsigned64 required")
    return value

def raw_bytes(value):
    require(type(value) is str, "hex text required")
    result = bytes.fromhex(value)
    require(result.hex() == value, "canonical lowercase hex required")
    return result

def signature():
    return {"entry": catalog.ENTRY, "parameters": PARAMETERS.copy(), "result": "unsigned-u64"}

def ctypes_signature():
    return [C.c_void_p, C.c_uint64] * 3, C.c_uint64

def hia_exports():
    return {catalog.ENTRY: {"parameters": [6, 7, 7], "effects": 14}}

def verify_function(function):
    parameters, result = ctypes_signature()
    require(type(function.argtypes) is list and function.argtypes == parameters and
            function.restype is result, "actual six-word ctypes declaration differs")

def typed_return(value):
    return word(value)

def argument_words(case, addresses, *, raw=False):
    require(raw is False and case["entry"] == catalog.ENTRY, "resident-view transport required")
    require(type(addresses) is dict and set(addresses) == {0, 1, 2} and
            all(type(key) is int for key in addresses), "three actual owner addresses required")
    require(type(case["views"]) is list and len(case["views"]) == 3, "three views required")
    result = []
    for index, view in enumerate(case["views"]):
        require(type(view["root"]) is int and view["root"] == index, "fixed independent owner order")
        base, offset, length = word(addresses[index]), word(view["offset"]), word(view["length"])
        require(base > 0 and offset <= U64 - base, "view address overflow")
        result += [base + offset, length]
    require(same(case["lengths"], result[1::2]), "declared and physical view lengths differ")
    return result

def updated_roots(roots, updates, *, request_offset):
    require(type(roots) is list and len(roots) == 3 and type(updates) is list and len(updates) <= 1,
            "complete three-owner state and at most one capacity update required")
    capacity_offset = word(request_offset) + 24
    values = [bytearray(raw_bytes(value)) for value in roots]
    for change in updates:
        require(type(change) is dict and set(change) == {"root", "offset", "data_hex"},
                "explicit caller assignment shape")
        role, offset = word(change["root"]), word(change["offset"])
        data = raw_bytes(change["data_hex"])
        require(role == 1 and offset == capacity_offset and len(data) == 8 and
                offset <= len(values[role]) and len(data) <= len(values[role]) - offset,
                "only the captured request capacity word accepts caller assignment")
        values[role][offset:offset + len(data)] = data
    return [value.hex() for value in values]

def plan(source, *, protected=False):
    require(type(protected) is bool, "exact protected flag")
    if protected:
        for row in controls.protected_cases():
            yield {"group": "protected", "variant": "correct", "case": row}
        return
    for row in catalog.cases():
        yield {"group": "ordinary", "variant": "correct", "case": row}
    for session in catalog.persistent_cases():
        for step, row in enumerate(session["steps"]):
            yield {"group": "retained", "variant": "correct", "case": row,
                   "session": session["id"], "step": step, "steps": len(session["steps"])}
    for name, _, row in controls.variants(source):
        yield {"group": "incorrect", "variant": name, "case": row}

def outcomes(spec, before_roots=None):
    case = spec["case"]
    require(spec["group"] in ("ordinary", "retained", "incorrect", "protected"),
            "unsupported observation group")
    if before_roots is not None:
        require(same(before_roots, case["roots_hex"]), "actual before-owner differs from the fixed hand fixture")
    correct = catalog.model(case, before_roots_hex=before_roots)
    require(type(case["expected_return_u64"]) is int and correct["return_u64"] == case["expected_return_u64"] and
            same(correct["roots_after_hex"], case["expected_roots_after_hex"]),
            "independent hand expectations and model disagree")
    wanted = correct if spec["variant"] == "correct" else controls.incorrect_outcome(spec["variant"], case)
    if spec["variant"] != "correct":
        require(not same((correct["return_u64"], correct["roots_after_hex"]),
                         (wanted["return_u64"], wanted["roots_after_hex"])),
                "wrong implementation lacks a distinguishing witness")
    return correct, wanted

class Buffers:
    def __init__(self, spec, index, *, protected=False):
        audit.deny_subject_execution("legacy-dirent-owner-allocation")
        self.spec, self.index = copy.deepcopy(spec), word(index)
        require(type(protected) is bool, "exact protected flag")
        require(spec["group"] in ("ordinary", "retained", "incorrect", "protected"),
                "resident-owner observation group required")
        self.protected, self.raw = protected, False
        self.roots, self.denied, self.permission_events = {}, [], []
        values = spec["case"]["roots_hex"]
        require(type(values) is list and len(values) == 3, "three full roots required")
        try:
            for role, value in enumerate(values):
                data = raw_bytes(value)
                self.roots[role] = transport.Allocation(
                    data, self.index, role, protected=protected, readonly=role == 0)
            self.arguments()
        except BaseException as error:
            try:
                self.close()
            except BaseException as cleanup:
                error.add_note("allocation cleanup: " + repr(cleanup))
            raise

    def logical_roots(self):
        require(not self.denied, "cannot observe a PROT_NONE payload")
        return [self.roots[role].body().hex() for role in range(3)] if not self.raw else []

    def arguments(self):
        for role, view in enumerate(self.spec["case"]["views"]):
            offset, length = word(view["offset"]), word(view["length"])
            require(view["root"] == role and offset <= self.roots[role].length and
                    length <= self.roots[role].length - offset, "view leaves actual owner")
        return argument_words(self.spec["case"],
                              {role: owned.address for role, owned in self.roots.items()})

    def memory(self):
        require(not self.denied, "snapshots only while owners are accessible")
        return {"allocation_index": self.index, "protected": self.protected, "raw": self.raw,
                "roots": [{"role": role, "description": owned.description(),
                           "complete_hex": owned.complete().hex()}
                          for role, owned in self.roots.items()],
                "views": [] if self.raw else [
                    {**copy.deepcopy(view), "address": self.roots[role].address + view["offset"]}
                    for role, view in enumerate(self.spec["case"]["views"])]}

    def _permission(self, role, mask, phase):
        owned = self.roots[role]
        require(self.protected and owned.guard is not None, "protected mapping required")
        guard = owned.guard
        result = guard.system.mprotect(guard.accessible_base, guard.accessible_size, mask)
        row = {"index": len(self.permission_events), "phase": phase, "root": role,
               "address": guard.accessible_base, "bytes": guard.accessible_size,
               "protection": mask, "return": result}
        self.permission_events.append(row)
        require(type(result) is int and result == 0, "actual mprotect failed")

    def deny_expected_payloads(self):
        require(not self.denied, "nested denial")
        declared = self.spec["case"].get("protection_contract")
        if not self.protected:
            require(declared is None, "protected spec in ordinary worker")
            return
        require(type(declared) is dict, "explicit protected-case contract required")
        roles = declared["views_with_inaccessible_payload"]
        require(type(roles) is list and all(type(role) is int and role in range(3) for role in roles) and
                roles == sorted(set(roles)), "exact distinct no-access owner roles required")
        # expected_no_payload_read_views describes the model, not mapping permissions.
        # In particular, output may be written without being read.
        for role in roles:
            self._permission(role, 0, "deny")
            self.denied.append(role)

    def restore_payloads(self):
        errors = []
        for role in reversed(self.denied.copy()):
            try:
                mask = mmap.PROT_READ if role == 0 else mmap.PROT_READ | mmap.PROT_WRITE
                self._permission(role, mask, "restore")
                self.denied.remove(role)
            except BaseException as error:
                errors.append(error)
        if errors:
            for error in errors[1:]:
                errors[0].add_note("additional restore error: " + repr(error))
            raise errors[0]

    def apply_updates(self, spec):
        audit.deny_subject_execution("legacy-dirent-caller-update")
        require(not self.raw and not self.protected and not self.denied,
                "only ordinary retained allocations accept caller updates")
        require(self.spec["group"] == spec["group"] == "retained" and
                self.spec["session"] == spec["session"] and
                word(spec["step"]) == word(self.spec["step"]) + 1 and
                same(self.spec["case"]["views"], spec["case"]["views"]),
                "retained session, step or views changed")
        actual = self.logical_roots()
        updates = spec["case"]["caller_updates"]
        values = updated_roots(actual, updates, request_offset=spec["case"]["views"][1]["offset"])
        for change in updates:
            data = raw_bytes(change["data_hex"])
            owned = self.roots[change["root"]]
            C.memmove(owned.address + change["offset"], data, len(data))
        require(same(self.logical_roots(), values), "actual capacity assignment readback differs")
        self.spec = copy.deepcopy(spec)
        self.permission_events = []

    def close(self):
        errors = []
        try:
            self.restore_payloads()
        except BaseException as error:
            errors.append(error)
        for role, owned in list(self.roots.items()):
            try:
                owned.close()
            except BaseException as error:
                errors.append(error)
            finally:
                del self.roots[role]
        self.denied = []
        if errors:
            for error in errors[1:]:
                errors[0].add_note("additional cleanup error: " + repr(error))
            raise errors[0]

def verify_memory(memory, case, logical_roots, allocation_index, *, protected, raw):
    require(type(memory) is dict and set(memory) ==
            {"allocation_index", "protected", "raw", "roots", "views"}, "memory shape")
    require(word(memory["allocation_index"]) == allocation_index and
            memory["protected"] is protected and memory["raw"] is raw, "memory scope")
    require(raw is False, "raw pointers are outside this resident-owner protocol")
    require(len(memory["roots"]) == len(memory["views"]) == len(logical_roots) == 3,
            "three complete physical owners")
    addresses, spans = {}, []
    desc_keys = {"base", "body_address", "offset", "length", "bytes", "protected",
                 "readonly_mapping", "exact_root_end_prot_none"}
    for role, row in enumerate(memory["roots"]):
        require(type(row) is dict and set(row) == {"role", "description", "complete_hex"} and
                word(row["role"]) == role, "owner order or shape changed")
        d = row["description"]
        require(type(d) is dict and set(d) == desc_keys, "description shape")
        for key in ("base", "body_address", "offset", "length", "bytes"):
            word(d[key])
        base, start, length, size = d["base"], d["offset"], d["length"], d["bytes"]
        require(0 < base < base + size <= U64 and 64 <= start <= start + length <= size and
                d["body_address"] == base + start, "actual owner extent")
        whole = raw_bytes(row["complete_hex"])
        logical = raw_bytes(logical_roots[role])
        require(len(whole) == size and len(logical) == length and
                whole[start:start + length] == logical, "incomplete or incorrect owner bytes")
        require(d["protected"] is protected and d["exact_root_end_prot_none"] is protected and
                d["readonly_mapping"] is (protected and role == 0), "physical mapping flags")
        if protected:
            expected_size = ((length + 64 + 4095) // 4096) * 4096
            require(size == expected_size and start == size - length and base % 4096 == 0,
                    "whole guarded owner geometry changed")
            require(whole[:start] == bytes([0x91 + role]) * start,
                    "complete protected prefix changed")
            span = (base - 4096, base + size + 4096)
            require(span[0] > 0 and span[1] <= U64, "guard-page span overflow")
        else:
            require(start == 64 + (allocation_index * 3 + role * 5) % 16 and
                    size == start + length + 64, "ordinary complete canary geometry changed")
            require(whole[:start] == bytes([0x91 + role]) * start and
                    whole[start + length:] == bytes([0xB1 + role]) * 64,
                    "ordinary enclosing canary changed")
            span = (base, base + size)
        require(all(span[1] <= other[0] or other[1] <= span[0] for other in spans),
                "physical owners or guard pages overlap")
        spans.append(span)
        addresses[role] = d["body_address"]
    for role, view in enumerate(memory["views"]):
        expected = case["views"][role]
        require(type(view) is dict and set(view) == {"root", "offset", "length", "address"} and
                same({key: view[key] for key in expected}, expected), "view metadata changed")
        for key in ("root", "offset", "length", "address"):
            word(view[key])
        length = memory["roots"][role]["description"]["length"]
        require(view["root"] == role and view["offset"] <= length and
                view["length"] <= length - view["offset"] and
                view["address"] == addresses[role] + view["offset"], "view leaves owner")
    return addresses

def verify_permissions(events, spec, memory, *, protected):
    require(type(events) is list, "permission event list required")
    expected = []
    declared = spec["case"].get("protection_contract")
    if protected:
        require(type(declared) is dict, "explicit protected-case contract required")
        roles = declared["views_with_inaccessible_payload"]
        require(type(roles) is list and all(type(role) is int and role in range(3) for role in roles) and
                roles == sorted(set(roles)), "exact distinct no-access owner roles required")
        for phase, selected in (("deny", roles), ("restore", list(reversed(roles)))):
            for role in selected:
                d = memory["roots"][role]["description"]
                expected.append({"index": len(expected), "phase": phase, "root": role,
                                 "address": d["base"], "bytes": d["bytes"],
                                 "protection": 0 if phase == "deny" else (1 if role == 0 else 3),
                                 "return": 0})
    else:
        require(declared is None, "protected spec in ordinary worker")
    require(same(events, expected), "actual mprotect scope/order/return differs")

def logical_roots(memory):
    if memory["raw"]:
        return []
    result = []
    for row in memory["roots"]:
        d = row["description"]
        raw = raw_bytes(row["complete_hex"])
        result.append(raw[d["offset"]:d["offset"] + d["length"]].hex())
    return result

def memory_identity(memory):
    return {key: copy.deepcopy(value) for key, value in memory.items() if key != "roots"} | {
        "roots": [{"role": row["role"], "description": copy.deepcopy(row["description"])}
                  for row in memory["roots"]]}

def verify_row(row, spec, index, binding, *, protected=False,
               allocation_index=None, before_roots=None):
    require(type(row) is dict and set(row) ==
            {"index", "spec", "hia", "permission_events", "comparison", "original_c"},
            "saved observation shape")
    require(word(row["index"]) == index and same(row["spec"], spec), "saved plan/index differs")
    require(row["comparison"] == "independent-hand-vectors-and-model" and
            row["original_c"] is None, "no original-C observation may be fabricated")
    require(spec["group"] in ("ordinary", "retained", "incorrect", "protected"),
            "unsupported observation group")
    raw = False
    expected_before = [] if raw else (spec["case"]["roots_hex"] if before_roots is None else before_roots)
    correct, wanted = outcomes(spec, None if raw else expected_before)
    expected_after = [] if raw else wanted["roots_after_hex"]
    observation = row["hia"]
    require(type(observation) is dict and set(observation) ==
            {"called", "entry", "signature", "argv", "before", "after", "value",
             "library_before", "library_after"}, "HIA observation shape")
    require(observation["called"] is True and observation["entry"] == catalog.ENTRY and
            same(observation["signature"], signature()), "entry or actual ABI declaration changed")
    allocation = index if allocation_index is None else word(allocation_index)
    addresses = verify_memory(observation["before"], spec["case"], expected_before,
                              allocation, protected=protected, raw=raw)
    verify_memory(observation["after"], spec["case"], expected_after,
                  allocation, protected=protected, raw=raw)
    require(same(memory_identity(observation["before"]), memory_identity(observation["after"])),
            "native call replaced or moved captured owners")
    require(same(observation["argv"], argument_words(spec["case"], addresses, raw=raw)),
            "saved physical six-word arguments differ")
    typed_return(observation["value"])
    require(type(wanted["return_u64"]) is int and observation["value"] == wanted["return_u64"],
            "complete u64 return differs")
    require(same(observation["library_before"], binding) and
            same(observation["library_after"], binding), "sealed/loaded text binding differs")
    verify_permissions(row["permission_events"], spec, observation["before"], protected=protected)
    matches_correct = observation["value"] == correct["return_u64"]
    if not raw:
        matches_correct = matches_correct and same(expected_after, correct["roots_after_hex"])
    require(matches_correct is (spec["variant"] == "correct"),
            "correct or incorrect implementation discrimination differs")
    return {"group": spec["group"], "variant": spec["variant"], "hia_calls": 1,
            "original_c_calls": 0, "correct_semantics_matched": matches_correct,
            "logical_after_roots_hex": expected_after,
            "permission_calls": len(row["permission_events"]),
            "full_return_u64": observation["value"]}

def verify_retained_transition(previous, row):
    require(previous["spec"]["group"] == row["spec"]["group"] == "retained",
            "retained transition outside history")
    require(previous["spec"]["session"] == row["spec"]["session"] and
            word(row["spec"]["step"]) == word(previous["spec"]["step"]) + 1 and
            row["spec"]["steps"] == previous["spec"]["steps"], "retained step identity")
    old, new = previous["hia"]["after"], row["hia"]["before"]
    require(same(memory_identity(old), memory_identity(new)), "retained owner identities changed")
    expected = updated_roots(logical_roots(old), row["spec"]["case"]["caller_updates"],
                             request_offset=row["spec"]["case"]["views"][1]["offset"])
    require(same(logical_roots(new), expected), "retained actual bytes were overwritten by a fixture/model")
    require(same(previous["hia"]["library_after"], row["hia"]["library_before"]),
            "retained library identity changed")
    return {"transition": True, "caller_assignments": len(row["spec"]["case"]["caller_updates"])}

