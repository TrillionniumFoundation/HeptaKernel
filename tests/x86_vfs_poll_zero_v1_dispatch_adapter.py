# SPDX-License-Identifier: GPL-2.0-only
"""Complete-owner observations for the existing 23-object VFS dispatcher.

All three public views are mutable; normalization may write the request.
Expected bytes are independent literal fixtures, never leaf/model results.
"""
from __future__ import annotations
import copy
import ctypes as C
import json
from pathlib import Path
import sys
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import x86_vfs_poll_zero_v1_dispatch_cases as cases
import linux_ucs2_v1_native_support as transport
import linux_ucs2_v1_replay_audit as audit
U64 = (1 << 64) - 1
ROLES = ("request", "arena", "state")
PARAMETERS = ["mutable-void-pointer", "unsigned-size_t64"] * 3

def require(condition, message):
    if not condition:
        raise ValueError(message)

def same(left, right):
    return json.dumps(left, sort_keys=True, separators=(",", ":"), allow_nan=False) == json.dumps(
        right, sort_keys=True, separators=(",", ":"), allow_nan=False)

def word(value):
    require(type(value) is int and 0 <= value <= U64, "exact unsigned64 required")
    return value

def raw_bytes(value):
    require(type(value) is str, "canonical owner hex required")
    result = bytes.fromhex(value)
    require(result.hex() == value, "owner hex is not canonical lowercase")
    return result

def signature():
    return {"entry": cases.ENTRY, "parameters": PARAMETERS.copy(), "result": "unsigned-u64"}

def ctypes_signature():
    require(C.sizeof(C.c_size_t) == 8 and C.sizeof(C.c_void_p) == 8,
            "existing dispatcher requires LP64 pointers and size_t")
    return [C.c_void_p, C.c_size_t] * 3, C.c_uint64

def hia_exports():
    return {cases.ENTRY: {"parameters": [7, 7, 7], "effects": 14}}

def verify_function(function):
    parameters, result = ctypes_signature()
    require(type(function.argtypes) is list and function.argtypes == parameters and
            function.restype is result, "actual dispatcher ctypes declaration differs")

def typed_return(value):
    return word(value)

def validate_case(case):
    require(type(case) is dict and set(case) == {
        "id", "label", "entry", "category", "lengths", "roots_hex",
        "expected_return_u64", "expected_roots_after_hex"}, "literal fixture shape")
    word(case["id"])
    require(type(case["label"]) is str and type(case["category"]) is str and
            case["entry"] == cases.ENTRY, "literal fixture identity")
    require(type(case["lengths"]) is list and type(case["roots_hex"]) is list and
            type(case["expected_roots_after_hex"]) is list and
            len(case["lengths"]) == len(case["roots_hex"]) ==
            len(case["expected_roots_after_hex"]) == 3, "three complete literal owners")
    for length, before, after in zip(case["lengths"], case["roots_hex"],
                                     case["expected_roots_after_hex"]):
        word(length)
        require(len(raw_bytes(before)) == len(raw_bytes(after)) == length,
                "literal before/after owner lengths differ")
    word(case["expected_return_u64"])
    return case

def plan(*, original_control=False):
    require(type(original_control) is bool, "exact original-control flag")
    rows = cases.cases()
    require(len(rows) == 85 and [row["id"] for row in rows] == list(range(85)),
            "exact 85-candidate-call inventory")
    require(len({row["label"] for row in rows}) == 85, "duplicate candidate fixture")
    for row in rows:
        validate_case(row)
        yield {"group": "candidate", "variant": "candidate", "case": row}
    if original_control:
        row = validate_case(cases.original_control_case())
        require(row["id"] == 85 and row["category"] == "original-router-control",
                "one separately identified original router control")
        yield {"group": "original-router-control", "variant": "original", "case": row}

def argument_words(case, addresses):
    validate_case(case)
    require(type(addresses) is dict and set(addresses) == {0, 1, 2} and
            all(type(key) is int for key in addresses), "three real root pointers")
    result = []
    for role, length in enumerate(case["lengths"]):
        address = word(addresses[role])
        require(address > 0 and length <= U64 - address, "root pointer extent overflow")
        result.extend((address, length))
    return result

class Buffers:
    def __init__(self, spec, index):
        audit.deny_subject_execution("poll-zero-dispatcher-owner-allocation")
        self.spec, self.index = copy.deepcopy(spec), word(index)
        self.roots = {}
        validate_case(spec["case"])
        try:
            for role, value in enumerate(spec["case"]["roots_hex"]):
                self.roots[role] = transport.Allocation(
                    raw_bytes(value), self.index, role, protected=False, readonly=False)
            self.arguments()
        except BaseException as error:
            try:
                self.close()
            except BaseException as cleanup:
                error.add_note("owner cleanup: " + repr(cleanup))
            raise

    def arguments(self):
        require(set(self.roots) == {0, 1, 2}, "missing dispatcher owner")
        return argument_words(self.spec["case"],
                              {role: owner.address for role, owner in self.roots.items()})

    def memory(self):
        return {"allocation_index": self.index, "protected": False, "raw": False,
                "roots": [{"role": role, "description": owner.description(),
                           "complete_hex": owner.complete().hex()}
                          for role, owner in self.roots.items()],
                "views": [{"root": role, "offset": 0, "length": owner.length,
                           "address": owner.address}
                          for role, owner in self.roots.items()]}

    def close(self):
        errors = []
        for role, owner in list(self.roots.items()):
            try:
                owner.close()
            except BaseException as error:
                errors.append(error)
            finally:
                del self.roots[role]
        if errors:
            for error in errors[1:]:
                errors[0].add_note("additional cleanup: " + repr(error))
            raise errors[0]

def verify_memory(memory, case, logical, index):
    require(type(memory) is dict and set(memory) ==
            {"allocation_index", "protected", "raw", "roots", "views"}, "memory shape")
    require(word(memory["allocation_index"]) == index and
            memory["protected"] is False and memory["raw"] is False,
            "ordinary allocated dispatcher scope required")
    require(type(memory["roots"]) is list and type(memory["views"]) is list and
            len(memory["roots"]) == len(memory["views"]) == len(logical) == 3,
            "three complete owners and views required")
    addresses, spans = {}, []
    desc_keys = {"base", "body_address", "offset", "length", "bytes", "protected",
                 "readonly_mapping", "exact_root_end_prot_none"}
    for role, record in enumerate(memory["roots"]):
        require(type(record) is dict and set(record) ==
                {"role", "description", "complete_hex"} and
                word(record["role"]) == role, "owner order/shape")
        d = record["description"]
        require(type(d) is dict and set(d) == desc_keys, "owner description shape")
        for key in ("base", "body_address", "offset", "length", "bytes"):
            word(d[key])
        base, offset, length, size = d["base"], d["offset"], d["length"], d["bytes"]
        require(0 < base < base + size <= U64 and length == case["lengths"][role],
                "actual owner length or address overflow")
        require(offset == 64 + (index * 3 + role * 5) % 16 and
                size == offset + length + 64 and d["body_address"] == base + offset,
                "ordinary canary/view geometry changed")
        require(d["protected"] is False and d["readonly_mapping"] is False and
                d["exact_root_end_prot_none"] is False, "no physical guard/readonly claim")
        whole, expected = raw_bytes(record["complete_hex"]), raw_bytes(logical[role])
        require(len(whole) == size and len(expected) == length and
                whole[offset:offset + length] == expected, "full owner bytes differ")
        require(whole[:offset] == bytes([0x91 + role]) * offset and
                whole[offset + length:] == bytes([0xB1 + role]) * 64,
                "entire enclosing canary changed")
        span = (base, base + size)
        require(all(span[1] <= prior[0] or prior[1] <= span[0] for prior in spans),
                "physical owners overlap")
        spans.append(span)
        addresses[role] = d["body_address"]
        view = memory["views"][role]
        expected_view = {"root": role, "offset": 0, "length": length,
                         "address": d["body_address"]}
        require(type(view) is dict and same(view, expected_view), "whole-root view differs")
    return addresses

def memory_identity(memory):
    return {key: copy.deepcopy(value) for key, value in memory.items() if key != "roots"} | {
        "roots": [{"role": row["role"], "description": copy.deepcopy(row["description"])}
                  for row in memory["roots"]]}

def verify_row(row, spec, index, binding):
    validate_case(spec["case"])
    require(type(row) is dict and set(row) ==
            {"index", "spec", "hia", "comparison", "original_c"}, "saved row shape")
    require(word(row["index"]) == index and same(row["spec"], spec), "saved plan/index")
    require(row["comparison"] == "independent-literal-dispatcher-fixtures" and
            row["original_c"] is None, "no fabricated model/C observation")
    observation = row["hia"]
    require(type(observation) is dict and set(observation) ==
            {"called", "entry", "signature", "argv", "before", "after", "value",
             "library_before", "library_after"}, "actual HIA observation shape")
    require(observation["called"] is True and observation["entry"] == cases.ENTRY and
            same(observation["signature"], signature()), "entry/ABI/call differs")
    case = spec["case"]
    addresses = verify_memory(observation["before"], case, case["roots_hex"], index)
    verify_memory(observation["after"], case, case["expected_roots_after_hex"], index)
    require(same(memory_identity(observation["before"]),
                 memory_identity(observation["after"])), "call moved/replaced owners")
    require(same(observation["argv"], argument_words(case, addresses)),
            "actual six physical arguments differ")
    typed_return(observation["value"])
    require(observation["value"] == case["expected_return_u64"], "full u64 result differs")
    require(same(observation["library_before"], binding) and
            same(observation["library_after"], binding), "sealed loaded text binding differs")
    return {"group": spec["group"], "category": case["category"],
            "variant": spec["variant"], "hia_calls": 1, "original_c_calls": 0,
            "complete_owners_observed": 3, "full_return_u64": observation["value"]}

