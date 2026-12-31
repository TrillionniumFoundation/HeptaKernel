# SPDX-License-Identifier: GPL-2.0-or-later
"""Native itimerspec64 validity transport and saved records; no target at import."""
from __future__ import annotations
import copy
import ctypes as C
import json
from pathlib import Path
import sys
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import linux_itimerspec64_valid_v1_cases as catalog
import linux_itimerspec64_valid_v1_reference as original
import linux_ucs2_v1_native_support as transport
import linux_ucs2_v1_replay_audit as audit
MASK = (1 << 64) - 1
C_NAMES = {"valid": "oracle_itimerspec64_valid"}

def require(condition, message):
    if not condition:
        raise ValueError(message)

def same(left, right):
    return json.dumps(left, sort_keys=True, separators=(",", ":"), allow_nan=False) == json.dumps(
        right, sort_keys=True, separators=(",", ":"), allow_nan=False)

def word(value):
    require(type(value) is int and 0 <= value <= MASK, "Exact unsigned64 word required")
    return value

def operation(case):
    require(type(case) is dict and case.get("entry") == catalog.ENTRY, "Unknown fixture entry")
    return "valid"

def signature(side, operation="valid"):
    require(side in ("hia", "original_c") and operation == "valid", "Unknown side or operation")
    if side == "original_c":
        name = C_NAMES[operation]
        return {"entry": name, **original.c_signatures()[name]}
    return {"entry": catalog.EXPORTS[operation],
        "parameters": ["void-pointer", "unsigned-size_t64"], "result": "unsigned-u64"}

def ctypes_signature(side, operation="valid"):
    declared = signature(side, operation)
    mapping = {"void-pointer": C.c_void_p, "readonly-itimerspec64-pointer": C.c_void_p,
        "unsigned-size_t64": C.c_uint64, "unsigned-u64": C.c_uint64, "bool": C.c_bool}
    return [mapping[name] for name in declared["parameters"]], mapping[declared["result"]]

def hia_exports():
    return {catalog.EXPORTS["valid"]: {"parameters": [6]}}

def c_exports():
    return {C_NAMES["valid"]: ctypes_signature("original_c")}

def verify_function(function, side, operation="valid"):
    parameters, result = ctypes_signature(side, operation)
    require(type(function.argtypes) is list and function.argtypes == parameters and
            function.restype is result, "Actual ctypes declaration differs")

def typed_return(side, operation, value):
    declared = signature(side, operation)
    if declared["result"] == "bool":
        require(type(value) is bool, "Actual original-C bool must remain a genuine bool")
    else:
        word(value)
    return value

def argument_words(side, case, addresses, *, raw=False, called=True):
    signature(side, operation(case))
    require(type(raw) is bool and type(called) is bool, "Exact transport booleans required")
    if side == "original_c" and not called:
        require(not raw, "Raw cases have no original-C observation")
        return None
    if raw:
        require(side == "hia", "Raw original-C pointer calls are forbidden")
        catalog.raw_result(case)
        return [0, word(case["lengths"][0])]
    require(type(addresses) is dict and set(addresses) == {0} and
            all(type(key) is int for key in addresses) and len(case["views"]) == 1,
            "One actual root address and one captured view required")
    view = case["views"][0]
    require(type(view["root"]) is int and view["root"] == 0, "Wrong physical readonly owner")
    base, displacement = word(addresses[0]), word(view["offset"])
    require(base > 0 and displacement <= MASK - base, "Pointer addition is not captured")
    pointer, length = base + displacement, word(view["length"])
    if side == "original_c":
        require(length == 32 and pointer % 8 == 0, "Original-C needs a complete aligned struct")
        return [pointer]
    return [pointer, length]

def updated_roots(roots_hex, updates):
    require(type(roots_hex) is list and len(roots_hex) == 1 and type(roots_hex[0]) is str,
            "One complete retained owner required")
    owner = bytearray.fromhex(roots_hex[0])
    require(owner.hex() == roots_hex[0] and type(updates) is list, "Canonical owner and update list required")
    for change in updates:
        require(type(change) is dict and set(change) == {"root", "offset", "data_hex"} and
                type(change["root"]) is int and change["root"] == 0 and
                type(change["data_hex"]) is str, "Wrong explicit caller assignment")
        offset = word(change["offset"])
        raw = bytes.fromhex(change["data_hex"])
        require(raw.hex() == change["data_hex"] and offset <= len(owner) and
                len(raw) <= len(owner) - offset, "Caller assignment escapes its owner")
        owner[offset:offset + len(raw)] = raw
    return [owner.hex()]

def _alignment_offsets(rows):
    require(bool(rows), "Empty owner plan")
    phase = None
    for case in rows:
        require(len(case["roots_hex"]) == len(case["views"]) == 1, "One physical readonly root required")
        view = case["views"][0]
        require(type(view["root"]) is int and view["root"] == 0, "Wrong view owner")
        offset = word(view["offset"])
        if phase is None:
            phase = offset
        else:
            require(offset % 8 == phase % 8, "Retained original-C alignment phase changed")
    return [phase]

def plan(source, protected=False):
    require(type(protected) is bool, "Exact protected boolean required")
    if protected:
        for row in catalog.protected_cases():
            yield {"group": "protected", "variant": "correct", "case": row,
                   "alignment_offsets": _alignment_offsets([row])}
        for row in catalog.raw_pointer_cases():
            yield {"group": "raw-pointer", "variant": "correct", "case": row,
                   "alignment_offsets": []}
        return
    for row in catalog.cases():
        yield {"group": "ordinary", "variant": "correct", "case": row,
               "alignment_offsets": _alignment_offsets([row])}
    retained = list(catalog.persistent_cases())
    alignment = _alignment_offsets(retained)
    for row in retained:
        yield {"group": "persistent", "variant": "correct", "case": row,
               "alignment_offsets": alignment.copy()}
    for name, _, row in catalog.variants(source):
        yield {"group": "incorrect", "variant": name, "case": row,
               "alignment_offsets": _alignment_offsets([row])}

def outcomes(spec, c_before_roots_hex=None):
    case = spec["case"]
    operation(case)
    if spec["group"] == "raw-pointer":
        correct = catalog.raw_result(case)
        return correct, correct, None
    correct = catalog.model(case)
    wanted = correct if spec["variant"] == "correct" else catalog.incorrect_outcome(spec["variant"], case)
    c_expected = catalog.model(case, before_roots_hex=c_before_roots_hex)
    require(c_expected["original_c_admitted"] is correct["original_c_admitted"],
            "Actual original-C owner changed admission")
    if spec["variant"] != "correct":
        require(not same((wanted["return_u64"], wanted["roots_after_hex"]),
                         (correct["return_u64"], correct["roots_after_hex"])),
                "Incorrect source has no distinguishing witness")
    return correct, wanted, c_expected


class Buffers:
    def __init__(self, spec, index, *, c_reference=False, protected=False):
        audit.deny_subject_execution("itimerspec64-valid-buffer-allocation")
        self.index = word(index)
        self.c_reference, self.protected = c_reference, protected
        self.spec = copy.deepcopy(spec)
        self.raw = spec["group"] == "raw-pointer"
        self.roots = {}
        require(type(c_reference) is bool and type(protected) is bool, "Exact transport booleans required")
        if self.raw:
            require(not c_reference and spec["alignment_offsets"] == [], "Raw case has no C or allocated roots")
            catalog.raw_result(spec["case"])
            return
        values = [bytes.fromhex(item) for item in spec["case"]["roots_hex"]]
        require(len(values) == len(spec["alignment_offsets"]) == 1, "Wrong complete owner inventory")
        self.roots[0] = self._allocate(values[0], word(spec["alignment_offsets"][0]))

    def _allocate(self, logical, alignment):
        extra = 7 if self.c_reference else 0
        pad = (len(logical) + extra - alignment) % 8 if extra and self.protected else 0
        payload = bytes([0xC7]) * pad + logical + bytes([0xC7]) * (extra - pad)
        owned = transport.Allocation(payload, self.index, 0, protected=self.protected, readonly=True)
        try:
            if extra and not self.protected:
                pad = (-owned.address - alignment) % 8
                owned.update(bytes([0xC7]) * pad + logical + bytes([0xC7]) * (extra - pad))
            if self.c_reference:
                require((owned.address + pad + alignment) % 8 == 0, "Actual original-C struct pointer is unaligned")
        except BaseException as error:
            try:
                owned.close()
            except BaseException as cleanup:
                error.add_note("Allocation cleanup failure: " + repr(cleanup))
            raise
        return {"owned": owned, "padding": pad, "length": len(logical), "role": 0}

    def logical_roots(self):
        return [row["owned"].body()[row["padding"]:row["padding"] + row["length"]].hex()
                for row in self.roots.values()]

    def memory(self):
        return {
            "allocation_index": self.index, "c_reference": self.c_reference, "raw": self.raw,
            "alignment_offsets": copy.deepcopy(self.spec["alignment_offsets"]),
            "roots": [{
                "role": row["role"], "description": row["owned"].description(),
                "logical_offset": row["padding"], "logical_bytes": row["length"],
                "complete_hex": row["owned"].complete().hex(),
            } for row in self.roots.values()],
        }

    def arguments(self, called=True):
        addresses = {role: row["owned"].address + row["padding"] for role, row in self.roots.items()}
        return argument_words("original_c" if self.c_reference else "hia", self.spec["case"],
                              addresses, raw=self.raw, called=called)


    def apply_updates(self, spec):
        audit.deny_subject_execution("itimerspec64-valid-explicit-caller-update")
        require(not self.raw and not self.protected and spec["group"] == self.spec["group"] == "persistent",
                "Caller updates require retained ordinary owners")
        old, case = self.spec["case"], spec["case"]
        require(case["retained_group"] == old["retained_group"] and
                type(case["retained_step"]) is int and case["retained_step"] == old["retained_step"] + 1,
                "Retained session or step changed")
        require(same(spec["alignment_offsets"], self.spec["alignment_offsets"]) and
                [len(bytes.fromhex(x)) for x in case["roots_hex"]] == [row["length"] for row in self.roots.values()],
                "Retained owner geometry changed")
        expected = updated_roots(self.logical_roots(), case["caller_updates"])
        for change in case["caller_updates"]:
            row = self.roots[change["root"]]
            raw = bytes.fromhex(change["data_hex"])
            if raw:
                C.memmove(row["owned"].address + row["padding"] + change["offset"], raw, len(raw))
        require(self.logical_roots() == expected, "Explicit caller assignment changed other actual bytes")
        self.spec = copy.deepcopy(spec)

    def close(self):
        errors = []
        for row in self.roots.values():
            try:
                row["owned"].close()
            except BaseException as error:
                errors.append(repr(error))
        require(not errors, "Complete owner cleanup failed: " + repr(errors))

def verify_memory(memory, case, logical_roots, index, *, protected, c_reference, raw, alignment_offsets):
    require(type(memory) is dict and set(memory) == {
        "allocation_index", "c_reference", "raw", "alignment_offsets", "roots"
    }, "Wrong complete memory schema")
    require(type(index) is int and type(memory["allocation_index"]) is int and
            memory["allocation_index"] == index >= 0, "Allocation generation differs")
    require(memory["c_reference"] is c_reference and memory["raw"] is raw and
            same(memory["alignment_offsets"], alignment_offsets), "Transport or alignment differs")
    require(type(memory["roots"]) is list and type(logical_roots) is list, "Complete root lists required")
    if raw:
        require(not c_reference and memory["roots"] == logical_roots == alignment_offsets == [],
                "Raw metadata fabricated a physical owner")
        return {}, []
    require(len(logical_roots) == len(memory["roots"]) == len(alignment_offsets) == 1,
            "Exactly one physical owner is required")
    item = memory["roots"][0]
    require(type(item) is dict and set(item) == {
        "role", "description", "logical_offset", "logical_bytes", "complete_hex"
    }, "Wrong whole-owner observation schema")
    encoded = logical_roots[0]
    logical = bytes.fromhex(encoded)
    require(logical.hex() == encoded and type(item["role"]) is int and item["role"] == 0 and
            type(item["logical_bytes"]) is int and item["logical_bytes"] == len(logical) and
            type(item["logical_offset"]) is int, "Physical role or logical extent differs")
    desc = item["description"]
    require(type(desc) is dict and set(desc) == {
        "base", "body_address", "offset", "length", "bytes", "protected",
        "readonly_mapping", "exact_root_end_prot_none"
    } and all(type(desc[key]) is int for key in ("base", "body_address", "offset", "length", "bytes")),
        "Wrong complete allocation description")
    extra = 7 if c_reference else 0
    length = len(logical) + extra
    if protected:
        size = ((length + 64 + 4095) // 4096) * 4096
        offset = size - length
        require(desc["base"] % 4096 == 0, "Protected accessible mapping is not page aligned")
    else:
        offset = 64 + (index * 3) % 16
        size = offset + length + 64
    require(0 < desc["base"] < desc["base"] + size < 1 << 64 and
            desc["body_address"] == desc["base"] + offset and desc["offset"] == offset and
            desc["length"] == length and desc["bytes"] == size, "Actual allocation geometry differs")
    span = (desc["base"] - 4096, desc["base"] + size + 4096) if protected else (desc["base"], desc["base"] + size)
    require(0 < span[0] < span[1] < 1 << 64, "Complete physical allocation or guard span is invalid")
    pad = (-desc["body_address"] - word(alignment_offsets[0])) % 8 if c_reference else 0
    require(item["logical_offset"] == pad, "Original-C alignment padding differs")
    expected = bytes([0x91]) * offset + bytes([0xC7]) * pad + logical + bytes([0xC7]) * (extra - pad)
    if not protected:
        expected += bytes([0xB1]) * 64
    require(item["complete_hex"] == expected.hex(), "Complete owner, guard or padding bytes differ")
    require(desc["protected"] is protected and desc["exact_root_end_prot_none"] is protected and
            desc["readonly_mapping"] is protected, "Actual readonly mapping protection differs")
    return {0: desc["body_address"] + pad}, [span]

def _side_identity(observed, side, operation, binding, called):
    require(type(observed) is dict and set(observed) == {
        "called", "entry", "signature", "argv", "before", "after", "value", "library_before", "library_after"
    }, "Wrong complete side observation schema")
    declared = signature(side, operation)
    require(observed["called"] is called and observed["entry"] == declared["entry"] and
            same(observed["signature"], declared), "Actual side, entry or signature differs")
    require(same(observed["library_before"], binding) and same(observed["library_after"], binding),
            "Actual sealed library identity changed")
    if called:
        typed_return(side, operation, observed["value"])
    else:
        require(observed["argv"] is None and observed["value"] is None,
                "Skipped C fabricated parameters or a return")

def _memory_identity(before, after):
    for field in ("allocation_index", "c_reference", "raw", "alignment_offsets"):
        require(same(before[field], after[field]), "Whole allocation identity changed")
    require(len(before["roots"]) == len(after["roots"]), "Physical owner count changed")
    for old, new in zip(before["roots"], after["roots"], strict=True):
        for key in ("role", "description", "logical_offset", "logical_bytes"):
            require(same(old[key], new[key]), "Physical allocation moved or changed extent")

def logical_roots_from_memory(memory):
    result = []
    for item in memory["roots"]:
        start = item["description"]["offset"] + item["logical_offset"]
        raw = bytes.fromhex(item["complete_hex"])
        result.append(raw[start:start + item["logical_bytes"]].hex())
    return result

def fields_from_memory(memory, case):
    root = bytes.fromhex(logical_roots_from_memory(memory)[0])
    start = case["views"][0]["offset"]
    require(case["views"][0]["length"] == 32, "Field inspection requires a complete admitted struct")
    return {name: root[start + 8 * index:start + 8 * (index + 1)].hex()
            for index, name in enumerate(catalog.FIELD_NAMES)}

def verify_row(row, spec, index, libraries, c_before_roots_hex, *, protected=False, allocation_index=None):
    require(type(row) is dict and set(row) == {"index", "spec", "c_before_roots_hex", "hia", "original_c"},
            "Wrong complete saved row schema")
    require(type(index) is int and type(row["index"]) is int and row["index"] == index >= 0 and
            same(row["spec"], spec), "Saved row or complete stimulus differs")
    require(type(spec) is dict and set(spec) == {"group", "variant", "case", "alignment_offsets"} and
            type(protected) is bool, "Wrong planned row schema")
    require(spec["group"] in ("ordinary", "persistent", "incorrect", "protected", "raw-pointer") and
            protected is (spec["group"] in ("protected", "raw-pointer")),
            "Protected worker scope differs")
    allocation_index = index if allocation_index is None else allocation_index
    case = spec["case"]
    raw = spec["group"] == "raw-pointer"
    operation(case)
    require(type(libraries) is dict and spec["variant"] in libraries and "original_c" in libraries,
            "Sealed library binding inventory required")
    require(same(row["c_before_roots_hex"], c_before_roots_hex), "Actual retained C owner was replaced")
    correct, wanted, c_expected = outcomes(spec, c_before_roots_hex)
    h = row["hia"]
    _side_identity(h, "hia", "valid", libraries[spec["variant"]], True)
    before = [] if raw else case["roots_hex"]
    hargs, hspans = verify_memory(
        h["before"], case, before, allocation_index, protected=protected, c_reference=False,
        raw=raw, alignment_offsets=spec["alignment_offsets"])
    verify_memory(h["after"], case, wanted["roots_after_hex"], allocation_index,
                  protected=protected, c_reference=False, raw=raw,
                  alignment_offsets=spec["alignment_offsets"])
    _memory_identity(h["before"], h["after"])
    require(same(h["argv"], argument_words("hia", case, hargs, raw=raw)) and
            same(h["value"], wanted["return_u64"]), "Actual full HIA arguments or status differ")
    if raw:
        require(row["original_c"] is None and c_before_roots_hex is None,
                "Raw NULL metadata fabricated an original-C observation")
        return {"correct": correct, "wanted": wanted, "c_expected": None}
    require(type(c_before_roots_hex) is list and len(c_before_roots_hex) == 1,
            "Complete actual original-C owner required")
    called = c_expected["original_c_admitted"]
    c = row["original_c"]
    _side_identity(c, "original_c", "valid", libraries["original_c"], called)
    cargs, cspans = verify_memory(
        c["before"], case, c_before_roots_hex, allocation_index, protected=protected,
        c_reference=True, raw=False, alignment_offsets=spec["alignment_offsets"])
    verify_memory(
        c["after"], case, c_expected["roots_after_hex"], allocation_index,
        protected=protected, c_reference=True, raw=False, alignment_offsets=spec["alignment_offsets"])
    _memory_identity(c["before"], c["after"])
    require(all(b <= x or y <= a for a, b in hspans for x, y in cspans),
            "HIA and C complete physical owners or guard pages overlap")
    require(same(c["argv"], argument_words("original_c", case, cargs, called=called)) and
            same(c["value"], c_expected["original_c_return"]),
            "Actual C readonly pointer or genuine bool return differs")
    if called:
        require(type(c["argv"][0]) is int and c["argv"][0] % 8 == 0,
                "Actual original-C struct pointer is not 8-byte aligned")
        if spec["variant"] == "correct":
            require(h["value"] == int(c["value"]), "Actual original-C bool differs from full HIA result")
    return {"correct": correct, "wanted": wanted, "c_expected": c_expected}

def verify_retained_transition(previous, row):
    old, case = previous["spec"]["case"], row["spec"]["case"]
    require(previous["spec"]["group"] == row["spec"]["group"] == "persistent" and
            old["retained_group"] == case["retained_group"] and
            type(case["retained_step"]) is int and
            case["retained_step"] == old["retained_step"] + 1 and
            row["index"] == previous["index"] + 1, "Retained sequence changed")
    require(previous["spec"]["variant"] == row["spec"]["variant"] == "correct" and
            same(previous["spec"]["alignment_offsets"], row["spec"]["alignment_offsets"]) and
            old["views"][0]["offset"] == case["views"][0]["offset"],
            "Retained source, alignment or actual struct address offset changed")
    for side in ("hia", "original_c"):
        old_side, new_side = previous[side], row[side]
        require(old_side is not None and new_side is not None, "Retained side observations missing")
        require(same(old_side["library_after"], new_side["library_before"]),
                "Retained sealed library changed")
        _memory_identity(old_side["after"], new_side["before"])
        expected = updated_roots(logical_roots_from_memory(old_side["after"]), case["caller_updates"])
        require(same(logical_roots_from_memory(new_side["before"]), expected),
                "Retained actual previous owner or caller assignment changed")
        if side == "original_c":
            require(same(row["c_before_roots_hex"], expected), "Actual C state continuation reset")
            if old_side["called"] and new_side["called"]:
                require(old_side["argv"][0] == new_side["argv"][0], "Retained real C struct pointer moved")
        else:
            require(old_side["argv"][0] == new_side["argv"][0], "Retained HIA readonly pointer moved")
