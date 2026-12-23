"""Physical-allocation model for legal read-only time64 aliases.

Only the two pinned independent integer models execute. No native addresses,
ctypes, HIA authors, compiler, linker, decoder, or native harness are imported.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

import linux_time64_values_v1_reference as values
import linux_time64_arithmetic_v1_reference as arithmetic

SCHEMA = "heptakernel.linux-time64-readonly-alias-model.v1"
U64_MAX = (1 << 64) - 1
ENTRIES = (values.COMPARE, values.ADD_SAFE, arithmetic.ADD, arithmetic.SUB)
OUTPUT_BYTES = {values.COMPARE: 8, values.ADD_SAFE: 16,
                arithmetic.ADD: 16, arithmetic.SUB: 16}
PINNED = {
    "tests/linux_time64_values_v1_reference.py": "9bdc7e2bb42c72da237fe2ab019600df3a2a65c4",
    "tests/linux_time64_arithmetic_v1_reference.py": "b74db5db9d49c0d237947c191a9decf9097c567a",
    "tests/linux_time64_arithmetic_v1_cases.py": "a0b064f06fdca4b3d4d853df65467ebd6f4501d2",
    "compatibility/native-linux-time64-values-v1-abi.json": "353a7290db84ca9643426118e49bbe8f3e56b925",
    "compatibility/native-linux-time64-arithmetic-v1-abi.json": "1ec6289af9e9c788eb804f0226ad011cb31f12b5",
}
OWN_INPUTS = (
    "tests/linux_time64_readonly_alias_reference.py",
    "tests/linux_time64_readonly_alias_cases.py",
    "tests/test_linux_time64_readonly_alias_models.py",
    "docs/native-linux-time64-readonly-alias-models.md",
)


def input_paths():
    return tuple(sorted((*PINNED, *OWN_INPUTS)))


def check_pins(root):
    root = Path(root)
    result = {}
    for relative, required in PINNED.items():
        path = root / relative
        raw = path.read_bytes()
        actual = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
        if actual != required:
            raise ValueError("pinned model/ABI mismatch: " + relative)
        result[relative] = {"bytes": len(raw), "git_blob": actual,
                            "sha256": hashlib.sha256(raw).hexdigest()}
    return result


def _integer(value, label, limit=U64_MAX):
    if type(value) is not int or not 0 <= value <= limit:
        raise ValueError(label + " must be a bounded nonnegative integer")
    return value


def validate_case(case):
    """Reject invalid harness geometry, separately from subject EINVAL.

    Input view lengths can intentionally be wrong. Their complete spans must
    still lie within their physical payload. Output always has its own group.
    """
    if case.get("schema") != SCHEMA or case.get("entry") not in ENTRIES:
        raise ValueError("unknown alias case schema/export")
    if not isinstance(case.get("id"), str) or not case["id"]:
        raise ValueError("missing case id")
    groups, views = case.get("groups"), case.get("views")
    if not isinstance(groups, tuple) or len(groups) != 2:
        raise ValueError("exactly two physical allocation groups required")
    if not isinstance(views, tuple) or len(views) != 3:
        raise ValueError("exactly three logical views required")
    if [g.get("id") for g in groups] != ["shared-readonly", "independent-output"]:
        raise ValueError("group identities/order mismatch")
    for index, group in enumerate(groups):
        alignment = _integer(group.get("base_alignment"), "base alignment", 7)
        if group.get("mutable") is not (index == 1):
            raise ValueError("input group readonly; output group exclusive")
        for field in ("prefix", "payload", "suffix"):
            if type(group.get(field)) is not bytes:
                raise ValueError("physical bytes must be immutable bytes")
        if len(group["prefix"]) != 32 + alignment or len(group["suffix"]) != 32:
            raise ValueError("complete guard extent mismatch")
        if len(group["payload"]) > 4096:
            raise ValueError("bounded model payload exceeded")
    for index, view in enumerate(views):
        group_index = _integer(view.get("group"), "group index", 1)
        if group_index != (0 if index < 2 else 1):
            raise ValueError("two RO views share group 0; output owns group 1")
        if view.get("access") != ("read" if index < 2 else "write"):
            raise ValueError("view access mismatch")
        offset = _integer(view.get("offset"), "view offset")
        length = _integer(view.get("length"), "view length")
        capacity = len(groups[group_index]["payload"])
        if offset > capacity or length > capacity - offset:
            raise ValueError("view exceeds its physical payload")
    return groups, views


def geometry(case):
    """Address relations only; never fabricate an observed host pointer."""
    groups, views = validate_case(case)
    rows = []
    for index, view in enumerate(views):
        group = groups[view["group"]]
        offset = len(group["prefix"]) + view["offset"]
        rows.append({"argument_index": index, "group": view["group"],
                     "access": view["access"], "length": view["length"],
                     "payload_offset": view["offset"],
                     "allocation_offset": offset,
                     "address_mod8_if_allocation_aligned8": offset % 8})
    left, right = views[:2]
    overlap = max(0, min(left["offset"] + left["length"],
                         right["offset"] + right["length"])
                  - max(left["offset"], right["offset"]))
    return {"views": tuple(rows), "same_readonly_group": True,
            "same_start": left["offset"] == right["offset"],
            "same_logical_view": (left["offset"], left["length"]) ==
                                 (right["offset"], right["length"]),
            "readonly_overlap_bytes": overlap,
            "rhs_minus_lhs": right["offset"] - left["offset"],
            "output_in_independent_group": True,
            "allocation_bytes": tuple(len(g["prefix"]) + len(g["payload"]) +
                                      len(g["suffix"]) for g in groups)}


def bindings(case, allocation_bases):
    """Validate later-harness real bases and return the exact six ABI words.

    Tests use explicitly synthetic numbers. A native harness must replace them
    with actual aligned allocation addresses and record those actual values.
    """
    info = geometry(case)
    if not isinstance(allocation_bases, (tuple, list)) or len(allocation_bases) != 2:
        raise ValueError("two allocation bases required")
    spans = []
    for address, length in zip(allocation_bases, info["allocation_bytes"]):
        _integer(address, "allocation address")
        if address % 8 or length > U64_MAX + 1 - address:
            raise ValueError("allocation alignment/address overflow")
        spans.append((address, address + length))
    if max(spans[0][0], spans[1][0]) < min(spans[0][1], spans[1][1]):
        raise ValueError("physical allocations overlap")
    words = []
    for view in info["views"]:
        address = allocation_bases[view["group"]] + view["allocation_offset"]
        if address > U64_MAX:
            raise ValueError("logical address overflow")
        words.extend((address, view["length"]))
    return tuple(words)


def materialize(case):
    """Return whole physical roots plus truly shared Python memoryviews."""
    groups, views = validate_case(case)
    roots = tuple(bytearray(g["prefix"] + g["payload"] + g["suffix"])
                  for g in groups)
    args = []
    for view in views:
        group = groups[view["group"]]
        begin = len(group["prefix"]) + view["offset"]
        part = memoryview(roots[view["group"]])[begin:begin + view["length"]]
        args.append(part.toreadonly() if view["access"] == "read" else part)
    return roots, tuple(args)


def expected(case):
    """Evaluate only pinned integer models and return complete physical roots."""
    roots, args = materialize(case)
    before = tuple(bytes(root) for root in roots)
    model = values if case["entry"] in (values.COMPARE, values.ADD_SAFE) else arithmetic
    result = model.evaluate(case["entry"], *args)
    if type(result) is not int or not 0 <= result <= U64_MAX:
        raise ValueError("integer model did not return an exact u64")
    after = tuple(bytes(root) for root in roots)
    if after[0] != before[0]:
        raise ValueError("readonly physical allocation changed in model")
    view = geometry(case)["views"][2]
    begin, end = view["allocation_offset"], view["allocation_offset"] + view["length"]
    if before[1][:begin] != after[1][:begin] or before[1][end:] != after[1][end:]:
        raise ValueError("output guards or outside-view payload changed")
    if result in (values.EINVAL, arithmetic.EOVERFLOW) and after != before:
        raise ValueError("model refusal changed a physical allocation")
    return {"return_u64": result, "groups_before": before, "groups_after": after,
            "geometry": geometry(case)}


def wire_record(case):
    """JSON-safe retained model evidence, with exact integer words and bytes."""
    result = expected(case)
    return {"schema": SCHEMA, "id": case["id"], "entry": case["entry"],
            "family": case["family"], "tag": case["tag"],
            "nominal_delta": case["nominal_delta"],
            "base_alignments": [group["base_alignment"] for group in case["groups"]],
            "groups": [{"id": group["id"], "mutable": group["mutable"],
                        "prefix_hex": group["prefix"].hex(),
                        "payload_hex": group["payload"].hex(),
                        "suffix_hex": group["suffix"].hex()}
                       for group in case["groups"]],
            "views": list(case["views"]), "geometry": result["geometry"],
            "return_u64": result["return_u64"],
            "before_hex": [raw.hex() for raw in result["groups_before"]],
            "after_hex": [raw.hex() for raw in result["groups_after"]],
            "execution_kind": "pure_integer_model_only"}
