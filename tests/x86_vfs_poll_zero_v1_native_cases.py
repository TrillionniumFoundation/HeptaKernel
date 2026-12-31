"""Source-only returning controls and protected positives for poll-zero v1.

This new module leaves the frozen base catalog, Linux lock, HIA and production
files unchanged. Its author did not import, parse, compile or execute candidate
code. A variant is authorized only with its own ordinary accessible witness.
In particular, the enlarged-span witness must retain a readable poisoned state;
its original correct-case no-read metadata must not become a variant mapping.

Wrong returns and complete wrong owners are hand expectations, never results
obtained from the correct model or from executing a variant.
"""

from __future__ import annotations

from copy import deepcopy
import hashlib
from pathlib import Path

import x86_vfs_poll_zero_v1_cases as catalog

ROOT = Path(__file__).resolve().parents[1]
ENTRY = "native_vfs_poll_zero_v1"
SOURCE = "src/x86_vfs_poll_zero_v1.hepta"
BASE_SOURCE_BYTES = 21085
BASE_SOURCE_SHA256 = "6345678a7c021d350c8d10f487fece603eb3d2196e47888cd224a5f8fceeb2b7"
BASE_SOURCE_GIT_BLOB = "9c74b5a73fc0c469ebbbf7163dc05375d34fe812"
BASE_CATALOG = "tests/x86_vfs_poll_zero_v1_cases.py"
BASE_CATALOG_BYTES = 33031
BASE_CATALOG_SHA256 = "fd567e1c64e6e3087fd554b36ecba92e28299e969aa86383a9bda74d5bc1deac"
BASE_CATALOG_GIT_BLOB = "3a81dde0349f015e7cb902d3445db4469d3269a2"
ENOSYS = 18446744073709551578
EIO = 18446744073709551611
VARIANT_COUNT = 13

# name, function, exact old line, exact replacement, base witness,
# literal wrong u64 return, literal wrong revents or None, wrong no-read views.
SPECS = (
    ("wrong_user_shape_ge", ENTRY,
     '  user_exact:bool = compare.eq(user_length,user_bytes)\n',
     '  user_exact:bool = compare.ge(user_length,user_bytes)\n',
     "shape-user-4097", ENOSYS, None, ("user", "state")),
    ("wrong_syscall_selector_8", ENTRY,
     '  poll_number:u64 = const() {"value":7}\n',
     '  poll_number:u64 = const() {"value":8}\n',
     "mixed-six-records", ENOSYS, None, ("user", "state")),
    ("wrong_timeout_full64", ENTRY,
     '  timeout_mask:u64 = const() {"value":4294967295}\n',
     '  timeout_mask:u64 = const() {"value":18446744073709551615}\n',
     "empty-low32-count-and-timeout", ENOSYS, None, ("user", "state")),
    ("wrong_count_full64", ENTRY,
     '  count_mask:u64 = const() {"value":4294967295}\n',
     '  count_mask:u64 = const() {"value":18446744073709551615}\n',
     "nfds-one-low32-alias", ENOSYS, None, ("user", "state")),
    ("wrong_capacity_511", ENTRY,
     '  page_capacity:u64 = const() {"value":512}\n',
     '  page_capacity:u64 = const() {"value":511}\n',
     "full-page-512", ENOSYS, None, ("user", "state")),
    ("wrong_negative_cutoff_u32", ENTRY,
     '  descriptor_sign:u64 = const() {"value":2147483648}\n',
     '  descriptor_sign:u64 = const() {"value":4294967296}\n',
     "negative-minus-one", 1, (0x20,), ()),
    ("wrong_fd_limit_7", ENTRY,
     '  descriptor_limit:u64 = const() {"value":8}\n',
     '  descriptor_limit:u64 = const() {"value":7}\n',
     "past-eof-append-all", 1, (0x20,), ()),
    ("wrong_invalid_fd_zero", ENTRY,
     '  invalid_descriptor:u64 = const() {"value":32}\n',
     '  invalid_descriptor:u64 = const() {"value":0}\n',
     "invalid-eight", 0, (0,), ()),
    ("wrong_closed_fd_zero", ENTRY,
     '  closed_descriptor:u64 = const() {"value":32}\n',
     '  closed_descriptor:u64 = const() {"value":0}\n',
     "closed-two", 0, (0,), ()),
    ("wrong_default_mask_321", ENTRY,
     '  regular_file_ready:u64 = const() {"value":325}\n',
     '  regular_file_ready:u64 = const() {"value":321}\n',
     "readonly-write-request", 0, (0,), ()),
    ("wrong_ready_count_high32", ENTRY,
     '  ready_one:u64 = const() {"value":1}\n',
     '  ready_one:u64 = const() {"value":4294967297}\n',
     "single-ready", 4294967297, (1,), ()),
    ("wrong_revents_shift_zero", "poll0_write_revents",
     '  eight:u64 = const() {"value":8}\n',
     '  eight:u64 = const() {"value":0}\n',
     "one-entry-four-ready-bits", 1, (0x4545,), ()),
    ("wrong_span_end_plus_one", ENTRY,
     '  user_end:u64 = const() {"value":6295552}\n',
     '  user_end:u64 = const() {"value":6295553}\n',
     "span-short-tail", EIO, None, ("user",)),
)

SAFETY = {
    "wrong_user_shape_ge": "All owners are accessible. Shape now admits4097 user bytes, then syscall271 refuses before user/state reads.",
    "wrong_syscall_selector_8": "Syscall7 refuses at the number gate; no user/state access.",
    "wrong_timeout_full64": "The nonzero upper timeout word refuses before count/pointer/user/state access.",
    "wrong_count_full64": "The large unmasked count refuses at capacity before pointer/user/state access.",
    "wrong_capacity_511": "Count512 refuses at capacity before pointer/user/state access.",
    "wrong_negative_cutoff_u32": "Raw fd0xffffffff takes the out-of-table branch; no FD-indexed lookup occurs.",
    "wrong_fd_limit_7": "FD7 takes the out-of-table branch; one admitted record gets exactly two result stores.",
    "wrong_invalid_fd_zero": "FD8 takes the unchanged out-of-table branch and writes only zero revents.",
    "wrong_closed_fd_zero": "FD2 is an admitted closed slot; no OFD lookup follows its zero object ID.",
    "wrong_default_mask_321": "The admitted one-record request writes only zero revents.",
    "wrong_ready_count_high32": "One ready record is written; next_index4294967297 exceeds count1, so the loop exits before another record load.",
    "wrong_revents_shift_zero": "The existing two stores remain within the admitted record; only the high result byte changes.",
    "wrong_span_end_plus_one": "Extended span admission reaches readable state with FD0 reserved word1; graph refusal returnsEIO before any user access.",
}


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _source_text(source) -> str:
    if type(source) is bytes:
        source = source.decode("utf-8")
    if type(source) is not str:
        raise TypeError("source must be exact UTF-8 text or bytes")
    data = source.encode("utf-8")
    if len(data) != BASE_SOURCE_BYTES or _sha(data) != BASE_SOURCE_SHA256:
        raise ValueError("controls require the complete fixed original HIA")
    return source


def _function_window(text: str, name: str) -> tuple[int, int]:
    marker = "fn " + name + "("
    if text.count(marker) != 1:
        raise ValueError("function anchor is not unique: " + name)
    start = text.index(marker)
    if start and text[start - 1] != "\n":
        raise ValueError("function anchor is not at a line boundary")
    stop = text.find("\nend\n", start)
    if stop < 0:
        raise ValueError("missing complete function end: " + name)
    return start, stop + len("\nend\n")


def _function_names(text: str) -> tuple[str, ...]:
    names = tuple(line[3:].split("(", 1)[0]
                  for line in text.splitlines() if line.startswith("fn "))
    if len(names) != 11 or len(set(names)) != 11:
        raise ValueError("complete original eleven-function inventory required")
    return names


def _spec(name: str):
    selected = [row for row in SPECS if row[0] == name]
    if len(selected) != 1:
        raise ValueError("unknown or duplicate control: " + name)
    return selected[0]


def _witness_bank() -> dict:
    rows = catalog.cases()
    bank = {row["label"]: row for row in rows}
    if len(bank) != len(rows):
        raise ValueError("duplicate labels in frozen base catalog")
    bank["single-ready"] = catalog.case(
        "single-ready", [(0, 1, 0xFFFF)], expected_return=1,
        expected_revents=[1], category="native-control")
    return bank


def _scope_proof(original: str, changed: str, spec) -> dict:
    name, function, before, after, label, wrong_return, revents, no_read = spec
    names = _function_names(original)
    if _function_names(changed) != names:
        raise ValueError("a control changed the function inventory")
    start, end = _function_window(original, function)
    changed_start, changed_end = _function_window(changed, function)
    original_function = original[start:end]
    changed_function = changed[changed_start:changed_end]
    if original[:start] != changed[:changed_start] or original[end:] != changed[changed_end:]:
        raise ValueError("a control changed bytes outside its target function")
    if original_function.count(before) != 1 or changed_function.count(after) != 1:
        raise ValueError("mutation anchors are not unique inside their complete function")
    if changed_function.replace(after, before, 1) != original_function:
        raise ValueError("single-mutation inverse did not restore the complete function")
    unchanged = []
    for other in names:
        if other == function:
            continue
        old_start, old_end = _function_window(original, other)
        new_start, new_end = _function_window(changed, other)
        old_body, new_body = original[old_start:old_end], changed[new_start:new_end]
        if old_body != new_body:
            raise ValueError("unrelated function changed: " + other)
        unchanged.append({"function": other, "bytes": len(old_body.encode("utf-8")),
                          "sha256": _sha(old_body.encode("utf-8"))})
    if original.splitlines()[:2] != changed.splitlines()[:2]:
        raise ValueError("profile or export header changed")
    if original.count("\n") != changed.count("\n"):
        raise ValueError("control must retain every source line")
    return {
        "name": name, "target_function": function, "witness_label": label,
        "single_unique_line_substitution": True,
        "profile_export_inventory_unchanged": True,
        "complete_function_count": 11, "unchanged_complete_function_count": 10,
        "unchanged_functions": unchanged,
        "outside_target_function_exact": True,
        "original_source_bytes": len(original.encode("utf-8")),
        "original_source_sha256": _sha(original.encode("utf-8")),
        "variant_source_bytes": len(changed.encode("utf-8")),
        "variant_source_sha256": _sha(changed.encode("utf-8")),
        "target_original_sha256": _sha(original_function.encode("utf-8")),
        "target_variant_sha256": _sha(changed_function.encode("utf-8")),
        "return_u64": wrong_return,
        "wrong_revents_u16": None if revents is None else list(revents),
        "ordinary_witness_only": True,
        "variant_no_payload_read_views": list(no_read),
        "safety_scope": SAFETY[name],
        "execution_status": "EXPECTED_ONLY",
    }


def variants(source) -> list[tuple[str, str, dict]]:
    original = _source_text(source)
    if len(SPECS) != VARIANT_COUNT or len({row[0] for row in SPECS}) != VARIANT_COUNT:
        raise ValueError("exactly thirteen distinct returning controls required")
    bank = _witness_bank()
    results = []
    for spec in SPECS:
        name, function, before, after, label, _, _, no_read = spec
        start, end = _function_window(original, function)
        body = original[start:end]
        if body.count(before) != 1:
            raise ValueError("unique mutation source anchor missing: " + name)
        changed = original[:start] + body.replace(before, after, 1) + original[end:]
        proof = _scope_proof(original, changed, spec)
        witness = deepcopy(bank[label])
        witness["variant_name"] = name
        witness["variant_witness_ordinary_only"] = True
        witness["variant_expected_no_payload_read_views"] = list(no_read)
        witness["variant_safety_scope"] = SAFETY[name]
        witness["variant_source_scope"] = proof
        results.append((name, changed, witness))
    return results


def incorrect_outcome(name: str, witness: dict) -> dict:
    """Return a complete hand-written wrong result for only the fixed witness."""
    spec = _spec(name)
    _, _, _, _, label, wrong_return, revents, no_read = spec
    canonical = _witness_bank()[label]
    keys = ("entry", "roots_hex", "views", "lengths",
            "expected_return_u64", "expected_roots_after_hex")
    if any(witness.get(key) != canonical[key] for key in keys):
        raise ValueError("wrong outcome is defined only for its fixed ordinary witness")
    if type(wrong_return) is not int or not 0 <= wrong_return <= 18446744073709551615:
        raise ValueError("full unsigned64 return required")
    roots = [bytearray.fromhex(value) for value in witness["roots_hex"]]
    if revents is not None:
        request_view, user_view, _ = witness["views"]
        request = roots[request_view["root"]]
        request_start = request_view["offset"]
        pointer = int.from_bytes(request[request_start + 24:request_start + 32], "little")
        relative = pointer - 0x600000
        if relative < 0 or relative + 8 * len(revents) > user_view["length"]:
            raise ValueError("hand wrong stores would leave the captured user view")
        user_root = roots[user_view["root"]]
        first = user_view["offset"] + relative
        for index, value in enumerate(revents):
            if type(value) is not int or not 0 <= value <= 0xFFFF:
                raise ValueError("hand revents must be unsigned16")
            at = first + 8 * index + 6
            user_root[at:at + 2] = value.to_bytes(2, "little")
    after = [value.hex() for value in roots]
    if wrong_return == canonical["expected_return_u64"] and after == canonical["expected_roots_after_hex"]:
        raise ValueError("control witness does not distinguish the deliberate error")
    return {
        "return_u64": wrong_return,
        "roots_after_hex": after,
        "variant_name": name,
        "ordinary_witness_only": True,
        "expected_no_payload_read_views": list(no_read),
        "oracle": "literal wrong return and revents applied to complete input owners",
        "model_calls": 0, "original_c_calls": 0,
        "execution_status": "EXPECTED_ONLY",
    }


def protected_positive_cases() -> list[dict]:
    """Three exact captures for a future protected native call, not observations."""
    geometry = {"offsets": (0, 0, 0), "tails": (0, 0, 0)}
    rows = [
        catalog.case("protected-positive-single-last-record",
                     [(0, 0x145, 0xFFFF)], pointer=0x600000 + 4096 - 8,
                     expected_return=1, expected_revents=[0x145],
                     category="protected-positive", **geometry),
        catalog.case("protected-positive-full-page-512",
                     [(0, 0x145, 0xFFFF)] * 512,
                     expected_return=512, expected_revents=[0x145] * 512,
                     category="protected-positive", **geometry),
        catalog.case("protected-positive-negative-last-record",
                     [(-1, 0xFFFF, 0xFFFF)], pointer=0x600000 + 4096 - 8,
                     expected_return=0, expected_revents=[0],
                     category="protected-positive", **geometry),
    ]
    for row in rows:
        if any(view["offset"] != 0 for view in row["views"]):
            raise ValueError("positive captures must start at each complete owner")
        if any(len(bytes.fromhex(row["roots_hex"][view["root"]])) != view["length"]
               for view in row["views"]):
            raise ValueError("positive captures must have no owner tail")
        row["protection_contract"] = {
            "capture_offsets_zero": True, "capture_tails_zero": True,
            "guard_immediately_after_each_capture": True,
            "request_and_state_physically_readonly": True,
            "user_physically_readwrite": True,
            "views_with_inaccessible_payload": [],
            "expected_only": True, "executed": False,
        }
    return rows


def source_paths(root: Path = ROOT) -> list[Path]:
    root = Path(root)
    return sorted(set(catalog.source_paths(root)) |
                  {root / "tests/x86_vfs_poll_zero_v1_native_cases.py"})


def verify_inputs(source, root: Path = ROOT) -> dict:
    """Source identities only; does not compile, load or call HIA/native code."""
    original = _source_text(source)
    raw_catalog = (Path(root) / BASE_CATALOG).read_bytes()
    if len(raw_catalog) != BASE_CATALOG_BYTES or _sha(raw_catalog) != BASE_CATALOG_SHA256:
        raise ValueError("the frozen base catalog was modified")
    records = []
    for name, changed, witness in variants(original):
        wrong = incorrect_outcome(name, witness)
        records.append({
            "name": name, "source_sha256": _sha(changed.encode("utf-8")),
            "witness_label": witness["label"], "wrong_return_u64": wrong["return_u64"],
            "wrong_owners_sha256": [_sha(bytes.fromhex(x)) for x in wrong["roots_after_hex"]],
            "scope": witness["variant_source_scope"],
        })
    positive = protected_positive_cases()
    return {
        "schema": "heptakernel.x86-vfs-poll-zero-v1.native-controls-source.v1",
        "status": "SOURCE_CONTROL_DEFINITIONS_BOUND",
        "returning_variants": records,
        "protected_positive_labels": [row["label"] for row in positive],
        "variant_count": len(records), "protected_positive_count": len(positive),
        "model_calls": 0, "source_vm_calls": 0, "compiler_runs": 0,
        "native_subject_calls": 0, "original_c_calls": 0, "guest_executions": 0,
        "scope": "source definitions and expected byte effects only",
    }
