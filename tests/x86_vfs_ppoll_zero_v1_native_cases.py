# SPDX-License-Identifier: GPL-2.0-only
"""Returning ppoll-zero controls and guarded positive definitions.

SOURCE ONLY preparation: no import, AST, model, test, compiler or target was
run by this author. The frozen ppoll source/catalog/lock are unchanged.
Each deliberately wrong implementation has only its own ordinary accessible
witness. Correct-case no-read metadata never becomes its physical mapping.

All wrong returns and complete owner effects are literal hand expectations.
The helper applies those bytes to complete input owners; it does not call the
correct model, an interpreter, or a target. Multi-line substitutions and added
blocks are explicitly reported, not described as single-line edits.

The function-window and inverse-scope pattern follows the previously qualified
poll0 controls, Git144c8e4c00ee00ae4a8f6d3d2da58163b3ff8821. These are new ppoll
witnesses and mutations; the old control catalog is neither imported nor run.
"""

from __future__ import annotations
from copy import deepcopy
import hashlib
from pathlib import Path

import x86_vfs_ppoll_zero_v1_cases as catalog

ROOT = Path(__file__).resolve().parents[1]
ENTRY = "native_vfs_ppoll_zero_v1"
SOURCE = "src/x86_vfs_ppoll_zero_v1.hepta"
BASE_SOURCE_BYTES = 23455
BASE_SOURCE_SHA256 = "cfc920aecd863e3b1606f55bf453e5536e95cc91b269e804a06d85b511d01044"
BASE_SOURCE_GIT_BLOB = "f342712a6d1b67f8285f48bbf17809b6d6ff59da"
BASE_CATALOG = "tests/x86_vfs_ppoll_zero_v1_cases.py"
BASE_CATALOG_BYTES = 34116
BASE_CATALOG_SHA256 = "f685d987a7eab814e2bf2f6d25af2c16f94eddb5a591862d68dc62d614183147"
BASE_CATALOG_GIT_BLOB = "400ac3fcacddd49503b11c70fb1211ca3481a48d"
U64 = 18446744073709551615
EIO = 18446744073709551611
ENOSYS = 18446744073709551578
EFAULT = 18446744073709551602
EINVAL = 18446744073709551594
BASE = 0x600000
VARIANT_COUNT = 16
PROTECTED_POSITIVE_COUNT = 5

NUMBER_TO_TIMEOUT = (
    "  branch number_valid timeout(number_request,number_user,number_state) unsupported()\n"
)
MASK_FIRST = """  branch number_valid wrong_mask_first(number_request,number_user,number_state) unsupported()
block wrong_mask_first(wmf_request:readbuf,wmf_user:mutbuf,wmf_state:readbuf)
  wmf_at:usize = const() {"value":64}
  wmf_mask:u64 = call(wmf_request,wmf_at) {"function":"ppoll0_core_read_table_u64"}
  wmf_zero:u64 = const() {"value":0}
  wmf_absent:bool = compare.eq(wmf_mask,wmf_zero)
  branch wmf_absent timeout(wmf_request,wmf_user,wmf_state) unsupported()
"""
EMPTY_FIRST = """  branch number_valid wrong_empty_first(number_request,number_user,number_state) unsupported()
block wrong_empty_first(wef_request:readbuf,wef_user:mutbuf,wef_state:readbuf)
  wef_at:usize = const() {"value":32}
  wef_raw:u64 = call(wef_request,wef_at) {"function":"ppoll0_core_read_table_u64"}
  wef_mask:u64 = const() {"value":4294967295}
  wef_count:u64 = bit.and(wef_raw,wef_mask)
  wef_zero:u64 = const() {"value":0}
  wef_empty:bool = compare.eq(wef_count,wef_zero)
  branch wef_empty success(wef_zero) timeout(wef_request,wef_user,wef_state)
"""
NULL_SIZE_CHECK = """  branch sm_absent wrong_null_size(sm_request,sm_user,sm_state) unsupported()
block wrong_null_size(wns_request:readbuf,wns_user:mutbuf,wns_state:readbuf)
  wns_at:usize = const() {"value":48}
  wns_size:u64 = call(wns_request,wns_at) {"function":"ppoll0_core_read_table_u64"}
  wns_eight:u64 = const() {"value":8}
  wns_expected:bool = compare.eq(wns_size,wns_eight)
  branch wns_expected count(wns_request,wns_user,wns_state) invalid_timeout()
"""
SCAN_FINISH = (
    "  branch scan_more record(scan_user,scan_state,scan_count,scan_offset,scan_index,scan_ready) success(scan_ready)\n"
)
# Deliberately wrong fixed-span writeback of the alias witness's timeout.
# Every write is within user[6:22], even for other admitted page captures.
# This control does not pretend to implement general timeout writeback.
ZERO_TIMEOUT_WRITEBACK = """  branch scan_more record(scan_user,scan_state,scan_count,scan_offset,scan_index,scan_ready) wrong_zero_timeout(scan_user,scan_ready)
block wrong_zero_timeout(wzt_user:mutbuf,wzt_ready:u64)
  wzt_zero:u64 = const() {"value":0}
  wzt_at0:u64 = const() {"value":6}
  wzt_at1:u64 = const() {"value":8}
  wzt_at2:u64 = const() {"value":10}
  wzt_at3:u64 = const() {"value":12}
  wzt_at4:u64 = const() {"value":14}
  wzt_at5:u64 = const() {"value":16}
  wzt_at6:u64 = const() {"value":18}
  wzt_at7:u64 = const() {"value":20}
  _ = call(wzt_user,wzt_at0,wzt_zero) {"function":"ppoll0_write_revents"}
  _ = call(wzt_user,wzt_at1,wzt_zero) {"function":"ppoll0_write_revents"}
  _ = call(wzt_user,wzt_at2,wzt_zero) {"function":"ppoll0_write_revents"}
  _ = call(wzt_user,wzt_at3,wzt_zero) {"function":"ppoll0_write_revents"}
  _ = call(wzt_user,wzt_at4,wzt_zero) {"function":"ppoll0_write_revents"}
  _ = call(wzt_user,wzt_at5,wzt_zero) {"function":"ppoll0_write_revents"}
  _ = call(wzt_user,wzt_at6,wzt_zero) {"function":"ppoll0_write_revents"}
  _ = call(wzt_user,wzt_at7,wzt_zero) {"function":"ppoll0_write_revents"}
  ret(wzt_ready)
"""

# name, unique exact before/after text in ENTRY, hand witness label,
# complete wrong-u64 return, literal revents (or None), extra user byte patches.
SPECS = (
    ("wrong_user_shape_ge",
     "  user_exact:bool = compare.eq(user_length,user_bytes)\n",
     "  user_exact:bool = compare.ge(user_length,user_bytes)\n",
     "control-user-shape-4097", ENOSYS, None, ()),
    ("wrong_timeout_pointer_low32",
     '  timeout_pointer:u64 = call(timeout_request,timeout_at) {"function":"ppoll0_core_read_table_u64"}\n',
     '  wtp_raw:u64 = call(timeout_request,timeout_at) {"function":"ppoll0_core_read_table_u64"}\n'
     '  wtp_mask:u64 = const() {"value":4294967295}\n'
     '  timeout_pointer:u64 = bit.and(wtp_raw,wtp_mask)\n',
     "control-timeout-full-pointer", 0, None, ()),
    ("wrong_timespec_width_17",
     '  ts_width:u64 = const() {"value":16}\n',
     '  ts_width:u64 = const() {"value":17}\n',
     "control-timespec-exact-tail", EFAULT, None, ()),
    ("wrong_seconds_unsigned",
     '  tv_max_seconds:u64 = const() {"value":9223372036854775807}\n',
     '  tv_max_seconds:u64 = const() {"value":18446744073709551615}\n',
     "control-negative-seconds", ENOSYS, None, ()),
    ("wrong_nanoseconds_low32",
     '  tv_nanoseconds:u64 = call(tv_user,tv_nsec_at,tv_width) {"function":"ppoll0_user_word"}\n',
     '  wns_raw:u64 = call(tv_user,tv_nsec_at,tv_width) {"function":"ppoll0_user_word"}\n'
     '  wns_mask:u64 = const() {"value":4294967295}\n'
     '  tv_nanoseconds:u64 = bit.and(wns_raw,wns_mask)\n',
     "control-nanoseconds-high32", 0, None, ()),
    ("wrong_zero_time_or",
     "  tz_immediate:bool = bool.and(tz_seconds_zero,tz_ns_zero)\n",
     "  tz_immediate:bool = bool.or(tz_seconds_zero,tz_ns_zero)\n",
     "control-one-nanosecond", 0, None, ()),
    ("wrong_mask_before_timespec", NUMBER_TO_TIMEOUT, MASK_FIRST,
     "control-invalid-time-before-mask", ENOSYS, None, ()),
    ("wrong_empty_before_timespec", NUMBER_TO_TIMEOUT, EMPTY_FIRST,
     "control-invalid-time-before-empty", 0, None, ()),
    ("wrong_mask_reads_r8",
     '  sm_at:usize = const() {"value":64}\n',
     '  sm_at:usize = const() {"value":48}\n',
     "control-null-mask-size-eight", ENOSYS, None, ()),
    ("wrong_mask_low32",
     '  sm_pointer:u64 = call(sm_request,sm_at) {"function":"ppoll0_core_read_table_u64"}\n',
     '  wmp_raw:u64 = call(sm_request,sm_at) {"function":"ppoll0_core_read_table_u64"}\n'
     '  wmp_mask:u64 = const() {"value":4294967295}\n'
     '  sm_pointer:u64 = bit.and(wmp_raw,wmp_mask)\n',
     "control-mask-high32", 0, None, ()),
    ("wrong_null_mask_checks_size",
     "  branch sm_absent count(sm_request,sm_user,sm_state) unsupported()\n",
     NULL_SIZE_CHECK, "control-null-mask-size-zero", EINVAL, None, ()),
    ("wrong_count_full64",
     '  count_mask:u64 = const() {"value":4294967295}\n',
     '  count_mask:u64 = const() {"value":18446744073709551615}\n',
     "control-count-low32-one", ENOSYS, None, ()),
    ("wrong_capacity_511",
     '  page_capacity:u64 = const() {"value":512}\n',
     '  page_capacity:u64 = const() {"value":511}\n',
     "control-full-page-512", ENOSYS, None, ()),
    ("wrong_default_mask_321",
     '  regular_file_ready:u64 = const() {"value":325}\n',
     '  regular_file_ready:u64 = const() {"value":321}\n',
     "control-readonly-write-request", 0, (0,), ()),
    ("wrong_zero_timeout_writeback", SCAN_FINISH, ZERO_TIMEOUT_WRITEBACK,
     "control-overlapping-timeout", 1, (1, 0, 0), ((6, "00" * 16),)),
    ("wrong_ready_count_high32",
     '  ready_one:u64 = const() {"value":1}\n',
     '  ready_one:u64 = const() {"value":4294967297}\n',
     "control-single-ready", 4294967297, (1,), ()),
)

SAFETY = {
    "wrong_user_shape_ge": "Accessible oversized user owner is admitted, then number0 refuses before user/state reads.",
    "wrong_timeout_pointer_low32": "Truncation selects the hand-zeroed user[0:16]; count0 exits without array/state reads.",
    "wrong_timespec_width_17": "The strengthened extent gate refuses a valid final16-byte timespec before a load.",
    "wrong_seconds_unsigned": "Both fields remain inside the admitted timespec; nonzero negative seconds then take unsupported.",
    "wrong_nanoseconds_low32": "The admitted high32 nanoseconds become zero; NULL mask/count0 return0 without state access.",
    "wrong_zero_time_or": "One positive nanosecond is incorrectly admitted; NULL mask/count0 still return without array/state access.",
    "wrong_mask_before_timespec": "The added block reads only request64 and returns before touching the invalid timespec.",
    "wrong_empty_before_timespec": "The added block reads only request32 and returns0 before timeout/mask contents.",
    "wrong_mask_reads_r8": "Reading request48 remains in bounds and causes unsupported before array/state access.",
    "wrong_mask_low32": "The high-only full pointer becomes NULL; count0 exits without following any mask pointer.",
    "wrong_null_mask_checks_size": "The added block reads request48 and returns full EINVAL; no mask dereference occurs.",
    "wrong_count_full64": "The large unmasked count is refused at capacity before a pollfd/state access.",
    "wrong_capacity_511": "Count512 is refused before array/state access; existing zero timespec reads remain in bounds.",
    "wrong_default_mask_321": "Exactly one admitted record gets zero revents; count0 and all stores remain in its two-byte field.",
    "wrong_zero_timeout_writeback": "After three normal records, eight two-byte zero stores stay in user[6:22]; the count1 is unchanged. This is a fixed-span deliberate clobber control, not a general timeout implementation.",
    "wrong_ready_count_high32": "One record is published; next_index4294967297 exceeds count1 before any second load, while the complete wide return remains observable.",
}


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _source_text(source) -> str:
    if type(source) is bytes:
        source = source.decode("utf-8")
    if type(source) is not str:
        raise TypeError("complete UTF-8 source text or bytes required")
    data = source.encode("utf-8")
    if len(data) != BASE_SOURCE_BYTES or _sha(data) != BASE_SOURCE_SHA256:
        raise ValueError("controls require the complete frozen ppoll HIA")
    return source


def _function_window(text: str, name: str) -> tuple[int, int]:
    marker = "fn " + name + "("
    if text.count(marker) != 1:
        raise ValueError("unique complete function anchor required")
    start = text.index(marker)
    if start and text[start - 1] != "\n":
        raise ValueError("function anchor is not at a line boundary")
    stop = text.find("\nend\n", start)
    if stop < 0:
        raise ValueError("complete function end missing")
    return start, stop + len("\nend\n")


def _function_names(text: str) -> tuple[str, ...]:
    names = tuple(line[3:].split("(", 1)[0]
                  for line in text.splitlines() if line.startswith("fn "))
    if len(names) != 11 or len(set(names)) != 11:
        raise ValueError("exact eleven-function inventory required")
    return names


def _spec(name):
    rows = [row for row in SPECS if row[0] == name]
    if len(rows) != 1:
        raise ValueError("unknown or duplicate control")
    return rows[0]


def _assign_input_word(row, root, relative_offset, value):
    """Assign a literal caller word to both before and unchanged-after images."""
    at = row["views"][root]["offset"] + relative_offset
    encoded = value.to_bytes(8, "little")
    for key in ("roots_hex", "expected_roots_after_hex"):
        values = list(row[key])
        data = bytearray.fromhex(values[root])
        if at < 0 or at + 8 > len(data):
            raise ValueError("literal caller word leaves owner")
        data[at:at + 8] = encoded
        values[root] = data.hex()
        row[key] = values


def _witness_bank() -> dict:
    """Fresh hand inputs and expected values, with no call to catalog.model."""
    poison = catalog.state_with((24, 1))
    rows = [
        catalog.case("control-user-shape-4097", expected_return=EIO,
                     number=0, tsp=U64, nfds=0, pointer=U64, state=poison,
                     lengths=(128, 4097, 8992), linux_domain=False),
        # Construct explicit zero bytes at user0, then replace only the pointer.
        catalog.case("control-timeout-full-pointer", expected_return=EFAULT,
                     tsp=BASE, nfds=0, pointer=U64, state=poison, linux_domain=False),
        catalog.case("control-timespec-exact-tail", expected_return=0,
                     tsp=BASE + 4080, nfds=0, pointer=U64, state=poison),
        catalog.case("control-negative-seconds", expected_return=EINVAL,
                     timespec=(-1, 0), nfds=0, state=poison),
        catalog.case("control-nanoseconds-high32", expected_return=EINVAL,
                     timespec=(0, 4294967296), nfds=0, state=poison),
        catalog.case("control-one-nanosecond", expected_return=ENOSYS,
                     timespec=(0, 1), nfds=0, state=poison, linux_domain=False),
        catalog.case("control-invalid-time-before-mask", expected_return=EINVAL,
                     timespec=(-1, 0), sigmask=U64, sigsetsize=0,
                     nfds=513, pointer=U64, state=poison),
        catalog.case("control-invalid-time-before-empty", expected_return=EINVAL,
                     timespec=(-1, 0), sigmask=U64, nfds=0,
                     pointer=U64, state=poison),
        catalog.case("control-null-mask-size-eight", [(0, 1, 0xFFFF)],
                     expected_return=1, expected_revents=[1], sigmask=0, sigsetsize=8),
        catalog.case("control-mask-high32", expected_return=ENOSYS,
                     sigmask=4294967296, nfds=0, state=poison, linux_domain=False),
        catalog.case("control-null-mask-size-zero", expected_return=0,
                     sigmask=0, sigsetsize=0, nfds=0, pointer=U64, state=poison),
        catalog.case("control-count-low32-one", [(0, 1, 0xFFFF)],
                     expected_return=1, expected_revents=[1], nfds=4294967297),
        catalog.case("control-full-page-512",
                     [(0, 1, 0xFFFF)] * 510 + [(0, 0, 0), (0, 0, 0)],
                     expected_return=510, expected_revents=[1] * 510 + [0, 0],
                     tsp=BASE + 4080),
        catalog.case("control-readonly-write-request", [(0, 4, 0xFFFF)],
                     expected_return=1, expected_revents=[4]),
        catalog.case("control-overlapping-timeout",
                     [(0, 1, 0), (0, 0, 0), (0, 0, 0xABCD)],
                     expected_return=1, expected_revents=[1, 0, 0], tsp=BASE + 6),
        catalog.case("control-single-ready", [(0, 1, 0xFFFF)],
                     expected_return=1, expected_revents=[1]),
    ]
    bank = {row["label"]: row for row in rows}
    if len(bank) != VARIANT_COUNT:
        raise ValueError("hand witness labels are not unique")
    _assign_input_word(bank["control-timeout-full-pointer"], 0, 40,
                       BASE + 4294967296)
    for row in bank.values():
        row["category"] = "native-control"
        row["expected_no_payload_read_views"] = []
        if "protection_contract" in row or len(row["roots_hex"]) != 3:
            raise ValueError("wrong controls require ordinary complete accessible owners")
    return bank

def _block_labels(function_text):
    return tuple(line[6:].split("(", 1)[0] for line in function_text.splitlines()
                 if line.startswith("block "))


def _unique_value_names(function_text):
    """Text names only; not a type, dominance or borrowing verifier."""
    names = []
    for line in function_text.splitlines():
        if line.startswith("block "):
            parameters = line.split("(", 1)[1].rsplit(")", 1)[0]
            names.extend(field.split(":", 1)[0].strip()
                         for field in parameters.split(",") if field.strip())
        elif line.startswith("  ") and ":" in line and " = " in line:
            left = line.split(" = ", 1)[0].strip()
            if ":" in left:
                names.append(left.split(":", 1)[0])
    if len(names) != len(set(names)):
        raise ValueError("a control introduced repeated function-scope SSA names")
    return len(names)


def _scope_proof(original, changed, spec):
    name, before, after, label, wrong_return, revents, patches = spec
    names = _function_names(original)
    if _function_names(changed) != names:
        raise ValueError("a control changed the complete function inventory")
    old_start, old_end = _function_window(original, ENTRY)
    new_start, new_end = _function_window(changed, ENTRY)
    old_body, new_body = original[old_start:old_end], changed[new_start:new_end]
    if original[:old_start] != changed[:new_start] or original[old_end:] != changed[new_end:]:
        raise ValueError("bytes outside the target function changed")
    if old_body.count(before) != 1 or new_body.count(after) != 1:
        raise ValueError("mutation anchors are not unique in the complete entry")
    if new_body.replace(after, before, 1) != old_body:
        raise ValueError("inverse replacement did not restore the entire entry")
    old_blocks, new_blocks = _block_labels(old_body), _block_labels(new_body)
    if len(set(new_blocks)) != len(new_blocks) or not set(old_blocks).issubset(new_blocks):
        raise ValueError("a control removed or duplicated original block labels")
    value_definitions = _unique_value_names(new_body)
    unchanged = []
    for function in names:
        if function == ENTRY:
            continue
        a, b = _function_window(original, function)
        c, d = _function_window(changed, function)
        if original[a:b] != changed[c:d]:
            raise ValueError("unrelated complete function changed")
        data = original[a:b].encode("utf-8")
        unchanged.append({"function": function, "bytes": len(data), "sha256": _sha(data)})
    return {
        "name": name, "target_function": ENTRY, "witness_label": label,
        "single_unique_text_replacement": True,
        "single_line_substitution": before.count("\n") == after.count("\n") == 1,
        "before_lines": before.count("\n"), "after_lines": after.count("\n"),
        "added_blocks": [name for name in new_blocks if name not in old_blocks],
        "original_blocks_retained": True,
        "function_scope_value_names_unique": True,
        "target_value_definitions": value_definitions,
        "profile_export_inventory_unchanged": True,
        "complete_function_count": 11, "unchanged_complete_function_count": 10,
        "unchanged_functions": unchanged, "outside_target_function_exact": True,
        "original_source_bytes": len(original.encode("utf-8")),
        "original_source_sha256": _sha(original.encode("utf-8")),
        "variant_source_bytes": len(changed.encode("utf-8")),
        "variant_source_sha256": _sha(changed.encode("utf-8")),
        "target_original_sha256": _sha(old_body.encode("utf-8")),
        "target_variant_sha256": _sha(new_body.encode("utf-8")),
        "wrong_return_u64": wrong_return,
        "wrong_revents_u16": None if revents is None else list(revents),
        "wrong_user_byte_patches": [{"offset": at, "data_hex": encoded}
                                    for at, encoded in patches],
        "ordinary_witness_only": True, "safety_scope": SAFETY[name],
        "execution_status": "EXPECTED_ONLY",
    }


def variants(source) -> list[tuple[str, str, dict]]:
    original = _source_text(source)
    if len(SPECS) != VARIANT_COUNT or len({row[0] for row in SPECS}) != VARIANT_COUNT:
        raise ValueError("exact sixteen-control inventory required")
    bank, result = _witness_bank(), []
    for spec in SPECS:
        name, before, after, label, _, _, _ = spec
        start, end = _function_window(original, ENTRY)
        body = original[start:end]
        if body.count(before) != 1:
            raise ValueError("missing unique mutation source anchor: " + name)
        changed = original[:start] + body.replace(before, after, 1) + original[end:]
        proof = _scope_proof(original, changed, spec)
        witness = deepcopy(bank[label])
        witness["variant_name"] = name
        witness["variant_witness_ordinary_only"] = True
        witness["variant_safety_scope"] = SAFETY[name]
        witness["variant_source_scope"] = proof
        result.append((name, changed, witness))
    return result


def incorrect_outcome(name: str, witness: dict) -> dict:
    """Literal wrong bytes for only the identified ordinary accessible witness."""
    _, _, _, label, value, revents, patches = _spec(name)
    canonical = _witness_bank()[label]
    keys = ("label", "entry", "roots_hex", "views", "lengths",
            "expected_return_u64", "expected_roots_after_hex")
    if any(witness.get(key) != canonical[key] for key in keys):
        raise ValueError("wrong outcome is defined only for its fixed hand witness")
    if (witness.get("variant_name") != name or
            witness.get("variant_witness_ordinary_only") is not True or
            witness.get("expected_no_payload_read_views") != [] or
            "protection_contract" in witness or witness.get("raw_pointers") is not None):
        raise ValueError("wrong witnesses must use ordinary accessible captures")
    if type(value) is not int or not 0 <= value <= U64:
        raise ValueError("wrong return must retain complete unsigned64")
    roots = [bytearray.fromhex(text) for text in witness["roots_hex"]]
    request_view, user_view, _ = witness["views"]
    if revents is not None:
        request = roots[request_view["root"]]
        first = request_view["offset"] + 24
        relative = int.from_bytes(request[first:first + 8], "little") - BASE
        if relative < 0 or relative + 8 * len(revents) > user_view["length"]:
            raise ValueError("literal wrong revents would leave the user view")
        user = roots[user_view["root"]]
        for index, bits in enumerate(revents):
            if type(bits) is not int or not 0 <= bits <= 65535:
                raise ValueError("literal revents must be unsigned16")
            at = user_view["offset"] + relative + 8 * index + 6
            user[at:at + 2] = bits.to_bytes(2, "little")
    for at, encoded in patches:
        data = bytes.fromhex(encoded)
        if data.hex() != encoded or at < 0 or at + len(data) > user_view["length"]:
            raise ValueError("literal wrong patch leaves the user view")
        start = user_view["offset"] + at
        roots[user_view["root"]][start:start + len(data)] = data
    after = [owner.hex() for owner in roots]
    if value == canonical["expected_return_u64"] and after == canonical["expected_roots_after_hex"]:
        raise ValueError("wrong witness is not distinguishing")
    return {
        "return_u64": value, "roots_after_hex": after, "variant_name": name,
        "ordinary_witness_only": True, "expected_no_payload_read_views": [],
        "oracle": "literal wrong return/revents/patches over complete input owners",
        "model_calls": 0, "original_c_calls": 0, "execution_status": "EXPECTED_ONLY",
    }

def protected_positive_cases() -> list[dict]:
    """Five future guarded definitions; this function contains no native calls."""
    geometry = {"offsets": (0, 0, 0), "tails": (0, 0, 0)}
    rows = [
        catalog.case("protected-positive-empty-tail-timespec-state-none",
                     expected_return=0, nfds=0, pointer=U64, tsp=BASE + 4080,
                     state=catalog.state_with((24, 1)), no_read=("state",),
                     category="protected-positive", **geometry),
        catalog.case("protected-positive-unaligned-time-and-array",
                     [(1, 4, 0xFFFF)], expected_return=1, expected_revents=[4],
                     pointer=BASE + 3, tsp=BASE + 4079,
                     category="protected-positive", **geometry),
        catalog.case("protected-positive-single-last-record",
                     [(7, 0x145, 0xFFFF)], expected_return=1,
                     expected_revents=[0x145], pointer=BASE + 4088,
                     tsp=BASE + 4000, category="protected-positive", **geometry),
        catalog.case("protected-positive-full-page-512",
                     [(0, 1, 0xFFFF)] * 510 + [(0, 0, 0), (0, 0, 0)],
                     expected_return=510, expected_revents=[1] * 510 + [0, 0],
                     tsp=BASE + 4080, category="protected-positive", **geometry),
        catalog.case("protected-positive-timeout-revents-overlap",
                     [(0, 1, 0), (0, 0, 0), (0, 0, 0xABCD)],
                     expected_return=1, expected_revents=[1, 0, 0],
                     tsp=BASE + 6, category="protected-positive", **geometry),
    ]
    if len(rows) != PROTECTED_POSITIVE_COUNT:
        raise ValueError("exact five-positive inventory required")
    for row in rows:
        if any(view["offset"] != 0 for view in row["views"]):
            raise ValueError("positive captures start at their complete owner")
        if any(len(bytes.fromhex(row["roots_hex"][view["root"]])) != view["length"]
               for view in row["views"]):
            raise ValueError("positive captures have no owner tail")
        row["protection_contract"] = {
            "capture_offsets_zero": True, "capture_tails_zero": True,
            "guard_immediately_after_each_capture": True,
            "request_and_state_physically_readonly": True,
            "user_physically_readwrite": True,
            "views_with_inaccessible_payload": list(row["expected_no_payload_read_views"]),
            "expected_only": True, "executed": False,
        }
    return rows


def source_paths(root: Path = ROOT) -> list[Path]:
    root = Path(root)
    return sorted(set(catalog.source_paths(root)) |
                  {root / "tests/x86_vfs_ppoll_zero_v1_native_cases.py"})


def verify_inputs(source, root: Path = ROOT) -> dict:
    """Pure source-definition check for a future root-authorized invocation."""
    original = _source_text(source)
    raw = (Path(root) / BASE_CATALOG).read_bytes()
    if len(raw) != BASE_CATALOG_BYTES or _sha(raw) != BASE_CATALOG_SHA256:
        raise ValueError("frozen ppoll catalog changed")
    records = []
    for name, changed, witness in variants(original):
        wrong = incorrect_outcome(name, witness)
        records.append({
            "name": name, "source_sha256": _sha(changed.encode("utf-8")),
            "witness_label": witness["label"], "wrong_return_u64": wrong["return_u64"],
            "wrong_owners_sha256": [_sha(bytes.fromhex(value))
                                    for value in wrong["roots_after_hex"]],
            "scope": witness["variant_source_scope"],
        })
    positive = protected_positive_cases()
    return {
        "schema": "heptakernel.x86-vfs-ppoll-zero-v1.native-controls-source.v1",
        "status": "SOURCE_CONTROL_DEFINITIONS_BOUND",
        "returning_variants": records,
        "protected_positive_labels": [row["label"] for row in positive],
        "variant_count": len(records), "protected_positive_count": len(positive),
        "model_calls": 0, "source_vm_calls": 0, "compiler_runs": 0,
        "native_subject_calls": 0, "original_c_calls": 0, "guest_executions": 0,
        "scope": "source definitions and complete hand byte effects only",
    }
