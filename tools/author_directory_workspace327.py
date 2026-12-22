#!/usr/bin/env python3
"""Author independent 327-page workspace candidates by a complete source inverse.

This program does not compile HIA, execute native code, install mappings, or
promote a default runtime. Original byte buffers and exact edit sites are pinned.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
SOURCE_COMMIT = "0fe4a972a30c43a417a00b6c3f8c811869ac0550"
SPECS = json.loads('{"activation":{"edited_functions":["wa_fixed_absent","wa_install","wa_tables"],"edits":[{"function":"wa_fixed_absent","local":"guard_high","new_line":"  guard_high:u64 = const() {\\"value\\":1895}","new_literal":"1895","old_line":"  guard_high:u64 = const() {\\"value\\":1824}","old_literal":"1824","original_line":226,"reason":"new upper absent guard word"},{"function":"wa_tables","local":"after","new_line":"  after:u64 = const() {\\"value\\":1895}","new_literal":"1895","old_line":"  after:u64 = const() {\\"value\\":1824}","old_literal":"1824","original_line":252,"reason":"full preflight target span"},{"function":"wa_install","local":"after","new_line":"  after:u64 = const() {\\"value\\":1895}","new_literal":"1895","old_line":"  after:u64 = const() {\\"value\\":1824}","old_literal":"1824","original_line":328,"reason":"install all327 admitted leaves; rollback still uses actual installed prefix"}],"function_names":["f0","wa_extent","wa_disjoint","wa_geometry","wa_mode","wa_load","wa_parent","wa_parents","wa_leaf","wa_same_current","wa_workspace_word","wa_fixed_absent","wa_tables","wa_reload","wa_rollback","wa_install"],"functions":16,"original":{"bytes":13716,"git_blob_sha":"630388ece2e0ca4905d63614df19a30bb529be18","sha256":"a9a536784cf4159254f2b48d33b8316c993c6cd6b0fd4147f28c99ad5672c8ba"},"renames":{"wa_disjoint":"dwa327_disjoint","wa_extent":"dwa327_extent","wa_fixed_absent":"dwa327_fixed_absent","wa_geometry":"dwa327_geometry","wa_install":"dwa327_install","wa_leaf":"dwa327_leaf","wa_load":"dwa327_load","wa_mode":"dwa327_mode","wa_parent":"dwa327_parent","wa_parents":"dwa327_parents","wa_reload":"dwa327_reload","wa_rollback":"dwa327_rollback","wa_same_current":"dwa327_same_current","wa_tables":"dwa327_tables","wa_workspace_word":"dwa327_workspace_word"},"role":"activation","source":"src/default_task_workspace_activation.hepta","target":"src/directory_workspace327_activation.hepta"},"claim":{"edited_functions":["native_disk_init_workspace_claim","workspace_claim_zero"],"edits":[{"function":"native_disk_init_workspace_claim","local":"want_payload","new_line":"  want_payload:usize = const() {\\"value\\":1339392}","new_literal":"1339392","old_line":"  want_payload:usize = const() {\\"value\\":1048576}","old_literal":"1048576","original_line":13,"reason":"exact page-rounded mutable payload shape"},{"function":"native_disk_init_workspace_claim","local":"zeroed_bytes","new_line":"  zeroed_bytes:u64 = const() {\\"value\\":1339392}","new_literal":"1339392","old_line":"  zeroed_bytes:u64 = const() {\\"value\\":1048576}","old_literal":"1048576","original_line":52,"reason":"retain receipt accounts for complete physical zero extent"},{"function":"native_disk_init_workspace_claim","local":"length","new_line":"  length:u64 = const() {\\"value\\":1339392}","new_literal":"1339392","old_line":"  length:u64 = const() {\\"value\\":1048576}","old_literal":"1048576","original_line":58,"reason":"retained rounded extent"},{"function":"workspace_claim_zero","local":"payload_bytes","new_line":"  payload_bytes:usize = const() {\\"value\\":1339392}","new_literal":"1339392","old_line":"  payload_bytes:usize = const() {\\"value\\":1048576}","old_literal":"1048576","original_line":107,"reason":"zero all mapped bytes, including 3200-byte padding"}],"function_names":["native_disk_init_workspace_claim","workspace_claim_fresh","workspace_claim_zero","workspace_claim_write_word"],"functions":4,"original":{"bytes":6898,"git_blob_sha":"ffc14cc6986a51b06740d088f57ba00373692f2f","sha256":"3799876670c77450730976724b07264edb9110936febd35b51e2bc5ddaf39f7a"},"renames":{"native_default_task_workspace_admit":"native_directory_workspace327_admit","native_disk_init_workspace_claim":"native_disk_init_directory_workspace327_claim","workspace_claim_fresh":"dworkspace327_claim_fresh","workspace_claim_write_word":"dworkspace327_claim_write_word","workspace_claim_zero":"dworkspace327_claim_zero"},"role":"claim","source":"src/disk_init_workspace_claim.hepta","target":"src/directory_workspace327_claim.hepta"},"mapping":{"edited_functions":["wp_expected","wp_header_word","wp_materialize"],"edits":[{"function":"wp_header_word","local":"result0","new_line":"  result0:u64 = const() {\\"value\\":3553400794743327560}","new_literal":"3553400794743327560","old_line":"  result0:u64 = const() {\\"value\\":3544421199847377736}","old_literal":"3544421199847377736","original_line":263,"reason":"distinct mapping data format HKD327P1"},{"function":"wp_header_word","local":"result7","new_line":"  result7:u64 = const() {\\"value\\":327}","new_literal":"327","old_line":"  result7:u64 = const() {\\"value\\":256}","old_literal":"256","original_line":312,"reason":"changed leaf count; not record offset result13"},{"function":"wp_header_word","local":"result9","new_line":"  result9:u64 = const() {\\"value\\":7761920}","new_literal":"7761920","old_line":"  result9:u64 = const() {\\"value\\":7471104}","old_literal":"7471104","original_line":326,"reason":"exclusive mapped payload end"},{"function":"wp_header_word","local":"result11","new_line":"  result11:u64 = const() {\\"value\\":7766016}","new_literal":"7766016","old_line":"  result11:u64 = const() {\\"value\\":7475200}","old_literal":"7475200","original_line":340,"reason":"exclusive reservation end including upper guard"},{"function":"wp_header_word","local":"result23","new_line":"  result23:u64 = const() {\\"value\\":359}","new_literal":"359","old_line":"  result23:u64 = const() {\\"value\\":288}","old_literal":"288","original_line":427,"reason":"exclusive low-PT payload index / upper guard"},{"function":"wp_expected","local":"last","new_line":"  last:u64 = const() {\\"value\\":1895}","new_literal":"1895","old_line":"  last:u64 = const() {\\"value\\":1824}","old_literal":"1824","original_line":538,"reason":"exclusive global payload word bound"},{"function":"wp_materialize","local":"magic","new_line":"  magic:u64 = const() {\\"value\\":3553400794743327560}","new_literal":"3553400794743327560","old_line":"  magic:u64 = const() {\\"value\\":3544421199847377736}","old_literal":"3544421199847377736","original_line":657,"reason":"publish distinct mapping record identifier last"}],"function_names":["native_default_task_workspace_mapping_prepare","native_default_task_workspace_mapping_check","wp_shape","wp_paging0","wp_paging1","wp_pair","wp_pair_config","wp_resource_bytes","wp_cross","wp_ram","wp_prepare_finish","wp_check_finish","wp_header_word","wp_header_body","wp_header_matches","wp_snapshot_matches","wp_expected","wp_fill_table","wp_table_matches","wp_tables_match","wp_materialize","wp_word","wp_put","wp_clear","wp_copy","wp_equal","wp_disjoint"],"functions":27,"original":{"bytes":28913,"git_blob_sha":"fd5d4bb9abd5ccb248ef6234b72709ed4fbb819b","sha256":"26f81c9e464e4739b05dd2f599c7661cd70247e55a2f865e6fde39bee3e4b476"},"renames":{"native_default_task_workspace_check":"native_directory_workspace327_check","native_default_task_workspace_mapping_check":"native_directory_workspace327_mapping_check","native_default_task_workspace_mapping_prepare":"native_directory_workspace327_mapping_prepare","wp_check_finish":"dwp327_check_finish","wp_clear":"dwp327_clear","wp_copy":"dwp327_copy","wp_cross":"dwp327_cross","wp_disjoint":"dwp327_disjoint","wp_equal":"dwp327_equal","wp_expected":"dwp327_expected","wp_fill_table":"dwp327_fill_table","wp_header_body":"dwp327_header_body","wp_header_matches":"dwp327_header_matches","wp_header_word":"dwp327_header_word","wp_materialize":"dwp327_materialize","wp_paging0":"dwp327_paging0","wp_paging1":"dwp327_paging1","wp_pair":"dwp327_pair","wp_pair_config":"dwp327_pair_config","wp_prepare_finish":"dwp327_prepare_finish","wp_put":"dwp327_put","wp_ram":"dwp327_ram","wp_resource_bytes":"dwp327_resource_bytes","wp_shape":"dwp327_shape","wp_snapshot_matches":"dwp327_snapshot_matches","wp_table_matches":"dwp327_table_matches","wp_tables_match":"dwp327_tables_match","wp_word":"dwp327_word"},"role":"mapping","source":"src/default_task_workspace_mapping.hepta","target":"src/directory_workspace327_mapping.hepta"},"memory":{"edited_functions":["wm_e820_prepare","wm_header","wm_protocol_result","wm_publish","wm_record_header","wm_reservation_prepare"],"edits":[{"function":"wm_header","local":"v7","new_line":"  v7:u64 = const() {\\"value\\":1339392}","new_literal":"1339392","old_line":"  v7:u64 = const() {\\"value\\":1048576}","old_literal":"1048576","original_line":123,"reason":"mapped payload byte count"},{"function":"wm_header","local":"v13","new_line":"  v13:u64 = const() {\\"value\\":7766016}","new_literal":"7766016","old_line":"  v13:u64 = const() {\\"value\\":7475200}","old_literal":"7475200","original_line":129,"reason":"exclusive reservation end"},{"function":"wm_header","local":"v16","new_line":"  v16:u64 = const() {\\"value\\":329}","new_literal":"329","old_line":"  v16:u64 = const() {\\"value\\":258}","old_literal":"258","original_line":132,"reason":"reservation pages"},{"function":"wm_e820_prepare","local":"pages","new_line":"  pages:u64 = const() {\\"value\\":329}","new_literal":"329","old_line":"  pages:u64 = const() {\\"value\\":258}","old_literal":"258","original_line":163,"reason":"entire enlarged E820 coverage request"},{"function":"wm_reservation_prepare","local":"pages","new_line":"  pages:u64 = const() {\\"value\\":329}","new_literal":"329","old_line":"  pages:u64 = const() {\\"value\\":258}","old_literal":"258","original_line":189,"reason":"entire enlarged reservation request"},{"function":"wm_protocol_result","local":"pages","new_line":"  pages:u64 = const() {\\"value\\":329}","new_literal":"329","old_line":"  pages:u64 = const() {\\"value\\":258}","old_literal":"258","original_line":306,"reason":"exact successful provider reply page count"},{"function":"wm_publish","local":"magic","new_line":"  magic:u64 = const() {\\"value\\":3552556369813195592}","new_literal":"3552556369813195592","old_line":"  magic:u64 = const() {\\"value\\":3544417922787330888}","old_literal":"3544417922787330888","original_line":332,"reason":"distinct range-specific record magic HKD327M1"},{"function":"wm_record_header","local":"v2","new_line":"  v2:u64 = const() {\\"value\\":3552556369813195592}","new_literal":"3552556369813195592","old_line":"  v2:u64 = const() {\\"value\\":3544417922787330888}","old_literal":"3544417922787330888","original_line":341,"reason":"reject old or foreign record identifier"}],"function_names":["native_default_task_workspace_admit","native_default_task_workspace_check","wm_admit_shape","wm_check_shape","wm_build","wm_copy_boot","wm_header","wm_e820_prepare","wm_reservation_prepare","wm_e820_run","wm_e820_invoke","wm_reservation_run","wm_reservation_invoke","wm_protocol_result","wm_record_error","wm_publish","wm_record_header","wm_fresh","wm_boot_valid","wm_read_n","wm_word","wm_work_word","wm_put","wm_clear","wm_copy","wm_equal"],"functions":26,"original":{"bytes":38130,"git_blob_sha":"364a969234f02b7b1ad8afad8406e64f5214bc42","sha256":"5dcf845ad4698685c0b9fc055e77bc38483063aee64b2354dd135e0057c9650b"},"renames":{"native_default_task_workspace_admit":"native_directory_workspace327_admit","native_default_task_workspace_check":"native_directory_workspace327_check","wm_admit_shape":"dwm327_admit_shape","wm_boot_valid":"dwm327_boot_valid","wm_build":"dwm327_build","wm_check_shape":"dwm327_check_shape","wm_clear":"dwm327_clear","wm_copy":"dwm327_copy","wm_copy_boot":"dwm327_copy_boot","wm_e820_invoke":"dwm327_e820_invoke","wm_e820_prepare":"dwm327_e820_prepare","wm_e820_run":"dwm327_e820_run","wm_equal":"dwm327_equal","wm_fresh":"dwm327_fresh","wm_header":"dwm327_header","wm_protocol_result":"dwm327_protocol_result","wm_publish":"dwm327_publish","wm_put":"dwm327_put","wm_read_n":"dwm327_read_n","wm_record_error":"dwm327_record_error","wm_record_header":"dwm327_record_header","wm_reservation_invoke":"dwm327_reservation_invoke","wm_reservation_prepare":"dwm327_reservation_prepare","wm_reservation_run":"dwm327_reservation_run","wm_word":"dwm327_word","wm_work_word":"dwm327_work_word"},"role":"memory","source":"src/default_task_workspace_memory.hepta","target":"src/directory_workspace327_memory.hepta"}}')
ABI_PINS = json.loads('{"claim":{"bytes":2631,"git_blob_sha":"cc66e9c686d7889a36702dee5bd09c39d7ae887a","path":"compatibility/disk-init-workspace-claim-abi.json","sha256":"22238b75864ec525124a2ffbfe339d5ec9c4618b6fe2c2baaffd1634dd5bd7dd"},"mapping":{"bytes":44219,"git_blob_sha":"bd941a21d4e0f199534832d107bea08aaf756c91","path":"compatibility/default-task-workspace-mapping-abi.json","sha256":"3fb3598a80648fdce88519ae29df0ae470145096f31c3fc9641d991cd3b1045f"},"memory":{"bytes":34135,"git_blob_sha":"d56fd8c6da2b236e30579f3b388eea2b22479341","path":"compatibility/default-task-workspace-memory-abi.json","sha256":"0b9dcea200c6f0b8c6a1413d3c247d6cf68afb4decac44eb2c34e80f0969445c"}}')
GEOMETRY = json.loads('{"global_guard_words":[1567,1895],"global_payload_words":[1568,1895],"leaf_flags":"0x8000000000000003","logical_owner_bytes":1336192,"logical_owner_end":7758720,"low_pt_guards":[31,359],"low_pt_payload":[32,359],"lower_guard":[6418432,6422528],"payload_base":6422528,"payload_bytes":1339392,"payload_end":7761920,"payload_pages":327,"reservation_base":6418432,"reservation_bytes":1347584,"reservation_end":7766016,"reservation_pages":329,"snapshot_lower_guard":8384512,"table_words":3072,"tail_padding_bytes":3200,"upper_guard":[7761920,7766016]}')

IDENTIFIER = re.compile(r"\b[A-Za-z_][A-Za-z_0-9]*\b")
FUNCTION = re.compile(r"(?m)^fn ([A-Za-z_][A-Za-z_0-9]*)\(")
CALL = re.compile(r'\{"function":"([A-Za-z_][A-Za-z_0-9]*)"\}')
IMPORT = re.compile(r"(?m)^import ([A-Za-z_][A-Za-z_0-9]*)\(")
REMAINING = [
    "This is a source derivation; compiler, object, native, stack, and guest qualification are absent.",
    "Ordinary memory admission checks data; it does not authenticate boot origin or provide physical ownership.",
    "Claim requires separately authorized backing for all 327 payload pages, exclusive lifetime, and disjoint roots.",
    "Mapping prepares INITIAL-phase table data retaining original loader aliases. Activation requires POST-RETIREMENT inputs with those aliases absent. These outputs cannot be directly chained or relabelled.",
    "A separately bound 327-page retirement, both-domain mapping, lease, rollback, and lifecycle protocol is still required.",
    "Both original task roots and all 3072 words per root must be independently tied to actual hardware state.",
    "The directory owner receives exactly 1336192 bytes; page padding is not part of its ABI.",
    "Resident usercopy numeric bounds are unchanged; the external workspace cannot replace its resident stage, plan, or owners.",
    "No old 256-page receipt, compiler qualification, guest result, or default-image status applies to these new sources.",
]


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def identity(raw: bytes) -> dict:
    return {
        "bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "git_blob_sha": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(),
    }


def pinned(raw: bytes, expected: dict, label: str) -> None:
    require(identity(raw) == {key: expected[key] for key in ("bytes", "sha256", "git_blob_sha")},
            "Pinned complete bytes differ: " + label)


def split_source(raw: bytes) -> tuple[str, list[tuple[str, str]]]:
    require(b"\r" not in raw and b"\0" not in raw, "Noncanonical source bytes")
    text = raw.decode("utf-8")
    starts = list(FUNCTION.finditer(text))
    require(bool(starts), "No function definitions")
    names = [match.group(1) for match in starts]
    require(len(set(names)) == len(names), "Duplicate function name")
    prefix = text[:starts[0].start()]
    blocks = []
    for index, match in enumerate(starts):
        end = starts[index + 1].start() if index + 1 < len(starts) else len(text)
        block = text[match.start():end]
        require(len(re.findall(r"(?m)^end$", block)) == 1 and
                block.rstrip("\n").endswith("\nend"),
                "Malformed complete function extent: " + match.group(1))
        blocks.append((match.group(1), block))
    require(prefix + "".join(block for _, block in blocks) == text, "Incomplete source partition")
    return prefix, blocks


def rename(text: str, mapping: dict[str, str]) -> str:
    return IDENTIFIER.sub(lambda match: mapping.get(match.group(), match.group()), text)


def replace_exact_line(block: str, before: str, after: str, label: str) -> str:
    lines = block.splitlines(keepends=True)
    target = before + "\n"
    require(lines.count(target) == 1, "Exact edit site missing or ambiguous: " + label)
    return "".join(after + "\n" if line == target else line for line in lines)


def validate_original(role: str, raw: bytes) -> tuple[str, list[tuple[str, str]]]:
    spec = SPECS[role]
    pinned(raw, spec["original"], spec["source"])
    prefix, blocks = split_source(raw)
    require([name for name, _ in blocks] == spec["function_names"], "Original function inventory differs")
    imports = IMPORT.findall(prefix)
    require(len(set(imports)) == len(imports), "Duplicate import")
    closed = set(spec["function_names"]) | set(imports)
    require(set(CALL.findall(raw.decode())).issubset(closed), "Unbound original call")
    names = spec["renames"]
    require(set(names).issubset(closed), "Rename touches an unknown symbol")
    all_targets = [names.get(name, name) for name in closed]
    require(len(set(all_targets)) == len(all_targets), "Symbol rename collision")
    return prefix, blocks


def derive(role: str, original: bytes) -> bytes:
    prefix, blocks = validate_original(role, original)
    spec = SPECS[role]
    result = []
    for name, block in blocks:
        for edit in spec["edits"]:
            if edit["function"] == name:
                block = replace_exact_line(block, edit["old_line"], edit["new_line"],
                                           role + ":" + name + ":" + edit["local"])
        result.append(rename(block, spec["renames"]))
    candidate = (rename(prefix, spec["renames"]) + "".join(result)).encode()
    verify_inverse(role, original, candidate)
    return candidate


def verify_inverse(role: str, original: bytes, candidate: bytes) -> dict:
    """Reject every unlisted mutation, including edits at equal-valued sites."""
    original_prefix, original_blocks = validate_original(role, original)
    candidate_prefix, candidate_blocks = split_source(candidate)
    spec = SPECS[role]
    mapping = spec["renames"]
    inverse = {new: old for old, new in mapping.items()}
    expected_names = [mapping.get(name, name) for name, _ in original_blocks]
    require([name for name, _ in candidate_blocks] == expected_names,
            "Derived function inventory differs: " + role)
    require(candidate_prefix == rename(original_prefix, mapping), "Derived profile/import/export header differs")
    recovered = []
    comparisons = []
    for (old_name, old_block), (new_name, new_block) in zip(original_blocks, candidate_blocks):
        restored = rename(new_block, inverse)
        edits = [edit for edit in spec["edits"] if edit["function"] == old_name]
        for edit in edits:
            restored = replace_exact_line(restored, edit["new_line"], edit["old_line"],
                                          role + ":" + old_name + ":" + edit["local"])
        require(restored == old_block, "Complete function inverse differs: " + old_name)
        recovered.append(restored)
        comparisons.append({
            "original": old_name,
            "derived": new_name,
            "literal_edit_count": len(edits),
            "original_bytes": len(old_block.encode()),
            "original_sha256": hashlib.sha256(old_block.encode()).hexdigest(),
            "complete_inverse_equal": True,
        })
    inverse_bytes = (rename(candidate_prefix, inverse) + "".join(recovered)).encode()
    require(inverse_bytes == original, "Complete source inverse differs")
    return {
        "original": identity(original),
        "derived": identity(candidate),
        "function_count": len(comparisons),
        "literal_edit_count": sum(item["literal_edit_count"] for item in comparisons),
        "complete_source_inverse_equal": True,
        "functions": comparisons,
    }


def original_abi(role: str, root: Path) -> dict:
    pin = ABI_PINS[role]
    raw = (root / pin["path"]).read_bytes()
    pinned(raw, pin, pin["path"])
    return json.loads(raw)


def typed_interface(source: bytes) -> tuple[dict, list[dict]]:
    text = source.decode()
    exports_line = re.search(r"(?m)^exports\(([^)]*)\)$", text)
    require(exports_line is not None, "Missing public export declaration")
    names = exports_line.group(1).split(",")
    functions = {}
    for match in re.finditer(
            r"(?m)^fn (\w+)\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\) entry\(\w+\)$", text):
        name, args, result, effects = match.groups()
        functions[name] = {
            "arguments": args.split(",") if args else [],
            "result": result,
            "effects": effects.split(",") if effects else [],
        }
    require(set(names).issubset(functions), "Public signature missing")
    exports = {name: functions[name] for name in names}
    imports = []
    for match in re.finditer(r"(?m)^import (\w+)\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\)$", text):
        name, args, result, effects = match.groups()
        imports.append({"symbol": name, "parameters": args.split(",") if args else [],
                        "result": result, "effects": effects.split(",") if effects else []})
    return exports, imports


def geometry_check() -> None:
    g = GEOMETRY
    require(g["payload_pages"] == 327 and g["logical_owner_bytes"] == 1336192,
            "Frozen owner geometry differs")
    require((g["logical_owner_bytes"] + 4095) // 4096 == g["payload_pages"], "Wrong page rounding")
    require(g["payload_bytes"] == g["payload_pages"] * 4096, "Payload extent mismatch")
    require(g["payload_base"] + g["payload_bytes"] == g["payload_end"], "Payload end mismatch")
    require(g["payload_base"] + g["logical_owner_bytes"] == g["logical_owner_end"], "Logical end mismatch")
    require(g["payload_end"] - g["logical_owner_end"] == g["tail_padding_bytes"] == 3200,
            "Padding mismatch")
    require(g["reservation_base"] == g["payload_base"] - 4096 and
            g["reservation_end"] == g["payload_end"] + 4096, "Guards missing")
    require(g["reservation_pages"] == g["payload_pages"] + 2 == 329 and
            g["reservation_bytes"] == g["reservation_pages"] * 4096 ==
            g["reservation_end"] - g["reservation_base"], "Reservation mismatch")
    require(g["global_payload_words"] == [1568, 1568 + 327] and
            g["low_pt_payload"] == [32, 32 + 327], "Table payload bounds mismatch")
    require(g["global_guard_words"] == [1567, 1895] and g["low_pt_guards"] == [31, 359],
            "Table guard bounds mismatch")
    require(g["global_payload_words"][1] < g["table_words"] == 3072 and
            g["low_pt_payload"][1] < 512 and
            g["reservation_end"] < g["snapshot_lower_guard"], "Neighbor range collision")


def contract(role: str, source: bytes, inverse: dict, sources: dict[str, bytes], root: Path) -> dict:
    spec = SPECS[role]
    exports, imports = typed_interface(source)
    out = {
        "schema": "heptakernel.directory-workspace327-" + role + "-abi.v1",
        "status": "SOURCE_ONLY",
        "source": spec["target"],
        "source_identity": identity(source),
        "profile": source.decode().splitlines()[0].split()[1],
        "exports": exports,
        "imports": imports,
        "geometry": copy.deepcopy(GEOMETRY),
        "derivation": {
            "source_commit": SOURCE_COMMIT,
            "original_source": spec["source"],
            "original_identity": spec["original"],
            "symbol_renames": spec["renames"],
            "exact_allowed_literal_edits": spec["edits"],
            "complete_inverse": inverse,
        },
        "qualification": {
            "actual_hia_compiler_processes": 0,
            "actual_native_calls": 0,
            "actual_guest_executions": 0,
            "default_runtime_integrated": False,
            "compiler_locks_modified": False,
            "source_inverse_is_not_runtime_qualification": True,
        },
        "remaining_obligations": REMAINING,
    }
    if role in ABI_PINS:
        out["upstream_abi"] = dict(ABI_PINS[role], source_commit=SOURCE_COMMIT)
    if role == "memory":
        old = original_abi(role, root)
        lengths = [[16384, 24576], [16384, 24576, 24576]]
        for entry, roots in zip(exports.values(), lengths):
            entry["exact_root_bytes"] = roots
            entry["register_words"] = 2 * len(roots)
        record = copy.deepcopy(old["record"])
        record.update(magic_ascii="HKD327M1", magic_u64=str(int.from_bytes(b"HKD327M1", "little")))
        record["valid_header_fixed_words"]["0"] = record["magic_u64"]
        header = dict(record["header_words"])
        header[24] = "candidate payload bytes1339392"
        header[40] = "reservation exclusive end7766016"
        header[48] = "reservation page count329"
        record["header_words"] = [[offset, header[offset]] for offset, _ in record["header_words"]]
        out["record"] = record
        out["provider_requests"] = {
            "e820": {
                "symbol": "boot_native_e820", "request_region": [16640, 3096],
                "reply_region": [19736, 16], "unused_region": [19752, 16],
                "header": ["reservation_base6418432", "pages329", "M"],
                "actual_bytes": "24 + 24*M", "records": "complete boot[3800:3800+24*M]",
                "success_reply": [0, 329],
            },
            "reservation": {
                "symbol": "boot_native_reservation", "request_region": [19768, 1072],
                "reply_region": [20840, 16], "unused_region": [20856, 16],
                "header": ["reservation_base6418432", "pages329", "reserved_prefix_pages0", "module_count+1"],
                "actual_bytes": "32 + 16*(module_count+1)",
                "records": "complete boot[10016:10016+16*(module_count+1)]",
                "success_reply": [0, 329],
            },
            "priority": "E820 first; any nonzero status short-circuits reservation.",
            "required_provider_objects": [
                {key: provider[key] for key in (
                    "public_export", "arguments", "result", "effects", "original",
                    "adapted_source", "source", "source_adaptation")}
                for provider in old["imports"]
            ],
        }
        out["returns"] = copy.deepcopy(old["returns"])
        out["returns"]["added_success_protocol_check"] = (
            "Require complete provider success reply [0,329]; preserve original nonzero u32 classification and priority.")
        out["caller_requirements"] = old["caller_requirements"]
        out["physical_payload_dereferenced"] = False
        out["full_original_boot_header_validation_preserved"] = True
    elif role == "claim":
        old = original_abi(role, root)
        next(iter(exports.values())).update(exact_root_bytes=[16384, 24640, 1339392], register_words=6)
        out["control_words"] = old["control_words"]
        out["phases"] = old["phases"]
        out["control_header_bytes"] = 64
        out["admission_record"] = {"offset": 64, "bytes": 24576, "magic_ascii": "HKD327M1"}
        out["header_admission"] = old["header_admission"]
        out["status_semantics"] = old["status_semantics"]
        out["publication"] = (
            "Zero all 1339392 payload bytes, including the 3200-byte page tail; then generation=1, zeroed_bytes=1339392, "
            "physical base and rounded extent, phase=3, retained=1 last. This ordinary store ordering is not a physical lease.")
        out["provider"] = {
            "symbol": "native_directory_workspace327_admit",
            "source": SPECS["memory"]["target"],
            "identity": identity(sources["memory"]),
        }
        out["returns"] = {
            "shape_refusal_u64": old["shape_refusal_u64"],
            "nonfresh_refusal_u64": old["nonfresh_refusal_u64"],
            "import_refusal": "Save and return the full imported u64; only zero permits payload writes.",
            "success": "0",
        }
        out["owner_subview"] = {
            "offset": 0, "bytes": 1336192, "padding": [1336192, 1339392],
            "directory_owner_must_not_receive_rounded_length": True,
        }
        out["no_reset_or_reclaim_entry"] = True
    elif role == "mapping":
        old = original_abi(role, root)
        for entry in exports.values():
            entry.update(exact_root_bytes=[221696, 271104, 24576], register_words=6)
        out["input"] = old["input"]
        record = copy.deepcopy(old["record"])
        record.update(magic_ascii="HKD327P1", magic_u64=str(int.from_bytes(b"HKD327P1", "little")))
        replacements = {0: record["magic_u64"], 7: "327", 9: "7761920", 11: "7766016", 23: "359"}
        for word in record["header_words"]:
            if word["index"] in replacements:
                word["value"] = replacements[word["index"]]
        out["record"] = record
        out["mapping_relation"] = {
            "domain_words_per_task": 3072, "complete_words_both_tasks": 6144,
            "changed_words_per_task": 327, "preserved_words_per_task": 2745,
            "changed": "For 1568 <= i < 1895 only: (6422528 + (i-1568)*4096) | 0x8000000000000003.",
            "preserved": "Every other word equals the same word of the complete already admitted original initial image.",
            "both_guard_words_zero": True, "all_parents_preserved": True,
            "all_original_17_patches_preserved": True, "original_loader_aliases_preserved": True,
            "physical_addresses_are_data": True, "initial_stage_only": True,
            "no_actual_install_or_cr3_write": True,
        }
        out["original_domain_checker"] = copy.deepcopy(old["imports"][0])
        out["original_domain_checker"]["static_call_sites"] = ["dwp327_paging0", "dwp327_paging1"]
        out["workspace_checker"] = {
            "symbol": "native_directory_workspace327_check",
            "source": SPECS["memory"]["target"],
            "identity": identity(sources["memory"]),
            "exact_root_bytes": [16384, 24576, 24576],
        }
        out["returns"] = old["returns"]
        out["mutation"] = copy.deepcopy(old["mutation"])
        out["mutation"]["ramwork"] = (
            "Owned mutable scratch passed to native_directory_workspace327_check; retain complete after-bytes on success and refusal.")
        out["caller_requirements"] = old["caller_requirements"]
    else:
        exports["f0"].update(register_words=4, argument_kind="four scalar u64 physical addresses/bound")
        out["activation_phase"] = "Post-retirement only; before/root must have loader words1552..1556 and guards1567/1895 absent."
        out["geometry_preconditions"] = {
            "three_pairwise_disjoint_table_extents_bytes": 24576,
            "table_addresses_page_aligned": True,
            "resident_end_page_aligned": True,
            "resident_end_max": 6152192,
            "table_ranges_within_original_resident_bounds": True,
        }
        out["preserved_hardware_guards"] = {
            "IF_clear": True, "cr3_equals_root": True, "cr0_required_mask": "2147549185",
            "cr4_mask": "135328", "cr4_required_value": "32", "efer_msr": "3221225600",
            "efer_required_mask": "3328", "all_original_parent_word_checks": True,
            "full_3072_word_current_before_candidate_preflight": True,
            "original_accessed_dirty_comparison_rules": True,
        }
        out["installation"] = {
            "range_global_words": [1568, 1895],
            "word_formula": "(6422528 + (index-1568)*4096) | 0x8000000000000003",
            "atomic_operation": "cmpxchg64 from0 to exact mapped leaf",
            "failure_rollback": "Only the actual already installed prefix; exact leaf-to-zero cmpxchg, mfence, CR3 reload and readback.",
            "success_flush": "mfence, CR3 reload and readback",
            "f0_symbol_retained_for_original_privileged_profile": True,
            "no_owner_call_or_lease_publication": True,
        }
        out["returns"] = {
            "0": "all 327 leaves installed and reload readback matched",
            "6": "invalid numeric geometry or machine mode",
            "9": "stale current state, or fully successful rollback after lost install CAS",
            "10": "before/candidate table mismatch",
            "13": "rollback or CR3 reload/readback could not prove clean state",
            "16": "IF is enabled",
        }
    return out


def encode_json(value: dict) -> bytes:
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def build(root: Path = ROOT) -> tuple[dict[str, bytes], dict]:
    root = Path(root)
    geometry_check()
    originals = {role: (root / spec["source"]).read_bytes() for role, spec in SPECS.items()}
    sources = {role: derive(role, originals[role]) for role in SPECS}
    results = {}
    details = {}
    for role, source in sources.items():
        spec = SPECS[role]
        inverse = verify_inverse(role, originals[role], source)
        abi = contract(role, source, inverse, sources, root)
        results[spec["target"]] = source
        results["compatibility/directory-workspace327-" + role + "-abi.json"] = encode_json(abi)
        details[role] = inverse
    report = {
        "schema": "heptakernel.directory-workspace327-source-check.v1",
        "status": "PASS",
        "source_commit": SOURCE_COMMIT,
        "scope": "source authoring and full-byte inverse only",
        "geometry": GEOMETRY,
        "modules": details,
        "original_function_count": sum(item["function_count"] for item in details.values()),
        "literal_edit_count": sum(item["literal_edit_count"] for item in details.values()),
        "actual_hia_compiler_processes": 0, "actual_native_calls": 0, "actual_guest_executions": 0,
        "default_runtime_integrated": False,
        "remaining_obligations": REMAINING,
    }
    require(report["original_function_count"] == 73 and report["literal_edit_count"] == 22,
            "Frozen whole-source edit accounting differs")
    return results, report


def check(root: Path = ROOT) -> dict:
    root = Path(root)
    outputs, report = build(root)
    for path, expected in outputs.items():
        require((root / path).read_bytes() == expected, "Generated source/ABI differs: " + path)
    report["outputs"] = {path: identity(raw) for path, raw in outputs.items()}
    return report


def write(root: Path = ROOT) -> dict:
    root = Path(root)
    outputs, _ = build(root)
    for path, raw in outputs.items():
        destination = root / path
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(raw)
    return check(root)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="Write only the eight additive source/ABI outputs")
    parser.add_argument("--check", action="store_true", help="Check all pinned originals and exact generated outputs (default)")
    args = parser.parse_args()
    require(not (args.write and args.check), "--write and --check are mutually exclusive")
    report = write() if args.write else check()
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
