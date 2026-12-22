#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Extract only the pure full-u64 FD-number predicate from the pinned stat owner."""
from __future__ import annotations
import argparse
import copy
import hashlib
import json
import re
from pathlib import Path

if not __debug__:
    raise RuntimeError("Optimized Python cannot run source qualification")

ROOT = Path(__file__).resolve().parents[1]
PARENT_SOURCE = "src/ext2_dir_fd_stat_owner_v1.hepta"
PARENT_ABI = "compatibility/native-ext2-dir-fd-stat-owner-v1-abi.json"
SOURCE_REL = "src/ext2_dir_fd_stat_owner_stack_v1.hepta"
ABI_REL = "compatibility/native-ext2-dir-fd-stat-owner-stack-v1-abi.json"
SOURCE = ROOT / SOURCE_REL
ABI = ROOT / ABI_REL
EXPORTS = ["native_ext2_dir_fd_init", "native_ext2_dir_fd_open", "native_ext2_dir_fd_dispatch"]
IMPORTS = ["native_ext2_dir_linear", "native_ext2_dir_emit_batch"]
AUTHOR_REL = "tools/author_ext2_dir_fd_stat_owner_stack_v1.py"
TEST_REL = "tests/test_author_ext2_dir_fd_stat_owner_stack_v1.py"
DOC_REL = "docs/native-ext2-dir-fd-stat-owner-stack-v1.md"
DISPATCH = "native_ext2_dir_fd_dispatch"
PREDICATE = "dfo_fd_number_known_stack_v1"
PARENT_COMMIT = "fc422a8e18893b08ff3708b12af487504cb3dc4f"
PINS = {
    "compatibility/native-ext2-dir-fd-stat-owner-v1-abi.json": {
        "bytes": 15719,
        "git_blob": "133a558cee4d0b426d96cd04dd106d16b4504ca8",
        "sha256": "152baa3bcaa130ebd311c3150cc54a01141b6a5e22e04fcdcf031fb4f26be3c0"
    },
    "src/ext2_dir_fd_stat_owner_v1.hepta": {
        "bytes": 218788,
        "git_blob": "968c6d28b15852cf169bfad3a0497854e354d4dd",
        "sha256": "3dabfe16902d1d147d492ae5c05cd697fbd3c89892543a3e7e31c87c9301036b"
    },
    "tools/author_ext2_dir_fd_stat_owner_v1.py": {
        "bytes": 24347,
        "git_blob": "becf56a33671b802258bb7875f774d9740b6b480",
        "sha256": "796c471f12ea7f41df0369bf5b002e8d378709164aa43c0f9fc9d5edb600c2f0"
    }
}
BLOCK = "block fd_number(fd_number_image:readbuf,fd_number_context:mutbuf,fd_number_output:mutbuf,fd_number_number:u64)\n"
BRANCH = "  branch v146 lookup(fd_number_image,fd_number_context,fd_number_output,fd_number_number) nosys()\n"
CALL = '  v146:bool = call(fd_number_number) {"function":"dfo_fd_number_known_stack_v1"}\n'
HEADER = "fn dfo_fd_number_known_stack_v1(fd_number_number:u64) -> (bool) effects() entry(start)\nblock start(fd_number_number:u64)\n"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def git(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()


def identity(raw):
    return {"bytes": len(raw), "sha256": sha(raw), "git_blob": git(raw)}


def validate_inputs(inputs):
    require(set(inputs) == set(PINS), "Pinned input inventory differs")
    for path, want in PINS.items():
        require(identity(inputs[path]) == want, "Pinned parent differs: " + path)


def read_inputs(root=ROOT):
    inputs = {path: (Path(root) / path).read_bytes() for path in PINS}
    validate_inputs(inputs)
    return inputs


def functions(source):
    matches = list(re.finditer(r"^fn ([A-Za-z0-9_]+)\([^\n]*\n[\s\S]*?^end\n", source, re.M))
    result = {m[1]: m[0] for m in matches}
    require(len(result) == len(matches), "Duplicate HIA function")
    require(list(result) == re.findall(r"^fn ([A-Za-z0-9_]+)\(", source, re.M),
            "Incomplete HIA function")
    return result


def original_expression(parent_dispatch):
    require(parent_dispatch.count(BLOCK) == parent_dispatch.count(BRANCH) == 1,
            "Predicate anchors are not unique")
    start = parent_dispatch.index(BLOCK) + len(BLOCK)
    finish = parent_dispatch.index(BRANCH, start)
    body = parent_dispatch[start:finish]
    lines = body.splitlines()
    names = re.findall(r"^  ([A-Za-z0-9_]+):[a-z0-9]+ =", body, re.M)
    require(len(lines) == len(names) == 32 and names[0] == "v115" and names[-1] == "v146",
            "Unexpected original predicate definitions")
    operations = re.findall(r"= ([A-Za-z0-9_.]+)\(", body)
    require(set(operations) == {"const", "compare.eq", "bool.or"}, "Predicate is not pure")
    captures = set()
    for arguments in re.findall(r"= [A-Za-z0-9_.]+\(([^)]*)\)", body):
        captures.update(x.strip() for x in arguments.split(",") if x.strip() and x.strip() not in names)
    require(captures == {"fd_number_number"}, "Predicate has unexpected captures")
    require(all(":" in line and line.startswith("  ") for line in lines), "Unexpected predicate syntax")
    return body


def predicate_function(expression):
    return HEADER + expression + "  ret(v146)\nend\n"


def derive_source(inputs):
    validate_inputs(inputs)
    parent = inputs[PARENT_SOURCE].decode("utf-8")
    old = functions(parent)
    require(len(old) == 121 and PREDICATE not in old, "Parent function inventory differs")
    expression = original_expression(old[DISPATCH])
    require(old[DISPATCH].count(expression) == 1, "Predicate expression not unique")
    changed = old[DISPATCH].replace(expression, CALL, 1)
    require(parent.count(old[DISPATCH]) == 1, "Dispatcher not unique")
    source = parent.replace(old[DISPATCH], changed + predicate_function(expression), 1)
    require(len(functions(source)) == 122, "Candidate function count differs")
    return source.encode()


def restore_parent(candidate, inputs):
    validate_inputs(inputs)
    parent = inputs[PARENT_SOURCE].decode("utf-8")
    original = functions(parent)
    source = candidate.decode("utf-8")
    actual = functions(source)
    require(set(actual) == set(original) | {PREDICATE}, "Candidate function inventory differs")
    expression = original_expression(original[DISPATCH])
    helper = predicate_function(expression)
    require(actual[PREDICATE] == helper and source.count(helper) == 1,
            "Private pure predicate differs")
    for name, body in original.items():
        if name != DISPATCH:
            require(actual[name] == body, "Untouched complete function differs: " + name)
    dispatcher = actual[DISPATCH]
    require(dispatcher.count(CALL) == 1, "Dispatcher predicate call differs")
    require(dispatcher.count(BRANCH) == 1, "Original errno branch differs")
    restored_dispatch = dispatcher.replace(CALL, expression, 1)
    require(restored_dispatch == original[DISPATCH], "Complete dispatcher inverse differs")
    restored = source.replace(helper, "", 1).replace(dispatcher, restored_dispatch, 1)
    require(restored.encode() == inputs[PARENT_SOURCE], "Complete source inverse differs")
    return restored.encode()


def source_block(function, name):
    matches = list(re.finditer(r"^block ([A-Za-z0-9_]+)\([^\n]*\)\n", function, re.M))
    for i, match in enumerate(matches):
        if match[1] == name:
            end = matches[i + 1].start() if i + 1 < len(matches) else function.rfind("end\n")
            return function[match.end():end]
    raise ValueError("Missing block " + name)


def compared_constants(block, number):
    constants = {}
    for name, text in re.findall(r"^  (\w+):u64 = const\(\) (\{[^\n]+\})$", block, re.M):
        value = json.loads(text)["value"]
        require(type(value) is int and 0 <= value < 1 << 64, "Non-u64 predicate constant")
        constants[name] = value
    result = []
    for left, right in re.findall(r"compare\.eq\((\w+),(\w+)\)", block):
        if left == number and right in constants:
            result.append(constants[right])
        elif right == number and left in constants:
            result.append(constants[left])
    require(result and len(result) == len(set(result)), "Unexpected classifier constant set")
    return result


def dispatch_classes(inputs):
    parent = functions(inputs[PARENT_SOURCE].decode())[DISPATCH]
    lifecycle = compared_constants(source_block(parent, "number"), "v104")
    replacement = compared_constants(source_block(parent, "replace_number"), "replace_number_number")
    fd = compared_constants(original_expression(parent), "fd_number_number")
    groups = [set(lifecycle), set(replacement), set(fd)]
    require(all(not groups[i] & groups[j] for i in range(3) for j in range(i)), "Overlapping dispatch classes")
    accepted = sorted(set().union(*groups))
    return {"lifecycle": lifecycle, "replacement": replacement, "descriptor": fd,
            "accepted": accepted, "accepted_count": len(accepted),
            "full_u64_domain_size": 1 << 64, "other_value_count": (1 << 64) - len(accepted),
            "number_truncation_added": False}


def abi_document(inputs):
    validate_inputs(inputs)
    abi = copy.deepcopy(json.loads(inputs[PARENT_ABI]))
    previous_derivation = abi.pop("derived_from")
    abi["schema"] = "heptakernel.native-ext2-dir-fd-stat-owner-stack-v1-abi.v1"
    abi["ancestor_derivation"] = previous_derivation
    abi["derived_from"] = {
        "source": PARENT_SOURCE, "source_identity": PINS[PARENT_SOURCE],
        "abi": PARENT_ABI, "abi_identity": PINS[PARENT_ABI],
        "commit": PARENT_COMMIT,
        "preserved_complete_functions": 120,
        "complete_dispatch_inverse_required": True,
        "complete_module_inverse_required": True,
        "inverse": "Replace the single private predicate call with the exact original32 statements; remove the private predicate function.",
        "unchanged_exports_imports_shapes": True,
    }
    abi["stack_source_split"] = {
        "private_function": PREDICATE, "parameter": "u64 full syscall number",
        "result": "bool", "effects": [], "source_capture": "fd_number_number",
        "original_statement_count": 32, "caller_definitions_removed": 31,
        "original_final_branch_preserved": True,
        "original_error_precedence_preserved": True,
        "getdents_function_unchanged": True,
        "other_120_complete_functions_unchanged": True,
        "dispatch_classes": dispatch_classes(inputs),
        "machine_stack_reduction_measured": False,
        "candidate_machine_code_required": True,
        "no_stack_budget_or_verifier_change": True,
        "ordinary_standalone_policy": {"capacity_bytes": 65536,
            "minimum_capacity_multiple": 3, "reserve_bytes": 4096},
        "qualification_boundary": "Source-only derivation; no compiled stack, host subject, privileged, guest or default-image qualification.",
    }
    return abi


def abi_bytes(inputs):
    return (json.dumps(abi_document(inputs), sort_keys=True, indent=2) + "\n").encode()


def source_paths(root=ROOT):
    return [Path(root) / path for path in sorted(
        set(PINS) | {SOURCE_REL, ABI_REL, AUTHOR_REL, TEST_REL, DOC_REL})]


def verify_candidate(source, abi, inputs):
    restore_parent(source, inputs)
    require(source == derive_source(inputs), "Generated source differs")
    require(abi == abi_bytes(inputs), "Generated ABI differs")
    old = functions(inputs[PARENT_SOURCE].decode())
    report = {
        "schema": "heptakernel.dir-fd-stat-owner-stack-source-derivation.v1",
        "status": "SOURCE_ONLY",
        "source": {"path": SOURCE_REL, **identity(source)},
        "abi": {"path": ABI_REL, **identity(abi)},
        "parent_commit": PARENT_COMMIT,
        "parents": copy.deepcopy(PINS),
        "whole_parent_source_restored": identity(inputs[PARENT_SOURCE]),
        "complete_dispatch_restored": identity(old[DISPATCH].encode()),
        "original_function_count": len(old),
        "candidate_function_count": len(old) + 1,
        "changed_existing_functions": [DISPATCH],
        "added_private_functions": [PREDICATE],
        "unchanged_complete_functions": {
            name: identity(body.encode()) for name, body in old.items() if name != DISPATCH
        },
        "dispatch_classes": dispatch_classes(inputs),
        "capture": ["fd_number_number:u64"],
        "pure_predicate_statement_count": 32,
        "caller_definitions_removed": 31,
        "getdents_second_step_applied": False,
        "new_hia_compilers": 0, "new_native_gates": 0, "new_subject_calls": 0,
        "new_privileged_operations": 0, "new_guest_executions": 0,
        "measured_stack_reduction_bytes": None,
    }
    require(json.loads(json.dumps(report)) == report, "Derivation report is not JSON stable")
    return report


def check(root=ROOT):
    root = Path(root)
    inputs = read_inputs(root)
    report = verify_candidate((root / SOURCE_REL).read_bytes(), (root / ABI_REL).read_bytes(), inputs)
    report["source_inputs"] = {
        str(path.relative_to(root)): identity(path.read_bytes()) for path in source_paths(root)
    }
    require(json.loads(json.dumps(report)) == report, "Checked report is not JSON stable")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--manifest", type=Path)
    args = parser.parse_args()
    if args.write:
        inputs = read_inputs()
        (ROOT / SOURCE_REL).write_bytes(derive_source(inputs))
        (ROOT / ABI_REL).write_bytes(abi_bytes(inputs))
    report = check()
    if args.manifest:
        args.manifest.parent.mkdir(parents=True, exist_ok=True)
        args.manifest.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
