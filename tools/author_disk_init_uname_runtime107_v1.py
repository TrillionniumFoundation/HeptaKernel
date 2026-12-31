#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive uname's callback on the complete runtime105 boot and proof sources."""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import author_disk_init_user_entry_boot_v1 as previous
import author_disk_init_uname_owned_v1_runtime as retained

EXPORT, OWNER = retained.EXPORT, retained.OWNER
BOOT = ROOT / "arch/x86_64/disk_init_uname_runtime107_v1_boot.S"
LINKER = ROOT / "arch/x86_64/disk_init_uname_runtime107_v1_boot.ld.in"
STACK = ROOT / "tools/check_disk_init_uname_runtime107_v1_stack.py"
CALLBACK = ROOT / "tools/check_disk_init_uname_runtime107_v1_callback_stack.py"
MEMORY = ROOT / "tools/disk_init_uname_runtime107_binding_v1.py"
BOOTCALL = ROOT / "tools/disk_init_uname_runtime107_bootcall_v1.py"
OBSERVER = ROOT / "tools/disk_init_uname_runtime107_observer_v1.py"
OLD_CALL, NEW_CALL = retained.OLD_CALL, retained.NEW_CALL
OWNED_SECTION = ".hia.uabi.uname_runtime107_v1"
OWNER_SECTION = ".hia.abi.uname_runtime107_uts_v1"
PINS = {
    "arch/x86_64/disk_init_user_entry_boot_v1.S": "7a86970fd9ef1361a18d3c050841f172b895924bfbaa6b78b5eeed4776af7969",
    "tools/check_disk_init_uname_owned_v1_stack.py": "85e272eca7e6a59842c31780d9b95bbfd77b4d617662ea14a8d9cce6090baa15",
    "tools/check_disk_init_uname_owned_v1_callback_stack.py": "7b30151d576ee3a27ed66171d8c4dc424b867db8407353df7d8b11142a0292e9",
    "tools/disk_init_memory_commit_binding_v1.py": "d908d14ad2556bd51400de35d5bb82acf3ba6df9c68213fe5088509b6d90e68c",
}
identity, require = retained.identity, retained.require
sha = lambda raw: hashlib.sha256(raw).hexdigest()


def transform(raw, replacements):
    """Each edit is cardinality checked and reverses to the complete original."""
    text = raw.decode()
    applied = []
    for before, after, count in replacements:
        require(before != after and count > 0 and text.count(before) == count,
                "Derivation occurrence mismatch: " + before)
        require(after not in text, "Derivation replacement already present: " + after)
        text = text.replace(before, after)
        applied.append((before, after, count))
    restored = text
    for before, after, count in reversed(applied):
        require(restored.count(after) == count, "Derivation inverse occurrence mismatch")
        restored = restored.replace(after, before)
    require(restored.encode() == raw, "Complete source inverse differs")
    return text.encode()


def check_originals():
    previous.check()
    retained.check()
    result = {}
    for relative, digest in PINS.items():
        raw = (ROOT / relative).read_bytes()
        require(sha(raw) == digest, "Pinned original changed: " + relative)
        result[relative] = identity(ROOT / relative)
    return result


def proof(raw, *, callback=False):
    replacements = [
        ("author_disk_init_uname_owned_v1_runtime", "author_disk_init_uname_runtime107_v1", 1),
        ("heptakernel.disk-init-uname-owned-v1-", "heptakernel.disk-init-uname-runtime107-v1-",
         1 if callback else 2),
    ]
    if callback:
        replacements.append(("check_disk_init_uname_owned_v1_stack", "check_disk_init_uname_runtime107_v1_stack", 1))
    else:
        replacements.extend([
            ("len(rows)==len(bound_objects)==103", "len(rows)==len(bound_objects)==107", 1),
            ("full 103-object image", "full 107-object image", 1),
        ])
    return transform(raw, replacements)


def memory_proof(raw):
    """The complete cold-memory proof changes only the selected callback target."""
    return transform(raw, [
        ('CALLS["memory"]=COMMIT_EXPORT',
         'CALLS["memory"]=COMMIT_EXPORT\nCALLS["bridge"]="native_disk_init_uname_frame_v1"', 1),
        ('    expected["memory"]=COMMIT_EXPORT',
         '    expected["memory"]=COMMIT_EXPORT\n    expected["bridge"]="native_disk_init_uname_frame_v1"', 1),
        ('changed_caller_targets=dict(memory=dict(original=native.EXPORTS["memory_admit"],current=COMMIT_EXPORT)),',
         'changed_caller_targets=dict(memory=dict(original=native.EXPORTS["memory_admit"],current=COMMIT_EXPORT),\n            bridge=dict(original=native.EXPORTS["bridge"],current="native_disk_init_uname_frame_v1")),', 1),
        ('all_other_24_original_call_targets_unchanged=True', 'all_other_23_original_call_targets_unchanged=True', 1),
        ('(COMMIT_EXPORT if name=="memory" else target)',
         '(COMMIT_EXPORT if name=="memory" else "native_disk_init_uname_frame_v1" if name=="bridge" else target)', 1),
        ('changed_original_call_targets=["memory"],all_other_24_call_targets_retained=True,',
         'changed_original_call_targets=["memory","bridge"],all_other_23_call_targets_retained=True,', 1),
        ('heptakernel.production-memory-commit-runtime-binding.v1',
         'heptakernel.production-uname-runtime107-memory-binding.v1', 1),
        ('heptakernel.production-paging-config-runtime-binding.memory-commit-cold-v1',
         'heptakernel.production-paging-config-runtime-binding.uname-runtime107-cold-v1', 1),
        ('heptakernel.production-memory-commit-validator-derivation.v1',
         'heptakernel.production-uname-runtime107-memory-validator-derivation.v1', 1),
    ])


def linker_template():
    # These singleton selectors do not cause ld to load an object implicitly
    # before its explicit command-line position. The composer separately proves
    # the complete native image, metadata owners and explicit input order.
    raw = (ROOT / "arch/x86_64/disk_init_boot.ld").read_bytes()
    require(raw.endswith(b"}\n") and b".hia.abi" not in raw and b".hia.uabi" not in raw,
            "Original linker layout changed")
    sections = [
        (".hia.anon_config", "ANON", ".hia.abi"),
        (".hia.paging_config", "PAGING", ".hia.abi"),
        (".hia.memory_commit", "MEMORY", ".hia.abi"),
        (".hia.user_entry", "ENTRY", ".hia.abi"),
        (OWNED_SECTION, "UNAME", ".hia.uabi"),
        (OWNER_SECTION, "UTS", ".hia.abi"),
    ]
    addition = "".join('    ' + name + ' 0 : { KEEP("@' + token + '@"(' + source + ')) } :NONE\n'
                       for name, token, source in sections)
    addition += '    .hia.uabi 0 : { *(.hia.uabi) } :NONE\n'
    addition += '    .hia.abi 0 : { *(.hia.abi) } :NONE\n'
    return raw[:-2] + addition.encode() + b"}\n"


BOOTCALL_ORIGINAL_SHA256 = "588f1d8c8b8f52dcac8e3eaee1d3f5e1efb3c3b9b25680d8925e1395e53f6461"
BOOTCALL_PREFIX = ("#!/usr/bin/env python3\n# SPDX-License-Identifier: GPL-2.0-only\n"
    "\"\"\"Exact runtime105 bootcall proof with explicit 105-to-107 inventory.\"\"\"\n"
    "import sys\nif sys.flags.optimize or not __debug__:\n"
    "    raise SystemExit('Runtime107 bootcall retention requires assertions')\n\n")


def bootcall_proof():
    source = (ROOT / "tools/build_disk_init_user_entry_runtime_v1.py").read_text()
    nodes = [node for node in ast.parse(source).body if isinstance(node, ast.FunctionDef)
             and node.name == "retained_bootcall_aggregate"]
    require(len(nodes) == 1 and not nodes[0].decorator_list, "Original bootcall helper differs")
    original = ast.get_source_segment(source, nodes[0]).encode()
    require(sha(original) == BOOTCALL_ORIGINAL_SHA256, "Original complete bootcall proof changed")
    current = transform(original, [
        ('before["object_inventory_count"] == 104 and after["object_inventory_count"] == 105',
         'before["object_inventory_count"] == 105 and after["object_inventory_count"] == 107', 1),
        ('heptakernel.disk-init-user-entry-retained-bootcall.v1',
         'heptakernel.disk-init-uname-runtime107-retained-bootcall.v1', 1),
    ])
    return BOOTCALL_PREFIX.encode() + current + b"\n"


def observer_proof():
    source = (ROOT / "tools/build_disk_init_uname_owned_v1_runtime.py").read_text()
    nodes = [node for node in ast.parse(source).body if isinstance(node, ast.FunctionDef)
             and node.name == "observer_bytes_binding"]
    require(len(nodes) == 1 and not nodes[0].decorator_list, "Original observer proof differs")
    body = ast.get_source_segment(source, nodes[0]).encode()
    require(sha(body) == "11ed0858f33673488161b10f58a8f5177b9fdc24df021b938a32e463544255a2",
            "Complete observer byte proof changed")
    prefix = ("#!/usr/bin/env python3\n# SPDX-License-Identifier: GPL-2.0-only\n"
        "\"\"\"Complete original observer-byte proof with runtime107 source provenance.\"\"\"\n"
        "import struct\nimport sys\n"
        "if sys.flags.optimize or not __debug__:\n"
        "    raise SystemExit('Runtime107 observer binding requires assertions')\n"
        "import author_disk_init_uname_runtime107_v1 as author\n"
        "from build_disk_init_uname_owned_v1_runtime import native, sha, read_receipt\n\n")
    return prefix.encode() + body + b"\n"


def render():
    check_originals()
    boot = previous.TARGET.read_bytes()
    require(boot.count(OLD_CALL) == 1 and NEW_CALL not in boot, "Expected one original callback target")
    return {
        BOOT: boot.replace(OLD_CALL, NEW_CALL, 1),
        LINKER: linker_template(),
        STACK: proof((ROOT / "tools/check_disk_init_uname_owned_v1_stack.py").read_bytes()),
        CALLBACK: proof((ROOT / "tools/check_disk_init_uname_owned_v1_callback_stack.py").read_bytes(), callback=True),
        MEMORY: memory_proof((ROOT / "tools/disk_init_memory_commit_binding_v1.py").read_bytes()),
        BOOTCALL: bootcall_proof(),
        OBSERVER: observer_proof(),
    }


def descriptor_pattern(descriptor):
    return retained.descriptor_pattern(descriptor)


def linker_bytes(descriptors):
    require(len(descriptors) == len(set(descriptors)) == 6, "Need six distinct metadata owners")
    raw = LINKER.read_bytes()
    require(raw == linker_template(), "Linker template changed")
    for token, descriptor in zip(("ANON", "PAGING", "MEMORY", "ENTRY", "UNAME", "UTS"), descriptors, strict=True):
        needle = ("@" + token + "@").encode()
        require(raw.count(needle) == 1, "Metadata token not unique")
        raw = raw.replace(needle, descriptor_pattern(descriptor).encode(), 1)
    return raw


def check():
    originals = check_originals()
    expected = render()
    for path, raw in expected.items():
        require(path.read_bytes() == raw, "Derived complete source differs: " + str(path))
    boot = BOOT.read_bytes()
    require(boot.replace(NEW_CALL, OLD_CALL, 1) == previous.TARGET.read_bytes(), "Runtime105 boot inverse differs")
    require(boot.count(b"    call ") == 29 and
            boot.count(b"    call native_disk_init_user_entry_state\n") == 2,
            "Runtime105 entry path not retained")
    return dict(schema="heptakernel.disk-init-uname-runtime107-source.v1", status="SOURCE_BOUND",
                originals=originals, derived={str(p.relative_to(ROOT)): identity(p) for p in expected},
                baseline_native_objects=105, appended_native_objects=2, native_objects=107,
                callback_source_changes=1, complete_runtime105_boot_inverse=True,
                assembly_calls=29, runtime105_user_entry_calls_retained=2,
                complete_stack_proof_inverses=True, complete_cold_memory_proof_inverse=True,
                complete_bootcall_proof_inverse=True, explicit_bootcall_inventory=[105, 107],
                complete_observer_proof_body_preserved=True, observer_provenance_runtime107=True,
                all_prior_hia_providers_unchanged=True, guest_executions=0,
                runtime_qualified=False, default_runtime_adopted=False, full_linux_acceptance="HOLD")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if args.write:
        for path, raw in render().items():
            with path.open("xb") as stream:
                stream.write(raw)
    print(json.dumps(check(), sort_keys=True))


if __name__ == "__main__":
    main()
