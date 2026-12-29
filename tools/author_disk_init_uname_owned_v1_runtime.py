#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive the uname callback target and complete retained stack proofs."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import author_disk_init_wait4_nochild_runtime as retained

EXPORT = "native_disk_init_uname_frame_v1"
OWNER = "native_uname64_initial_uts_v1"
BOOT = ROOT / "arch/x86_64/disk_init_uname_owned_v1_boot.S"
LINKER = ROOT / "arch/x86_64/disk_init_uname_owned_v1_boot.ld.in"
STACK = ROOT / "tools/check_disk_init_uname_owned_v1_stack.py"
CALLBACK = ROOT / "tools/check_disk_init_uname_owned_v1_callback_stack.py"
OLD_CALL = b"    call native_disk_init_usercopy_frame\n"
NEW_CALL = b"    call native_disk_init_uname_frame_v1\n"
OWNED_SECTION = ".hia.uabi.uname_owned_v1"
OWNER_SECTION = ".hia.abi.uname_initial_uts_v1"
TOKEN, OWNER_TOKEN = "@UNAME_CANDIDATE@", "@UNAME_UTS@"
METADATA_BLOCK = (
    '    .hia.uabi.uname_owned_v1 0 : { KEEP("@UNAME_CANDIDATE@"(.hia.uabi)) } :NONE\n'
    '    .hia.abi.uname_initial_uts_v1 0 : { KEEP("@UNAME_UTS@"(.hia.abi)) } :NONE\n'
    '    .hia.uabi 0 : { *(.hia.uabi) } :NONE\n'
    '    .hia.abi 0 : { *(.hia.abi) } :NONE\n')
identity, digest, require = retained.identity, retained.digest, retained.require

def check_originals():
    raw = Path(retained.__file__).read_bytes()
    blob = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
    require(blob == "56ecb36199fd22a394af45595e1127706c65b24c", "Retained proof author changed")
    return dict(originals=retained.check_originals(), proof_author=identity(retained.__file__))

def transform_proof(raw, *, callback=False):
    original = raw.decode()
    replacements = [
        ("author_disk_init_wait4_nochild_runtime", "author_disk_init_uname_owned_v1_runtime"),
        ("native_disk_init_wait4_nochild_frame", EXPORT),
        ("check_disk_init_wait4_nochild_stack", "check_disk_init_uname_owned_v1_stack"),
        ("heptakernel.disk-init-wait4-nochild-", "heptakernel.disk-init-uname-owned-v1-"),
        ("Wait4 no-child", "Owned uname"),
        ("wait4 no-child", "owned uname"),
        ("new wait4 proof", "new owned uname proof"),
        ("full 102-object image", "full 103-object image"),
        ("len(rows)==len(bound_objects)==102", "len(rows)==len(bound_objects)==103"),
    ]
    text = original
    applied = []
    for before, after in replacements:
        count = text.count(before)
        if count:
            require(after not in text, "Proof replacement collides")
            text = text.replace(before, after)
            applied.append((before, after, count))
    restored = text
    for before, after, count in reversed(applied):
        require(restored.count(after) == count, "Proof inverse cardinality differs")
        restored = restored.replace(after, before)
    require(restored == original, "Complete retained proof inverse differs")
    if not callback:
        require("len(rows)==len(bound_objects)==103" in text, "Full uname inventory not required")
    return text.encode()

def render():
    check_originals()
    original_boot = ROOT / "arch/x86_64/disk_init_callback_dispatch_boot.S"
    boot = original_boot.read_bytes()
    require(boot.count(OLD_CALL) == 1 and NEW_CALL not in boot, "Original callback target differs")
    original_linker = ROOT / "arch/x86_64/disk_init_boot.ld"
    linker = original_linker.read_text()
    require(linker.endswith("\n}\n") and ".hia.uabi" not in linker and ".hia.abi" not in linker,
            "Original metadata layout differs")
    syscall = retained.rendered_stack((ROOT / "tools/check_disk_init_syscall_exit_stack.py").read_bytes())
    callback = retained.rendered_callback((ROOT / "tools/check_disk_init_callback_dispatch_stack.py").read_bytes())
    return {BOOT: boot.replace(OLD_CALL, NEW_CALL, 1),
        LINKER: (linker[:-2] + METADATA_BLOCK + "}\n").encode(),
        STACK: transform_proof(syscall), CALLBACK: transform_proof(callback, callback=True)}

def descriptor_pattern(descriptor):
    return retained.descriptor_pattern(descriptor)

def linker_bytes(candidate_descriptor, owner_descriptor):
    require(candidate_descriptor != owner_descriptor, "Candidate and owner descriptors overlap")
    raw = LINKER.read_bytes()
    require(raw == render()[LINKER], "Changed derived linker")
    for token, descriptor in ((TOKEN, candidate_descriptor), (OWNER_TOKEN, owner_descriptor)):
        require(raw.count(token.encode()) == 1, "Linker token is not unique")
        raw = raw.replace(token.encode(), descriptor_pattern(descriptor).encode(), 1)
    return raw

def check():
    originals = check_originals()
    expected = render()
    for path, raw in expected.items():
        require(path.read_bytes() == raw, "Derived complete source differs: " + str(path))
    require(BOOT.read_bytes().replace(NEW_CALL, OLD_CALL, 1) ==
            (ROOT / "arch/x86_64/disk_init_callback_dispatch_boot.S").read_bytes(), "Boot inverse differs")
    return dict(schema="heptakernel.disk-init-uname-owned-runtime-source.v1", status="SOURCE_BOUND",
        originals=originals, derived={str(path.relative_to(ROOT)): identity(path) for path in expected},
        observer_changes=1, complete_observer_inverse=True,
        copied_syscall_functions=["bind_callback", "prove"], original_conditions_preserved=True,
        copied_callback_proof="complete original prove body with selected preceding syscall proof",
        native_objects=103, appended_objects=2,
        separate_metadata_sections=[OWNED_SECTION, OWNER_SECTION], original_metadata_unchanged=True,
        stack_margin_multiple=3, stack_reserve_bytes=4096,
        guest_executions=0, runtime_qualified=False, default_runtime_integrated=False,
        full_linux_acceptance="HOLD")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if args.write:
        for path, raw in render().items():
            require(not path.exists(), "Derived source already exists")
            path.write_bytes(raw)
    print(json.dumps(check(), indent=2, sort_keys=True))

if __name__ == "__main__":
    main()
