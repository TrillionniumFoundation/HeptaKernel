#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read-only source binding for a supplied RLIMIT_DATA/brk admission.

This program reads a fixed seven-file source cohort. It never authors files,
evaluates HIA, imports a project module, invokes a compiler or runs a target.
Its exact source derivation is not evidence of native qualification.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
AUTHOR = "tools/author_disk_init_brk_data_rlimit_admission_v1.py"
SUBJECT = "src/disk_init_brk_data_rlimit_admission_v1.hepta"
ABI = "compatibility/native-disk-init-brk-data-rlimit-admission-v1-abi.json"
PLAN = "src/disk_init_brk_plan.hepta"
PUBLIC = "native_disk_init_brk_data_rlimit_admit_v1"
IMPORTED = "native_linux_check_data_rlimit"
PINNED = json.loads("[{\"path\":\"src/disk_init_brk_plan.hepta\",\"bytes\":23253,\"sha256\":\"009f332cf3273ea6ae41663b3caef1a9cba2972f56dce538539b0ff078631c29\",\"git_blob\":\"8e21f07008993d3a0522e86b69d9a23bc49e0f21\"},{\"path\":\"compatibility/disk-init-brk-plan-abi.json\",\"bytes\":8553,\"sha256\":\"22d3d9d764f6d14896134ffb40d11598c00f5b0935dd41f510655a38e5aa30b1\",\"git_blob\":\"98488b3cd8f1dc1740e8c037fdeac8f939b8187e\"},{\"path\":\"src/linux_data_rlimit.hepta\",\"bytes\":1020,\"sha256\":\"e57c72c53ee1d91111ed009d3ba7560db0116509c1cd885323936d658c356da8\",\"git_blob\":\"cf52520d9009ef40ffa6ebae8b4021a3a642f270\"},{\"path\":\"compatibility/linux-data-rlimit-abi.json\",\"bytes\":4658,\"sha256\":\"f2828ae132c49e5491eb50f7d19b9925a8146dbbdfa76005921bb96879b7b19d\",\"git_blob\":\"fc6c86ad6656d093cadca9bbce75b5b03971b1d4\"},{\"path\":\"src/disk_init_brk_data_rlimit_admission_v1.hepta\",\"bytes\":12297,\"sha256\":\"f85c8c44da43e41945c082d056f97389c3d21b731ab11e61c36216cf9a5a6c6d\",\"git_blob\":\"9af188602afce267a7dfb9418dcb4cc89de6ef26\"},{\"path\":\"compatibility/native-disk-init-brk-data-rlimit-admission-v1-abi.json\",\"bytes\":13709,\"sha256\":\"cd292668df8270d37129411cd00b5b73d994e23565d6acd48c87cc3034262122\",\"git_blob\":\"58232df858fb88be82ed8dacc09f451a57bde34c\"}]")
PUBLIC_AND_LOCAL_HELPERS = "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_disk_init_brk_data_rlimit_admit_v1)\nimport native_linux_check_data_rlimit(u64,u64,u64,u64,u64) -> (u64) effects()\nfn native_disk_init_brk_data_rlimit_admit_v1(state:readbuf,capture:readbuf,requested:u64) -> (u64) effects(read,trap) entry(start)\nblock start(state:readbuf,capture:readbuf,requested:u64)\n  state_length:usize = buffer.len(state)\n  capture_length:usize = buffer.len(capture)\n  required_state:usize = const() {\"value\":64}\n  required_capture:usize = const() {\"value\":160}\n  state_shape:bool = compare.eq(state_length,required_state)\n  capture_shape:bool = compare.eq(capture_length,required_capture)\n  shape:bool = bool.and(state_shape,capture_shape)\n  branch shape state_check(state,capture,requested) input_refused()\nblock state_check(checked_state:readbuf,checked_capture:readbuf,checked_requested:u64)\n  canonical_state:bool = call(checked_state) {\"function\":\"rlimit_brk_state_valid\"}\n  branch canonical_state capture_check(checked_state,checked_capture,checked_requested) integrity_refused()\nblock capture_check(formatted_state:readbuf,formatted_capture:readbuf,formatted_requested:u64)\n  canonical_capture:bool = call(formatted_capture) {\"function\":\"rlimit_capture_valid\"}\n  branch canonical_capture binding_check(formatted_state,formatted_capture,formatted_requested) input_refused()\nblock binding_check(bound_state:readbuf,bound_capture:readbuf,bound_requested:u64)\n  exact_binding:bool = call(bound_state,bound_capture) {\"function\":\"rlimit_bindings_match\"}\n  branch exact_binding minimum_check(bound_state,bound_capture,bound_requested) stale_refused()\nblock minimum_check(minimum_state:readbuf,minimum_capture:readbuf,minimum_requested:u64)\n  minimum_at:usize = const() {\"value\":24}\n  minimum_value:u64 = call(minimum_state,minimum_at) {\"function\":\"rlimit_read_u64\"}\n  below_minimum:bool = compare.lt(minimum_requested,minimum_value)\n  branch below_minimum minimum_refused() limit_check(minimum_capture,minimum_requested)\nblock limit_check(limited_capture:readbuf,limited_requested:u64)\n  limit_at:usize = const() {\"value\":64}\n  limit_value:u64 = call(limited_capture,limit_at) {\"function\":\"rlimit_read_u64\"}\n  start_brk_at:usize = const() {\"value\":72}\n  start_brk_value:u64 = call(limited_capture,start_brk_at) {\"function\":\"rlimit_read_u64\"}\n  end_data_at:usize = const() {\"value\":80}\n  end_data_value:u64 = call(limited_capture,end_data_at) {\"function\":\"rlimit_read_u64\"}\n  start_data_at:usize = const() {\"value\":88}\n  start_data_value:u64 = call(limited_capture,start_data_at) {\"function\":\"rlimit_read_u64\"}\n  scalar_status:u64 = call(limit_value,limited_requested,start_brk_value,end_data_value,start_data_value) {\"function\":\"native_linux_check_data_rlimit\"}\n  scalar_zero:u64 = const() {\"value\":0}\n  scalar_allowed:bool = compare.eq(scalar_status,scalar_zero)\n  branch scalar_allowed proceed() scalar_refusal(scalar_status)\nblock scalar_refusal(refused_scalar_status:u64)\n  scalar_enospc:u64 = const() {\"value\":18446744073709551588}\n  scalar_is_enospc:bool = compare.eq(refused_scalar_status,scalar_enospc)\n  branch scalar_is_enospc data_refused() integrity_refused()\nblock proceed()\n  proceed_status:u64 = const() {\"value\":0}\n  ret(proceed_status)\nblock minimum_refused()\n  minimum_status:u64 = const() {\"value\":1}\n  ret(minimum_status)\nblock data_refused()\n  data_status:u64 = const() {\"value\":2}\n  ret(data_status)\nblock input_refused()\n  input_status:u64 = const() {\"value\":18446744073709551594}\n  ret(input_status)\nblock integrity_refused()\n  integrity_status:u64 = const() {\"value\":18446744073709551611}\n  ret(integrity_status)\nblock stale_refused()\n  stale_status:u64 = const() {\"value\":18446744073709551605}\n  ret(stale_status)\nend\nfn rlimit_capture_valid(capture:readbuf) -> (bool) effects(read,trap) entry(start)\nblock start(capture:readbuf)\n  magic_at:usize = const() {\"value\":0}\n  magic_value:u64 = call(capture,magic_at) {\"function\":\"rlimit_read_u64\"}\n  version_at:usize = const() {\"value\":8}\n  version_value:u64 = call(capture,version_at) {\"function\":\"rlimit_read_u64\"}\n  pid_at:usize = const() {\"value\":16}\n  pid_value:u64 = call(capture,pid_at) {\"function\":\"rlimit_read_u64\"}\n  incarnation_at:usize = const() {\"value\":24}\n  incarnation_value:u64 = call(capture,incarnation_at) {\"function\":\"rlimit_read_u64\"}\n  generation_at:usize = const() {\"value\":32}\n  generation_value:u64 = call(capture,generation_at) {\"function\":\"rlimit_read_u64\"}\n  expected_magic:u64 = const() {\"value\":3544408001328793928}\n  expected_version:u64 = const() {\"value\":1}\n  zero:u64 = const() {\"value\":0}\n  maximum_pid:u64 = const() {\"value\":2147483647}\n  magic_ok:bool = compare.eq(magic_value,expected_magic)\n  version_ok:bool = compare.eq(version_value,expected_version)\n  pid_nonzero:bool = compare.ne(pid_value,zero)\n  pid_bounded:bool = compare.le(pid_value,maximum_pid)\n  incarnation_nonzero:bool = compare.ne(incarnation_value,zero)\n  generation_nonzero:bool = compare.ne(generation_value,zero)\n  valid_0:bool = bool.and(magic_ok,version_ok)\n  valid_1:bool = bool.and(valid_0,pid_nonzero)\n  valid_2:bool = bool.and(valid_1,pid_bounded)\n  valid_3:bool = bool.and(valid_2,incarnation_nonzero)\n  valid_4:bool = bool.and(valid_3,generation_nonzero)\n  ret(valid_4)\nend\nfn rlimit_bindings_match(state:readbuf,capture:readbuf) -> (bool) effects(read,trap) entry(start)\nblock start(state:readbuf,capture:readbuf)\n  captured_pid_at:usize = const() {\"value\":16}\n  captured_pid:u64 = call(capture,captured_pid_at) {\"function\":\"rlimit_read_u64\"}\n  expected_pid_at:usize = const() {\"value\":40}\n  expected_pid:u64 = call(capture,expected_pid_at) {\"function\":\"rlimit_read_u64\"}\n  captured_incarnation_at:usize = const() {\"value\":24}\n  captured_incarnation:u64 = call(capture,captured_incarnation_at) {\"function\":\"rlimit_read_u64\"}\n  expected_incarnation_at:usize = const() {\"value\":48}\n  expected_incarnation:u64 = call(capture,expected_incarnation_at) {\"function\":\"rlimit_read_u64\"}\n  captured_generation_at:usize = const() {\"value\":32}\n  captured_generation:u64 = call(capture,captured_generation_at) {\"function\":\"rlimit_read_u64\"}\n  expected_generation_at:usize = const() {\"value\":56}\n  expected_generation:u64 = call(capture,expected_generation_at) {\"function\":\"rlimit_read_u64\"}\n  pid_match:bool = compare.eq(captured_pid,expected_pid)\n  incarnation_match:bool = compare.eq(captured_incarnation,expected_incarnation)\n  generation_match:bool = compare.eq(captured_generation,expected_generation)\n  identity_match:bool = bool.and(pid_match,incarnation_match)\n  binding_match:bool = bool.and(identity_match,generation_match)\n  first:usize = const() {\"value\":0}\n  branch binding_match loop(state,capture,first) bad()\nblock loop(loop_state:readbuf,loop_capture:readbuf,loop_index:usize)\n  state_bytes:usize = const() {\"value\":64}\n  more:bool = compare.lt(loop_index,state_bytes)\n  branch more byte(loop_state,loop_capture,loop_index) good()\nblock byte(byte_state:readbuf,byte_capture:readbuf,byte_index:usize)\n  capture_state_at:usize = const() {\"value\":96}\n  capture_byte_at:usize = int.add.wrap(capture_state_at,byte_index)\n  state_byte:u8 = buffer.load(byte_state,byte_index)\n  captured_byte:u8 = buffer.load(byte_capture,capture_byte_at)\n  equal_byte:bool = compare.eq(state_byte,captured_byte)\n  branch equal_byte next(byte_state,byte_capture,byte_index) bad()\nblock next(next_state:readbuf,next_capture:readbuf,next_index:usize)\n  one:usize = const() {\"value\":1}\n  following:usize = int.add.wrap(next_index,one)\n  jump loop(next_state,next_capture,following)\nblock good()\n  yes:bool = const() {\"value\":true}\n  ret(yes)\nblock bad()\n  no:bool = const() {\"value\":false}\n  ret(no)\nend\n"


def source_paths(root=ROOT):
    root = Path(root)
    return tuple(root / row["path"] for row in PINNED) + (root / AUTHOR,)


def identity(data):
    return {
        "bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "git_blob": hashlib.sha1(
            b"blob " + str(len(data)).encode("ascii") + b"\0" + data
        ).hexdigest(),
    }


def _stat_key(value):
    return (
        value.st_dev, value.st_ino, value.st_mode, value.st_nlink,
        value.st_size, value.st_mtime_ns, value.st_ctime_ns,
    )


def read_source(root, relative):
    root = Path(root).resolve(strict=True)
    path = root / relative
    if Path(relative).is_absolute() or ".." in Path(relative).parts:
        raise ValueError("source path is not a relative fixed member")
    path.resolve(strict=True).relative_to(root)
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
        raise ValueError("source must be one ordinary single-link file")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        opened = os.fstat(fd)
        if _stat_key(opened) != _stat_key(before):
            raise ValueError("source changed before open")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = stream.read()
        after_fd = os.fstat(fd)
    finally:
        os.close(fd)
    after = path.lstat()
    if _stat_key(after_fd) != _stat_key(before) or _stat_key(after) != _stat_key(before):
        raise ValueError("source changed during read")
    if len(data) != before.st_size:
        raise ValueError("incomplete source read")
    return data, stat.S_IMODE(before.st_mode)


def function_text(source, name):
    needle = "fn " + name + "("
    if source.count(needle) != 1:
        raise ValueError("provider function is not unique: " + name)
    begin = source.index(needle)
    finish = source.find("\nend\n", begin)
    if finish < begin:
        raise ValueError("provider function has no complete terminator")
    return source[begin:finish + len("\nend\n")]


def derive(plan):
    source = plan.decode("utf-8")
    valid = function_text(source, "brk_valid_state")
    reader = function_text(source, "brk_read_word")
    valid = valid.replace("brk_valid_state", "rlimit_brk_state_valid")
    valid = valid.replace("brk_read_word", "rlimit_read_u64")
    reader = reader.replace("brk_read_word", "rlimit_read_u64")
    return (PUBLIC_AND_LOCAL_HELPERS + valid + reader).encode("utf-8")


def source_summary(data):
    text = data.decode("utf-8")
    if "buffer.store" in text or "mutbuf" in text or "borrow.write" in text:
        raise ValueError("admission must be entirely read-only")
    expected_import = (
        "import native_linux_check_data_rlimit(u64,u64,u64,u64,u64) "
        "-> (u64) effects()"
    )
    if [line for line in text.splitlines() if line.startswith("import ")] != [expected_import]:
        raise ValueError("exact numeric-provider import")
    functions = []
    blocks = 0
    instructions = 0
    current = None
    definitions = set()
    block_names = set()
    calls = {}

    def declare(name):
        if name in definitions:
            raise ValueError("function-wide duplicate SSA name: " + name)
        definitions.add(name)

    for line in text.splitlines():
        if line.startswith("fn "):
            if current is not None:
                raise ValueError("nested function")
            match = re.fullmatch(
                r"fn ([A-Za-z_][A-Za-z0-9_]*)\((.*)\) -> \((u64|bool)\) "
                r"effects\(read,trap\) entry\(start\)", line
            )
            if not match or match.group(1) in functions:
                raise ValueError("function header or name")
            current = match.group(1)
            functions.append(current)
            definitions = set()
            block_names = set()
            calls[current] = []
        elif line.startswith("block "):
            if current is None:
                raise ValueError("block outside function")
            match = re.fullmatch(r"block ([A-Za-z_][A-Za-z0-9_]*)\((.*)\)", line)
            if not match or match.group(1) in block_names:
                raise ValueError("block header or duplicate")
            block_names.add(match.group(1))
            blocks += 1
            parameters = match.group(2)
            if parameters:
                for parameter in parameters.split(","):
                    typed = re.fullmatch(
                        r"([A-Za-z_][A-Za-z0-9_]*):(readbuf|u64|u32|u8|usize|bool)",
                        parameter,
                    )
                    if not typed:
                        raise ValueError("block parameter")
                    declare(typed.group(1))
        elif line.startswith("  "):
            if current is None:
                raise ValueError("instruction outside function")
            instructions += 1
            match = re.match(r"  ([A-Za-z_][A-Za-z0-9_]*):(readbuf|u64|u32|u8|usize|bool) =", line)
            if match:
                declare(match.group(1))
            called = re.findall(r'\{"function":"([A-Za-z_][A-Za-z0-9_]*)"\}', line)
            calls[current].extend(called)
        elif line == "end":
            if current is None or "start" not in block_names:
                raise ValueError("function termination")
            current = None
    if current is not None:
        raise ValueError("unterminated function")
    expected_functions = [
        PUBLIC, "rlimit_capture_valid", "rlimit_bindings_match",
        "rlimit_brk_state_valid", "rlimit_read_u64",
    ]
    if functions != expected_functions or blocks != 25 or instructions != 176:
        raise ValueError("complete source structure differs")
    known = set(functions) | {IMPORTED}
    if any(target not in known for targets in calls.values() for target in targets):
        raise ValueError("undeclared target")
    if sum(target == IMPORTED for targets in calls.values() for target in targets) != 1:
        raise ValueError("exact scalar call-site count")

    def depth(name, stack=()):
        if name in stack:
            raise ValueError("recursive source graph")
        if name == IMPORTED:
            return 1
        return 1 + max((depth(target, stack + (name,)) for target in calls[name]), default=0)

    return {
        "functions": functions,
        "blocks": blocks,
        "instructions": instructions,
        "buffer_stores": 0,
        "machine_argument_words": 5,
        "source_max_call_depth": max(depth(name) for name in functions),
        "calls": calls,
        "scope": "Textual structure and exact bytes, not typed-IR or machine execution.",
    }


def check(root=ROOT):
    root = Path(root).resolve(strict=True)
    contents = {}
    observed = []
    for row in PINNED:
        data, mode = read_source(root, row["path"])
        actual = identity(data)
        expected = {key: row[key] for key in ("bytes", "sha256", "git_blob")}
        if actual != expected:
            raise ValueError("source identity differs: " + row["path"])
        contents[row["path"]] = data
        observed.append({"path": row["path"], "mode": mode, **actual})
    own, own_mode = read_source(root, AUTHOR)
    observed.append({"path": AUTHOR, "mode": own_mode, **identity(own)})
    if derive(contents[PLAN]) != contents[SUBJECT]:
        raise ValueError("full HIA derivation differs")
    summary = source_summary(contents[SUBJECT])
    abi = json.loads(contents[ABI].decode("utf-8"))
    if (
        abi["source"] != SUBJECT
        or abi["source_sha256"] != identity(contents[SUBJECT])["sha256"]
        or abi["source_git_blob"] != identity(contents[SUBJECT])["git_blob"]
        or abi["machine_argv"] != [
            "state_pointer", "state_length_u64", "capture_pointer",
            "capture_length_u64", "requested_u64",
        ]
        or abi["source_structure"]["functions"] != len(summary["functions"])
        or abi["source_structure"]["blocks"] != summary["blocks"]
        or abi["source_structure"]["instructions"] != summary["instructions"]
        or abi["qualification"]["status"] != "SOURCE_ONLY_UNEXECUTED"
    ):
        raise ValueError("source/ABI binding differs")
    before = {row["path"]: row for row in observed}
    after = []
    for path in source_paths(root):
        relative = path.relative_to(root).as_posix()
        data, mode = read_source(root, relative)
        row = {"path": relative, "mode": mode, **identity(data)}
        if row != before[relative]:
            raise ValueError("source changed after check: " + relative)
        after.append(row)
    return {
        "schema": "heptakernel.disk-init-brk-data-rlimit-admission-v1.source-check.v1",
        "status": "SOURCE_BOUND",
        "root": str(root),
        "source_inputs": observed,
        "source_inputs_after": after,
        "source_input_count": len(observed),
        "source_bytes": sum(row["bytes"] for row in observed),
        "source_structure": summary,
        "derivation": {
            "original_planner_modified": False,
            "state_validator": "Complete original brk_valid_state with two identifiers renamed.",
            "reader": "Complete original brk_read_word with one identifier renamed.",
            "scalar": "Exact original five-u64 import; no inlining or numeric alteration.",
        },
        "execution_scope": {
            "source_bytes_checked": True,
            "numeric_model_executed": False,
            "typed_hia_executed": False,
            "compiler_invoked": False,
            "target_invoked": False,
            "physical_or_syscall_adoption": False,
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--check", action="store_true",
                        help="Compatibility spelling; every invocation is read-only checking.")
    args = parser.parse_args()
    report = check(args.root)
    sys.stdout.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
