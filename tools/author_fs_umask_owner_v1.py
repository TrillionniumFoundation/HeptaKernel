#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Readonly source binding for a caller-serialized private fs-context mask owner.

This author reads six fixed paths and writes no source files. Its default CLI
and --check both perform source binding only. It imports no project module,
evaluates no mask/state model, invokes no compiler/target, and acquires no fs
context or lock. An outer freeze must bind this author's own exact bytes;
observing its own current identity is not self-authentication.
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
AUTHOR = "tools/author_fs_umask_owner_v1.py"
SUBJECT = "src/fs_umask_owner_v1.hepta"
ABI = "compatibility/native-fs-umask-owner-v1-abi.json"
DOC = "docs/native-fs-umask-owner-v1.md"
PROVIDER = "src/disk_init_brk_plan.hepta"
PROVIDER_ABI = "compatibility/disk-init-brk-plan-abi.json"
PUBLIC = "native_fs_umask_owner_exchange_v1"
PINNED = [
  {
    "path": "src/disk_init_brk_plan.hepta",
    "bytes": 23253,
    "sha256": "009f332cf3273ea6ae41663b3caef1a9cba2972f56dce538539b0ff078631c29",
    "git_blob": "8e21f07008993d3a0522e86b69d9a23bc49e0f21"
  },
  {
    "path": "compatibility/disk-init-brk-plan-abi.json",
    "bytes": 8553,
    "sha256": "22d3d9d764f6d14896134ffb40d11598c00f5b0935dd41f510655a38e5aa30b1",
    "git_blob": "98488b3cd8f1dc1740e8c037fdeac8f939b8187e"
  },
  {
    "path": "src/fs_umask_owner_v1.hepta",
    "bytes": 11849,
    "sha256": "83f8d07f01ca7375e8f4c59212ee5f25c011aba2630741c3fe8497c4e2356c0c",
    "git_blob": "72a0fd15cc5be4ab14171f6f58e8f049c00bd81a"
  },
  {
    "path": "compatibility/native-fs-umask-owner-v1-abi.json",
    "bytes": 21535,
    "sha256": "73eb0fcba626075b1f91eecbd2efe8443cb276d127d101f22a4fc2bb9ffd0aef",
    "git_blob": "5d3d75e88a6380465d9a164f4a730fdfd370b07c"
  },
  {
    "path": "docs/native-fs-umask-owner-v1.md",
    "bytes": 13232,
    "sha256": "69b5dc83f3fbfede4b396590d05196e1fa95fe3efb8fa2c8f3983e503f1fa6a3",
    "git_blob": "219468099d1feda809eb9c9ab69da6196181f4eb"
  }
]
NEW_PREFIX = "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_fs_umask_owner_exchange_v1)\nfn native_fs_umask_owner_exchange_v1(request:readbuf,owner:mutbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)\nblock start(request:readbuf,owner:mutbuf,output:mutbuf)\n  request_length:usize = buffer.len(request)\n  owner_length:usize = buffer.len(owner)\n  output_length:usize = buffer.len(output)\n  record_bytes:usize = const() {\"value\":64}\n  output_bytes:usize = const() {\"value\":16}\n  request_shape:bool = compare.eq(request_length,record_bytes)\n  owner_shape:bool = compare.eq(owner_length,record_bytes)\n  output_shape:bool = compare.eq(output_length,output_bytes)\n  input_shapes:bool = bool.and(request_shape,owner_shape)\n  complete_shape:bool = bool.and(input_shapes,output_shape)\n  branch complete_shape request_format(request,owner,output) input_refused()\nblock request_format(format_request:readbuf,format_owner:mutbuf,format_output:mutbuf)\n  request_version_at:usize = const() {\"value\":0}\n  request_version:u64 = call(format_request,request_version_at) {\"function\":\"fs_umask_read_u64\"}\n  request_flags_at:usize = const() {\"value\":48}\n  request_flags:u64 = call(format_request,request_flags_at) {\"function\":\"fs_umask_read_u64\"}\n  request_reserved_at:usize = const() {\"value\":56}\n  request_reserved:u64 = call(format_request,request_reserved_at) {\"function\":\"fs_umask_read_u64\"}\n  version_one:u64 = const() {\"value\":1}\n  reserved_zero:u64 = const() {\"value\":0}\n  request_version_ok:bool = compare.eq(request_version,version_one)\n  request_flags_ok:bool = compare.eq(request_flags,reserved_zero)\n  request_reserved_ok:bool = compare.eq(request_reserved,reserved_zero)\n  request_format_0:bool = bool.and(request_version_ok,request_flags_ok)\n  request_format_ok:bool = bool.and(request_format_0,request_reserved_ok)\n  branch request_format_ok number_check(format_request,format_owner,format_output) input_refused()\nblock number_check(number_request:readbuf,number_owner:mutbuf,number_output:mutbuf)\n  syscall_number_at:usize = const() {\"value\":8}\n  syscall_number:u64 = call(number_request,syscall_number_at) {\"function\":\"fs_umask_read_u64\"}\n  umask_number:u64 = const() {\"value\":95}\n  syscall_matches:bool = compare.eq(syscall_number,umask_number)\n  branch syscall_matches owner_check(number_request,number_owner,number_output) unsupported_refused()\nblock owner_check(check_request:readbuf,check_owner:mutbuf,check_output:mutbuf)\n  owner_zero:usize = const() {\"value\":0}\n  owner_extent:usize = const() {\"value\":64}\n  owner_view:readbuf = borrow.read_range(check_owner,owner_zero,owner_extent)\n  owner_valid:bool = call(owner_view) {\"function\":\"fs_umask_valid_owner\"}\n  owner_context_at:usize = const() {\"value\":16}\n  observed_context:u64 = call(owner_view,owner_context_at) {\"function\":\"fs_umask_read_u64\"}\n  owner_incarnation_at:usize = const() {\"value\":24}\n  observed_incarnation:u64 = call(owner_view,owner_incarnation_at) {\"function\":\"fs_umask_read_u64\"}\n  owner_revision_at:usize = const() {\"value\":32}\n  observed_revision:u64 = call(owner_view,owner_revision_at) {\"function\":\"fs_umask_read_u64\"}\n  owner_mask_at:usize = const() {\"value\":40}\n  observed_mask:u64 = call(owner_view,owner_mask_at) {\"function\":\"fs_umask_read_u64\"}\n  _ = loan.end(owner_view)\n  branch owner_valid binding_check(check_request,check_owner,check_output,observed_context,observed_incarnation,observed_revision,observed_mask) integrity_refused()\nblock binding_check(binding_request:readbuf,binding_owner:mutbuf,binding_output:mutbuf,binding_context:u64,binding_incarnation:u64,binding_revision:u64,binding_mask:u64)\n  expected_context_at:usize = const() {\"value\":16}\n  expected_context:u64 = call(binding_request,expected_context_at) {\"function\":\"fs_umask_read_u64\"}\n  expected_incarnation_at:usize = const() {\"value\":24}\n  expected_incarnation:u64 = call(binding_request,expected_incarnation_at) {\"function\":\"fs_umask_read_u64\"}\n  expected_revision_at:usize = const() {\"value\":32}\n  expected_revision:u64 = call(binding_request,expected_revision_at) {\"function\":\"fs_umask_read_u64\"}\n  context_matches:bool = compare.eq(binding_context,expected_context)\n  incarnation_matches:bool = compare.eq(binding_incarnation,expected_incarnation)\n  revision_matches:bool = compare.eq(binding_revision,expected_revision)\n  identity_matches:bool = bool.and(context_matches,incarnation_matches)\n  complete_binding:bool = bool.and(identity_matches,revision_matches)\n  branch complete_binding normalize_mask(binding_request,binding_owner,binding_output,binding_mask,binding_revision) stale_refused()\nblock normalize_mask(mask_request:readbuf,mask_owner:mutbuf,mask_output:mutbuf,mask_old:u64,mask_revision:u64)\n  raw_mask_at:usize = const() {\"value\":40}\n  raw_mask:u64 = call(mask_request,raw_mask_at) {\"function\":\"fs_umask_read_u64\"}\n  low_mask:u32 = int.cast(raw_mask) {\"mode\":\"wrap\"}\n  extended_mask:u64 = int.cast(low_mask) {\"mode\":\"wrap\"}\n  permission_bits:u64 = const() {\"value\":511}\n  normalized_mask:u64 = bit.and(extended_mask,permission_bits)\n  unchanged_mask:bool = compare.eq(normalized_mask,mask_old)\n  branch unchanged_mask same_mask(mask_owner,mask_output,mask_old,mask_revision) revision_check(mask_owner,mask_output,mask_old,normalized_mask,mask_revision)\nblock same_mask(keep_owner:mutbuf,keep_output:mutbuf,keep_old:u64,keep_revision:u64)\n  keep_old_at:usize = const() {\"value\":0}\n  keep_revision_at:usize = const() {\"value\":8}\n  kept_old_store:u32 = call(keep_output,keep_old_at,keep_old) {\"function\":\"fs_umask_write_u64\"}\n  kept_revision_store:u32 = call(keep_output,keep_revision_at,keep_revision) {\"function\":\"fs_umask_write_u64\"}\n  unchanged_status:u64 = const() {\"value\":0}\n  ret(unchanged_status)\nblock revision_check(change_owner:mutbuf,change_output:mutbuf,change_old:u64,change_mask:u64,change_revision:u64)\n  maximum_revision:u64 = const() {\"value\":18446744073709551615}\n  revision_exhausted:bool = compare.eq(change_revision,maximum_revision)\n  branch revision_exhausted overflow_refused() publish(change_owner,change_output,change_old,change_mask,change_revision)\nblock publish(publish_owner:mutbuf,publish_output:mutbuf,publish_old:u64,publish_mask:u64,publish_revision:u64)\n  revision_one:u64 = const() {\"value\":1}\n  next_revision:u64 = int.add.wrap(publish_revision,revision_one)\n  publish_mask_at:usize = const() {\"value\":40}\n  publish_revision_at:usize = const() {\"value\":32}\n  publish_old_at:usize = const() {\"value\":0}\n  publish_result_revision_at:usize = const() {\"value\":8}\n  mask_store:u32 = call(publish_owner,publish_mask_at,publish_mask) {\"function\":\"fs_umask_write_u64\"}\n  revision_store:u32 = call(publish_owner,publish_revision_at,next_revision) {\"function\":\"fs_umask_write_u64\"}\n  old_result_store:u32 = call(publish_output,publish_old_at,publish_old) {\"function\":\"fs_umask_write_u64\"}\n  revision_result_store:u32 = call(publish_output,publish_result_revision_at,next_revision) {\"function\":\"fs_umask_write_u64\"}\n  changed_status:u64 = const() {\"value\":0}\n  ret(changed_status)\nblock input_refused()\n  input_error:u64 = const() {\"value\":18446744073709551594}\n  ret(input_error)\nblock unsupported_refused()\n  unsupported_error:u64 = const() {\"value\":18446744073709551578}\n  ret(unsupported_error)\nblock integrity_refused()\n  integrity_error:u64 = const() {\"value\":18446744073709551611}\n  ret(integrity_error)\nblock stale_refused()\n  stale_error:u64 = const() {\"value\":18446744073709551605}\n  ret(stale_error)\nblock overflow_refused()\n  overflow_error:u64 = const() {\"value\":18446744073709551541}\n  ret(overflow_error)\nend\nfn fs_umask_valid_owner(buffer:readbuf) -> (bool) effects(read,trap) entry(start)\nblock start(buffer:readbuf)\n  valid_magic_at:usize = const() {\"value\":0}\n  valid_magic_value:u64 = call(buffer,valid_magic_at) {\"function\":\"fs_umask_read_u64\"}\n  valid_version_at:usize = const() {\"value\":8}\n  valid_version_value:u64 = call(buffer,valid_version_at) {\"function\":\"fs_umask_read_u64\"}\n  valid_context_at:usize = const() {\"value\":16}\n  valid_context_value:u64 = call(buffer,valid_context_at) {\"function\":\"fs_umask_read_u64\"}\n  valid_incarnation_at:usize = const() {\"value\":24}\n  valid_incarnation_value:u64 = call(buffer,valid_incarnation_at) {\"function\":\"fs_umask_read_u64\"}\n  valid_revision_at:usize = const() {\"value\":32}\n  valid_revision_value:u64 = call(buffer,valid_revision_at) {\"function\":\"fs_umask_read_u64\"}\n  valid_mask_at:usize = const() {\"value\":40}\n  valid_mask_value:u64 = call(buffer,valid_mask_at) {\"function\":\"fs_umask_read_u64\"}\n  valid_magic_expected:u64 = const() {\"value\":3544415702255487304}\n  valid_version_expected:u64 = const() {\"value\":1}\n  valid_zero:u64 = const() {\"value\":0}\n  valid_mask_max:u64 = const() {\"value\":511}\n  magic_ok:bool = compare.eq(valid_magic_value,valid_magic_expected)\n  version_ok:bool = compare.eq(valid_version_value,valid_version_expected)\n  context_nonzero:bool = compare.ne(valid_context_value,valid_zero)\n  incarnation_nonzero:bool = compare.ne(valid_incarnation_value,valid_zero)\n  revision_nonzero:bool = compare.ne(valid_revision_value,valid_zero)\n  mask_canonical:bool = compare.le(valid_mask_value,valid_mask_max)\n  owner_valid_0:bool = bool.and(magic_ok,version_ok)\n  owner_valid_1:bool = bool.and(owner_valid_0,context_nonzero)\n  owner_valid_2:bool = bool.and(owner_valid_1,incarnation_nonzero)\n  owner_valid_3:bool = bool.and(owner_valid_2,revision_nonzero)\n  owner_valid_4:bool = bool.and(owner_valid_3,mask_canonical)\n  ret(owner_valid_4)\nend\n"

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


def derive(provider):
    source = provider.decode("utf-8")
    reader = function_text(source, "brk_read_word")
    writer = function_text(source, "brk_write_word")
    if reader.count("brk_read_word") != 1 or writer.count("brk_write_word") != 1:
        raise ValueError("complete helper must have only its own declaration name")
    reader = reader.replace("brk_read_word", "fs_umask_read_u64")
    writer = writer.replace("brk_write_word", "fs_umask_write_u64")
    return (NEW_PREFIX + reader + writer).encode("utf-8")


def source_summary(data):
    text = data.decode("utf-8")
    lines = text.splitlines()
    if lines[:2] != [
        "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf",
        "exports(" + PUBLIC + ")",
    ]:
        raise ValueError("exact profile and single public export")
    if any(line.startswith("import ") for line in lines):
        raise ValueError("this component has no imports")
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

    for line in lines:
        if line.startswith("fn "):
            if current is not None:
                raise ValueError("nested function")
            match = re.fullmatch(
                r"fn ([A-Za-z_][A-Za-z0-9_]*)\((.*)\) -> \((u64|bool|u32)\) "
                r"effects\((read,write,trap|read,trap|write,trap)\) entry\(start\)",
                line,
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
                        r"([A-Za-z_][A-Za-z0-9_]*):(readbuf|mutbuf|u64|u32|u8|usize|bool)",
                        parameter,
                    )
                    if not typed:
                        raise ValueError("block parameter")
                    declare(typed.group(1))
        elif line.startswith("  "):
            if current is None:
                raise ValueError("instruction outside function")
            instructions += 1
            match = re.match(
                r"  ([A-Za-z_][A-Za-z0-9_]*):(readbuf|mutbuf|u64|u32|u8|usize|bool) =",
                line,
            )
            if match:
                declare(match.group(1))
            calls[current].extend(
                re.findall(r'\{"function":"([A-Za-z_][A-Za-z0-9_]*)"\}', line)
            )
        elif line == "end":
            if current is None or "start" not in block_names:
                raise ValueError("function termination")
            current = None
    if current is not None:
        raise ValueError("unterminated function")
    if functions != [PUBLIC, "fs_umask_valid_owner", "fs_umask_read_u64", "fs_umask_write_u64"]:
        raise ValueError("complete function inventory differs")
    if blocks != 23 or instructions != 158:
        raise ValueError("complete source structure differs")
    known = set(functions)
    if any(target not in known for targets in calls.values() for target in targets):
        raise ValueError("undeclared target")
    write_calls = sum(
        target == "fs_umask_write_u64"
        for targets in calls.values() for target in targets
    )
    if write_calls != 6 or text.count("buffer.store(") != 1:
        raise ValueError("exact source write-site inventory differs")
    if text.count("borrow.read_range(") != 1 or text.count("loan.end(") != 1:
        raise ValueError("one explicit owner read loan and end required")
    if text.index("loan.end(") >= text.index('{"function":"fs_umask_write_u64"}'):
        raise ValueError("source read loan must end before any source write call")

    def depth(name, stack=()):
        if name in stack:
            raise ValueError("recursive source graph")
        return 1 + max(
            (depth(target, stack + (name,)) for target in calls[name]), default=0
        )

    return {
        "function_count": len(functions),
        "function_names": functions,
        "blocks": blocks,
        "instructions": instructions,
        "public_functions": 1,
        "imports": 0,
        "machine_argument_words": 6,
        "effect_bits": 14,
        "owner_read_loans": 1,
        "source_write_call_sites": write_calls,
        "source_intrinsic_store_sites": 1,
        "source_max_call_depth": max(depth(name) for name in functions),
        "calls": calls,
        "scope": "Textual structure and fixed bytes; not typed HIA, machine decoding, stack proof or execution.",
    }


def check(root=ROOT):
    root = Path(root).resolve(strict=True)
    observed = []
    contents = {}
    for pin in PINNED:
        data, mode = read_source(root, pin["path"])
        actual = identity(data)
        if any(actual[key] != pin[key] for key in ("bytes", "sha256", "git_blob")):
            raise ValueError("fixed source identity differs: " + pin["path"])
        observed.append({"path": pin["path"], "mode": mode, **actual})
        contents[pin["path"]] = data
    own_data, own_mode = read_source(root, AUTHOR)
    observed.append({"path": AUTHOR, "mode": own_mode, **identity(own_data)})
    if len(observed) != 6 or len({row["path"] for row in observed}) != 6:
        raise ValueError("exact six-file author cohort")

    provider_abi = json.loads(contents[PROVIDER_ABI].decode("utf-8"))
    if (
        provider_abi["source"] != PROVIDER
        or provider_abi["source_sha256"] != identity(contents[PROVIDER])["sha256"]
    ):
        raise ValueError("unchanged provider source/ABI binding differs")
    if derive(contents[PROVIDER]) != contents[SUBJECT]:
        raise ValueError("complete HIA derivation differs")
    summary = source_summary(contents[SUBJECT])
    abi = json.loads(contents[ABI].decode("utf-8"))
    source_id = identity(contents[SUBJECT])
    if (
        abi["source"] != SUBJECT
        or abi["source_bytes"] != source_id["bytes"]
        or abi["source_sha256"] != source_id["sha256"]
        or abi["source_git_blob"] != source_id["git_blob"]
        or abi["status"] != "SOURCE_ONLY_UNEXECUTED"
        or abi["author"] != AUTHOR
        or abi["documentation"] != DOC
    ):
        raise ValueError("new source/ABI binding differs")
    if len(abi["exports"]) != 1:
        raise ValueError("one public export required")
    export = abi["exports"][0]
    if (
        export["name"] != PUBLIC
        or export["parameters"] != ["readbuf", "mutbuf", "mutbuf"]
        or export["parameter_codes"] != [6, 7, 7]
        or export["result"] != "u64"
        or export["effect_bits"] != 14
        or export["machine_argument_words"] != 6
        or abi["shapes"]["exact_lengths"] != [64, 64, 16]
        or abi["source_structure"]["function_count"] != summary["function_count"]
        or abi["source_structure"]["function_names"] != summary["function_names"]
        or abi["source_structure"]["blocks"] != summary["blocks"]
        or abi["source_structure"]["instructions"] != summary["instructions"]
        or abi["source_structure"]["explicit_owner_read_loans"] != 1
    ):
        raise ValueError("public source structure and ABI differ")
    if (
        abi["owner"]["private_record"] is not True
        or abi["owner"]["is_linux_fs_struct_layout"] is not False
        or abi["output"]["private_layout"] is not True
        or abi["output"]["is_linux_umask_return_layout"] is not False
        or abi["failure_atomicity"]["atomic_xchg_qualified"] is not False
        or abi["failure_atomicity"]["whole_owner_atomic_visibility"] is not False
        or abi["source_helpers"]["provider_files_modified"] is not False
    ):
        raise ValueError("private sequential-owner qualification boundary differs")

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
        "schema": "heptakernel.fs-umask-owner-v1.source-check.v1",
        "status": "SOURCE_BOUND",
        "root": str(root),
        "source_inputs": observed,
        "source_inputs_after": after,
        "source_input_count": len(observed),
        "source_bytes": sum(row["bytes"] for row in observed),
        "source_structure": summary,
        "derivation": {
            "provider_files_modified": False,
            "reader": "Complete brk_read_word with its declaration name changed.",
            "writer": "Complete brk_write_word with its declaration name changed.",
            "new_prefix": "Exact new public protocol and owner predicate text.",
        },
        "execution_scope": {
            "source_bytes_checked": True,
            "mask_or_state_model_executed": False,
            "typed_hia_executed": False,
            "compiler_invoked": False,
            "target_invoked": False,
            "current_fs_acquired": False,
            "lock_or_atomic_xchg_qualified": False,
            "syscall_or_runtime_adoption": False,
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument(
        "--check", action="store_true",
        help="Compatibility spelling; every invocation performs readonly checking.",
    )
    args = parser.parse_args()
    report = check(args.root)
    sys.stdout.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
