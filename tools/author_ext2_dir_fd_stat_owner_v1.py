#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive directory-only resident fstat without changing the old owner ABI."""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE_REL = "src/ext2_dir_fd_stat_owner_v1.hepta"
ABI_REL = "compatibility/native-ext2-dir-fd-stat-owner-v1-abi.json"
SOURCE = ROOT / SOURCE_REL
ABI = ROOT / ABI_REL
EXPORTS = ["native_ext2_dir_fd_init", "native_ext2_dir_fd_open", "native_ext2_dir_fd_dispatch"]
IMPORTS = ["native_ext2_dir_linear", "native_ext2_dir_emit_batch"]
PINS = {
    "src/ext2_dir_fd_owner.hepta": {"bytes": 189105, "sha256": "28cb78b83d0f020e17fbaf108df9c7fdcff9a3e0235a1af0d893d5cad32a6700", "git_blob": "2ed22516b3f8849072ba74893c28f855cdb639d8"},
    "src/ext2_dir_linear.hepta": {"bytes": 37782, "sha256": "28b6e511b40ce7302802f0cb29d1269bcc110111592f139adc7cbb72de8a1b9d", "git_blob": "944812fc213e6f9d1a2787fd6802076cffc55139"},
    "tools/author_ext2_dir_fd_owner.py": {"bytes": 27308, "sha256": "1b611b432d1bb29100620b66da582bf3c6e7644593546d025264fc3235b05939", "git_blob": "07b6ebd1f80b147a5bc9d571e6ea5b2272449e7c"},
    "compatibility/native-ext2-dir-fd-owner-abi.json": {"bytes": 9167, "sha256": "19fffe5e48a76ff4f4ba96546157d4f8003a2723a277d6275bb6b1f9fd9f7e2b", "git_blob": "134c7cadae56a7bcec69e5b902274484ff82bc33"},
    "tools/author_ext2_dir_linear.py": {"bytes": 10426, "sha256": "62820cb8a352fd3a580ddbd445059c5e5f46698bcd85efc0c1057b1188a01915"},
    "compatibility/native-ext2-dir-linear-abi.json": {"bytes": 2708, "sha256": "28d943ef24efb11c4c42b1c074b7e38a65c0f73154dc46011f2b13d79d1c87ab"},
}
HELPERS = ["edl_r16", "edl_r32", "edl_div32", "edl_block_size",
           "edl_inode_size", "edl_super_validate", "edl_inode_get", "edl_file_size"]
PREFIX = "dfstat1_ext2_"
DISPATCH = "native_ext2_dir_fd_dispatch"
OLD_BRANCH = "  branch v158 directory_number(kind_image,kind_context,kind_output,kind_index,v156) seek_number(kind_context,kind_number,kind_index,v156)\n"
NEW_BRANCH = "  branch v158 directory_number(kind_image,kind_context,kind_output,kind_index,v156) stat_v1_number(kind_image,kind_context,kind_output,kind_number,kind_index,v156)\n"
ANCHOR = "block seek_number(seek_number_context:mutbuf,seek_number_number:u64,seek_number_index:u64,seek_number_kind:u64)\n"
ADAPTER = """block stat_v1_number(stat_v1_number_image:readbuf,stat_v1_number_context:mutbuf,stat_v1_number_output:mutbuf,stat_v1_number_number:u64,stat_v1_number_index:u64,stat_v1_number_kind:u64)
  stat_v1_five:u64 = const() {"value":5}
  stat_v1_match:bool = compare.eq(stat_v1_number_number,stat_v1_five)
  branch stat_v1_match stat_v1_kind(stat_v1_number_image,stat_v1_number_context,stat_v1_number_output,stat_v1_number_index,stat_v1_number_kind) seek_number(stat_v1_number_context,stat_v1_number_number,stat_v1_number_index,stat_v1_number_kind)
block stat_v1_kind(stat_v1_kind_image:readbuf,stat_v1_kind_context:mutbuf,stat_v1_kind_output:mutbuf,stat_v1_kind_index:u64,stat_v1_kind_kind:u64)
  stat_v1_directory:u64 = const() {"value":2}
  stat_v1_is_directory:bool = compare.eq(stat_v1_kind_kind,stat_v1_directory)
  branch stat_v1_is_directory stat_v1_call(stat_v1_kind_image,stat_v1_kind_context,stat_v1_kind_output,stat_v1_kind_index) unsupported()
block stat_v1_call(stat_v1_call_image:readbuf,stat_v1_call_context:mutbuf,stat_v1_call_output:mutbuf,stat_v1_call_index:u64)
  stat_v1_result:u64 = call(stat_v1_call_image,stat_v1_call_context,stat_v1_call_output,stat_v1_call_index) {"function":"dfstat1_fstat"}
  ret(stat_v1_result)
"""
LINUX_COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
LINUX_SOURCES = {
    "fs/ext2/inode.c": "a9245f0cda4d46440be379cc4843c59763a2ce16",
    "fs/stat.c": "e03954c36b33e1b8c73087b383f4fbc76ae011a1",
    "arch/x86/include/uapi/asm/stat.h": "9e3982d95d0f18ebaceb38795a326778310c946f",
    "include/linux/uidgid.h": "2dc767e08f54475df50e782a83e01dbc86e494a5",
    "include/linux/highuid.h": "50d383fd674d25b5ee4e39f85a44b2328bd3486c",
    "kernel/sys.c": "755bfa5ccd92c632298a84954e79e662cef0e442",
    "kernel/user_namespace.c": "af06883dff0bd44ee0473a17ff92349e006b1e1f",
}

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def git_blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + bytes([0]) + raw).hexdigest()

def require(condition, message):
    if not condition:
        raise ValueError(message)

def functions(source):
    matches = list(re.finditer(r"^fn ([A-Za-z0-9_]+)\([^\n]*\n[\s\S]*?^end\n", source, re.M))
    rows = {m[1]: m[0] for m in matches}
    require(len(rows) == len(matches), "Duplicate HIA function")
    names = re.findall(r"^fn ([A-Za-z0-9_]+)\(", source, re.M)
    require(list(rows) == names, "Malformed or incomplete HIA function")
    return rows

def pinned_sources(root):
    values = {}
    for path, expected in PINS.items():
        raw = (Path(root) / path).read_bytes()
        require(len(raw) == expected["bytes"] and sha(raw) == expected["sha256"],
                "Pinned original differs: " + path)
        if "git_blob" in expected:
            require(git_blob(raw) == expected["git_blob"], "Original Git identity differs: " + path)
        values[path] = raw
    return values

class HIA:
    def __init__(self):
        self.lines, self.n = [], 0
    def line(self, text):
        self.lines.append(text)
    def block(self, name, fields):
        pieces = fields.split(",") if fields else []
        names = [name + "_" + f.split(":")[0] for f in pieces]
        self.line("block " + name + "(" + ",".join(n + ":" + f.split(":")[1]
                  for n, f in zip(names, pieces)) + ")")
        return names
    def function(self, name, fields):
        self.line("fn " + name + "(" + ",".join("start_" + f for f in fields.split(","))
                  + ") -> (u64) effects(read,write,trap) entry(start)")
        return self.block("start", fields)
    def op(self, kind, expr):
        name = "s" + str(self.n)
        self.n += 1
        self.line("  " + name + ":" + kind + " = " + expr)
        return name
    def const(self, value):
        return self.op("u64", 'const() {"value":' + str(value) + "}")
    def call(self, target, args, kind="u64"):
        return self.op(kind, "call(" + ",".join(args) + ') {"function":"' + target + '"}')
    def calc(self, target, args, kind="u64"):
        return self.op(kind, target + "(" + ",".join(args) + ")")
    def add(self, value, offset):
        return self.calc("int.add.wrap", [value, self.const(offset)])
    def branch(self, condition, yes, ya, no, na):
        self.line("  branch " + condition + " " + yes + "(" + ",".join(ya) + ") "
                  + no + "(" + ",".join(na) + ")")
    def ret(self, value):
        self.line("  ret(" + value + ")")
    def read_inode(self, im, inode_at, offset, width):
        return self.call(PREFIX + "r" + str(width), [im, self.add(inode_at, offset)])
    def signed_seconds(self, raw):
        positive = self.calc("compare.lt", [raw, self.const(1 << 31)], "bool")
        negative = self.calc("bit.or", [raw, self.const(0xffffffff00000000)])
        return self.calc("select", [positive, raw, negative])
    def linux_id(self, im, at, low_offset, high_offset):
        lo = self.read_inode(im, at, low_offset, 16)
        hi = self.read_inode(im, at, high_offset, 16)
        high_bits = self.calc("int.shl.checked", [hi, self.const(16)])
        raw = self.calc("bit.or", [lo, high_bits])
        invalid = self.calc("compare.eq", [raw, self.const(0xffffffff)], "bool")
        return self.calc("select", [invalid, self.const(65534), raw])

def fstat_function():
    h = HIA()
    im, ctx, out, index = h.function("dfstat1_fstat", "image:readbuf,context:mutbuf,output:mutbuf,index:u64")
    code = h.call(PREFIX + "super_validate", [im])
    valid = h.calc("compare.lt", [code, h.const(1 << 63)], "bool")
    h.branch(valid, "inode", [im, ctx, out, index], "error", [code])
    im, ctx, out, index = h.block("inode", "image:readbuf,context:mutbuf,output:mutbuf,index:u64")
    row = h.add(h.calc("int.mul.wrap", [index, h.const(64)]), 192)
    ino = h.call("dfo_op_state_at", [ctx, h.add(row, 24)])
    at = h.call(PREFIX + "inode_get", [im, ino])
    valid = h.calc("compare.lt", [at, h.const(1 << 63)], "bool")
    h.branch(valid, "kind", [im, ctx, out, index, ino, at], "error", [at])
    im, ctx, out, index, ino, at = h.block("kind", "image:readbuf,context:mutbuf,output:mutbuf,index:u64,inode:u64,at:u64")
    mode = h.call(PREFIX + "r16", [im, at])
    kind = h.calc("bit.and", [mode, h.const(61440)])
    valid = h.calc("compare.eq", [kind, h.const(16384)], "bool")
    h.branch(valid, "size", [im, ctx, out, index, ino, at], "notdir", [])
    im, ctx, out, index, ino, at = h.block("size", "image:readbuf,context:mutbuf,output:mutbuf,index:u64,inode:u64,at:u64")
    size = h.call(PREFIX + "file_size", [im, at])
    bounded = h.calc("compare.le", [size, h.const(1048576)], "bool")
    h.branch(bounded, "geometry", [im, ctx, out, index, ino, at, size], "unsupported", [])
    im, ctx, out, index, ino, at, size = h.block("geometry", "image:readbuf,context:mutbuf,output:mutbuf,index:u64,inode:u64,at:u64,size:u64")
    block = h.call(PREFIX + "block_size", [im])
    mask = h.calc("int.sub.wrap", [block, h.const(1)])
    remainder = h.calc("bit.and", [size, mask])
    aligned = h.calc("compare.eq", [remainder, h.const(0)], "bool")
    nonempty = h.calc("compare.gt", [size, h.const(0)], "bool")
    blocks = h.call(PREFIX + "r32", [im, h.const(1028)])
    volume = h.calc("int.mul.wrap", [blocks, block])
    inside = h.calc("compare.le", [size, volume], "bool")
    shape = h.calc("bool.and", [aligned, nonempty], "bool")
    valid = h.calc("bool.and", [shape, inside], "bool")
    h.branch(valid, "binding", [im, ctx, out, index, ino, at, size, block], "bad", [])
    im, ctx, out, index, ino, at, size, block = h.block("binding", "image:readbuf,context:mutbuf,output:mutbuf,index:u64,inode:u64,at:u64,size:u64,block:u64")
    row = h.add(h.calc("int.mul.wrap", [index, h.const(64)]), 192)
    typed_size = h.call("dfo_op_state_at", [ctx, h.add(row, 32)])
    bound = h.calc("compare.eq", [size, typed_size], "bool")
    h.branch(bound, "publish", [im, out, ino, at, size, block], "bad", [])
    # No context view enters publish. All metadata reads precede the first store.
    im, out, ino, at, size, block = h.block("publish", "image:readbuf,output:mutbuf,inode:u64,at:u64,size:u64,block:u64")
    mode = h.call(PREFIX + "r16", [im, at])
    links = h.read_inode(im, at, 26, 16)
    uid = h.linux_id(im, at, 2, 120)
    gid = h.linux_id(im, at, 24, 122)
    blocks = h.read_inode(im, at, 28, 32)
    atime = h.signed_seconds(h.read_inode(im, at, 8, 32))
    mtime = h.signed_seconds(h.read_inode(im, at, 16, 32))
    ctime = h.signed_seconds(h.read_inode(im, at, 12, 32))
    packed_mode_uid = h.calc("bit.or", [mode, h.calc("int.shl.checked", [uid, h.const(32)])])
    zero, dev = h.const(0), h.const(1)
    words = [dev, ino, links, packed_mode_uid, gid, zero, size, block, blocks,
             atime, zero, mtime, zero, ctime, zero, zero, zero, zero]
    for offset, value in enumerate(words):
        h.call("dfo_op_put", [out, h.const(offset * 8), value], "u32")
    h.ret(zero)
    value, = h.block("error", "value:u64")
    h.ret(value)
    for label, errno in [("notdir", -20), ("unsupported", -95), ("bad", -5)]:
        h.block(label, "")
        h.ret(h.const(errno & ((1 << 64) - 1)))
    h.line("end")
    return "\n".join(h.lines) + "\n"

def helper_closure(linear):
    all_functions = functions(linear)
    seeds = {"edl_super_validate", "edl_inode_get", "edl_file_size", "edl_block_size"}
    closure = set(seeds)
    pending = list(seeds)
    while pending:
        name = pending.pop()
        require(name in all_functions, "Missing original metadata helper: " + name)
        for callee in re.findall(r'"function":"([A-Za-z0-9_]+)"', all_functions[name]):
            require(callee in all_functions, "Unclosed original helper call: " + callee)
            if callee not in closure:
                closure.add(callee)
                pending.append(callee)
    ordered = [name for name in all_functions if name in closure]
    require(ordered == HELPERS, "Original metadata helper closure differs")
    return {name: all_functions[name] for name in ordered}

def renamed_helper(name, body):
    result = body.replace("fn " + name + "(", "fn " + PREFIX + name[4:] + "(", 1)
    for callee in HELPERS:
        result = result.replace('"function":"' + callee + '"',
                                '"function":"' + PREFIX + callee[4:] + '"')
    return result

def inverse_helper(name, body):
    result = body.replace("fn " + PREFIX + name[4:] + "(", "fn " + name + "(", 1)
    for callee in HELPERS:
        result = result.replace('"function":"' + PREFIX + callee[4:] + '"',
                                '"function":"' + callee + '"')
    return result

def reverse_dispatch(body):
    require(body.count(ADAPTER) == 1 and body.count(NEW_BRANCH) == 1,
            "Derived dispatcher patch inventory differs")
    return body.replace(ADAPTER, "", 1).replace(NEW_BRANCH, OLD_BRANCH, 1)

def verify_inverse(source, original_owner, original_linear):
    before, after = functions(original_owner), functions(source)
    require(len(before) == 112, "Original complete function inventory differs")
    require(list(after)[:len(before)] == list(before), "Old function order differs")
    unchanged = []
    for name, body in before.items():
        restored = reverse_dispatch(after[name]) if name == DISPATCH else after[name]
        require(restored == body, "Complete owner function inverse differs: " + name)
        if name != DISPATCH:
            unchanged.append({"name": name, "bytes": len(body.encode()), "sha256": sha(body.encode())})
    original_header = original_owner[:original_owner.index("fn ")]
    require(source[:source.index("fn ")] == original_header, "Original HIA profile/ABI header differs")
    helpers = helper_closure(original_linear)
    records = []
    for name, body in helpers.items():
        candidate = after[PREFIX + name[4:]]
        require(inverse_helper(name, candidate) == body, "Complete parser helper inverse differs: " + name)
        records.append({"original": name, "derived": PREFIX + name[4:],
                        "original_bytes": len(body.encode()), "original_sha256": sha(body.encode()),
                        "derived_bytes": len(candidate.encode()), "derived_sha256": sha(candidate.encode())})
    require(after.get("dfstat1_fstat") == fstat_function(), "New fstat body differs")
    expected_names = list(before) + ["dfstat1_fstat"] + [PREFIX + name[4:] for name in HELPERS]
    require(list(after) == expected_names, "Derived complete function inventory differs")
    calls = set(re.findall(r'"function":"([A-Za-z0-9_]+)"', source))
    require(calls <= set(after) | set(IMPORTS), "Derived call graph is not closed")
    require(len(after) <= 128 and len(source.encode()) <= 1048576, "Derived compiler profile exceeded")
    require(all(source.count('"function":"' + name + '"') == 1 for name in IMPORTS),
            "Original provider call-site counts differ")
    return {"old_complete_functions": 112, "unchanged_complete_functions": unchanged,
            "unchanged_complete_function_count": len(unchanged), "dispatcher_complete_inverse": True,
            "metadata_helpers": records, "metadata_helper_count": len(records),
            "total_functions": len(after), "closed_calls": sorted(calls),
            "exports": list(EXPORTS), "imports": list(IMPORTS)}

def author(root=ROOT):
    originals = pinned_sources(root)
    old = originals["src/ext2_dir_fd_owner.hepta"].decode()
    linear = originals["src/ext2_dir_linear.hepta"].decode()
    require(old.count(OLD_BRANCH) == 1 and old.count(ANCHOR) == 1,
            "Original exact dispatcher patch sites differ")
    patched = old.replace(OLD_BRANCH, NEW_BRANCH, 1).replace(ANCHOR, ADAPTER + ANCHOR, 1)
    result = patched + fstat_function() + "".join(
        renamed_helper(name, body) for name, body in helper_closure(linear).items())
    inverse = verify_inverse(result, old, linear)
    raw = result.encode()
    report = {
        "schema": "heptakernel.ext2-dir-fd-stat-owner-v1-authorship.v1",
        "source_bytes": len(raw), "source_sha256": sha(raw),
        "source_git_blob": git_blob(raw), "original_sources": copy.deepcopy(PINS),
        "inverse": inverse, "original_abi_and_shape_preserved": True,
        "only_old_function_changed": DISPATCH,
        "only_new_dispatch_number": 5,
        "metadata_only_no_directory_data_mapping": True,
        "default_runtime_integrated": False,
        "native_compilations": 0, "native_calls": 0, "guest_executions": 0,
    }
    require(json.loads(json.dumps(report)) == report, "Authorship is not JSON stable")
    return raw, report

def abi_document(root=ROOT):
    originals = pinned_sources(root)
    abi = json.loads(originals["compatibility/native-ext2-dir-fd-owner-abi.json"])
    abi["schema"] = "heptakernel.native-ext2-dir-fd-stat-owner-v1-abi.v1"
    abi["derived_from"] = {
        "source": "src/ext2_dir_fd_owner.hepta",
        "source_sha256": PINS["src/ext2_dir_fd_owner.hepta"]["sha256"],
        "abi": "compatibility/native-ext2-dir-fd-owner-abi.json",
        "abi_sha256": PINS["compatibility/native-ext2-dir-fd-owner-abi.json"]["sha256"],
        "preserved_complete_functions": 111,
        "dispatcher_inverse": "Remove the three stat_v1 blocks and reverse its single outgoing nr5 routing edge.",
        "unchanged_exports_imports_shapes": True,
    }
    abi["dispatch"]["5"] = (
        "After the unchanged shape/common/fd guards: regular -> -EOPNOTSUPP without reading image; "
        "directory -> metadata-only fstat of its bound ext2 inode. No canonical carrier metadata.")
    abi["order"]["stat_v1"] = [
        "Unchanged exact context/output shape, otherwise -EINVAL before contents/image.",
        "Unchanged complete header/canonical/mirror/all-typed-row guard, otherwise -EIO.",
        "Unchanged low32 fd lookup, otherwise -EBADF.",
        "Typed regular kind -> -EOPNOTSUPP without reading image.",
        "Complete original super_validate then inode_get; propagate their original negative errors.",
        "Non-directory inode -> -ENOTDIR.",
        "Original file_size >1MiB -> -EOPNOTSUPP.",
        "Zero size, size not aligned to the actual block size, or size greater than declared volume -> -EIO.",
        "Image inode size must equal the typed directory size; otherwise -EIO.",
        "Read all inode metadata, then publish exactly output[0:144]; return zero.",
    ]
    abi["output"]["fstat"] = {
        "offset": 0, "bytes": 144, "suffix_144_4096_preserved": True,
        "all_refusals_preserve_full_output": True,
        "request_pointer_ignored": True, "not_usercopy": True,
    }
    abi["mutation"]["fstat"] = (
        "The entire image and 1336192-byte context remain unchanged on every outcome. "
        "Every refusal preserves all 4096 output bytes. Success changes only [0:144], "
        "after all guards and metadata reads, including zeroing all stat padding and unused words. "
        "No OFD cursor or generation change, no scratch publication.")
    abi["stat_v1"] = {
        "architecture": "Linux x86-64 stat, little-endian, 144 bytes",
        "metadata_source": "Bound real ext2 inode; original canonical directory carrier is not metadata.",
        "data_blocks_read_or_mapped": False,
        "image_lifetime_revalidated": False,
        "same_immutable_image_is_original_precondition": True,
        "uid_gid_policy": {
            "uid32_enabled": True, "initial_identity_namespace": True,
            "raw_formula": "lo16 | (hi16 << 16)",
            "invalid_raw_id": 4294967295, "overflow_uid": 65534, "overflow_gid": 65534,
            "mount_or_namespace_configuration_supported": False,
        },
        "seconds_policy": "Sign extend raw 32-bit atime/mtime/ctime to signed 64-bit; all nanoseconds zero.",
        "device_policy": {
            "st_dev": 1, "st_rdev": 0,
            "origin": "Explicit caller resident-namespace policy, not extracted from the ext2 image.",
        },
        "fields": [
            {"name": "st_dev", "offset": 0, "bytes": 8, "value": "resident namespace 1"},
            {"name": "st_ino", "offset": 8, "bytes": 8, "value": "typed bound external inode"},
            {"name": "st_nlink", "offset": 16, "bytes": 8, "value": "inode le16 at +26"},
            {"name": "st_mode", "offset": 24, "bytes": 4, "value": "full inode mode le16"},
            {"name": "st_uid", "offset": 28, "bytes": 4, "value": "UID32 from inode +2/+120, munged invalid ID"},
            {"name": "st_gid", "offset": 32, "bytes": 4, "value": "GID32 from inode +24/+122, munged invalid ID"},
            {"name": "padding", "offset": 36, "bytes": 4, "value": "zero"},
            {"name": "st_rdev", "offset": 40, "bytes": 8, "value": "zero"},
            {"name": "st_size", "offset": 48, "bytes": 8, "value": "original file_size, equal typed size"},
            {"name": "st_blksize", "offset": 56, "bytes": 8, "value": "original actual block_size"},
            {"name": "st_blocks", "offset": 64, "bytes": 8, "value": "inode le32 at +28, already 512-byte units"},
            {"name": "st_atime", "offset": 72, "bytes": 8, "value": "signed inode le32 at +8"},
            {"name": "st_atime_nsec", "offset": 80, "bytes": 8, "value": "zero"},
            {"name": "st_mtime", "offset": 88, "bytes": 8, "value": "signed inode le32 at +16"},
            {"name": "st_mtime_nsec", "offset": 96, "bytes": 8, "value": "zero"},
            {"name": "st_ctime", "offset": 104, "bytes": 8, "value": "signed inode le32 at +12"},
            {"name": "st_ctime_nsec", "offset": 112, "bytes": 8, "value": "zero"},
            {"name": "unused", "offset": 120, "bytes": 24, "value": "zero"},
        ],
        "linux_reference": {
            "commit": LINUX_COMMIT, "git_blobs": dict(LINUX_SOURCES),
            "qualification_scope": "Fixed documented metadata policy, not a configurable Linux mount or namespace.",
        },
        "parser_dependency": {
            "source": "src/ext2_dir_linear.hepta",
            "source_sha256": PINS["src/ext2_dir_linear.hepta"]["sha256"],
            "whole_functions_rename_only": list(HELPERS),
            "whole_function_inverse_required": True,
        },
        "native_subject_execution_by_author": False,
    }
    abi["excluded"] = [
        item for item in abi["excluded"] if item != "Directory stat/fstat metadata"
    ] + [
        "Regular-file fstat metadata in this router",
        "Configurable mount device numbers, UID16 mode or user namespaces",
        "Physical image adoption or lifetime proof",
    ]
    return abi

def abi_bytes(root=ROOT):
    return (json.dumps(abi_document(root), sort_keys=True, indent=2) + "\n").encode()

def check(root=ROOT):
    root = Path(root)
    raw, report = author(root)
    require((root / SOURCE_REL).read_bytes() == raw, "Authored fstat source differs")
    expected_abi = abi_bytes(root)
    require((root / ABI_REL).read_bytes() == expected_abi, "Authored fstat ABI differs")
    report.update({"source_exact": True, "abi_exact": True,
                   "abi_bytes": len(expected_abi), "abi_sha256": sha(expected_abi),
                   "exports": list(EXPORTS), "imports": list(IMPORTS),
                   "context_bytes": 1336192, "output_bytes": 4096, "stat_bytes": 144})
    require(json.loads(json.dumps(report)) == report, "Checked report is not JSON stable")
    return report

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--manifest", type=Path)
    args = parser.parse_args()
    if args.write:
        raw, _ = author()
        SOURCE.write_bytes(raw)
        ABI.write_bytes(abi_bytes())
    report = check()
    if args.manifest:
        args.manifest.parent.mkdir(parents=True, exist_ok=True)
        args.manifest.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(report, sort_keys=True))

if __name__ == "__main__":
    main()
