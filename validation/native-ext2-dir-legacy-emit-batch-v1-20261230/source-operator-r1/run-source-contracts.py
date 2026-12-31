#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned legacy ext2 coordinator file/text/model contracts; no native execution.
Authored SOURCE ONLY. The operator owns the first isolated execution.
"""
from __future__ import annotations
import argparse
import contextlib
import copy
import struct
import hashlib
import importlib.util
import json
import os
import re
import signal
import stat
import sys
import sysconfig
import time
import traceback
import unittest
from pathlib import Path

SCHEMA = "heptakernel.ext2-dir-legacy-emit-batch-v1-source-contract-run.v1"
SIGNALS = (signal.SIGINT, signal.SIGTERM)
MAX_READ = 16 * 1024 * 1024

MANIFEST_SHA256 = "182e214887cd1224a0cdfe5aefb2eaf0c96e3bb6ecf0ad397f880927b491ae60"
EXPECTED = json.loads(r'''{
  "schema": "heptakernel.ext2-dir-legacy-emit-batch-v1-source-contract-inputs.v1",
  "source_root": "/tmp/heptakernel-0095-ext2-dir-legacy-coordinator-source-r1/worktree",
  "source_freeze": {
    "git_blob": "e3e79c306e6a46c2779002ed75a346b563a3dcab",
    "bytes": 29191,
    "sha256": "8c69bc7bb7a82d21b1c5983ee319fac98663a0b24b2f66b5947f2bedd331836e"
  },
  "python": {
    "path": "/usr/bin/python3.12",
    "bytes": 8014048,
    "sha256": "665275d9e92ca17f6d04903b20c235ff1071d121c0a920ce1e08b6f234c7091a",
    "mode": 493
  },
  "files": [
    {
      "path": "compatibility/hia-link-disjoint-toolchain-lock.json",
      "bytes": 4436,
      "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04",
      "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",
      "mode": 420
    },
    {
      "path": "compatibility/hia-link-views-toolchain-lock.json",
      "bytes": 2823,
      "sha256": "2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67",
      "git_blob": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e",
      "mode": 420
    },
    {
      "path": "compatibility/native-ext2-dir-emit-batch-abi.json",
      "bytes": 3901,
      "sha256": "664fa817b0e3f4c864a5f112c2aec06e6cacd735e2cdcc8c03dd357a8a4ee981",
      "git_blob": "4b3c145e34954312131359b772433a5a53a8e470",
      "mode": 420
    },
    {
      "path": "compatibility/native-ext2-dir-legacy-emit-batch-v1-abi.json",
      "bytes": 15251,
      "sha256": "f568af32723012f972cab7c857c39ebe2c361addba252327efc391846b60479b",
      "git_blob": "f805fb2a1df7f6d749b2f48488fb409234429027",
      "mode": 420
    },
    {
      "path": "compatibility/native-ext2-dir-linear-abi.json",
      "bytes": 2708,
      "sha256": "28d943ef24efb11c4c42b1c074b7e38a65c0f73154dc46011f2b13d79d1c87ab",
      "git_blob": "485de00bf09a55d4d3450069897cf42fda2d83ab",
      "mode": 420
    },
    {
      "path": "compatibility/native-ext2-dir-snapshot-abi.json",
      "bytes": 4586,
      "sha256": "b9b751e0dd3869c44e866497f4d53dbdc0552c5b663116ff589499ef7bea8f90",
      "git_blob": "22854274bf1310ea7f11cca9c05ae9ac192cb7aa",
      "mode": 420
    },
    {
      "path": "compatibility/native-ext2-dir-snapshot-linux-lock.json",
      "bytes": 1056,
      "sha256": "c8a55e35a34c9cc35fe8eef0b8d88a32f52be9063291c716ef3464ed96b9ddd2",
      "git_blob": "f08cdc8483d5c5ac2ff2fd2af0a8b1026fb048b3",
      "mode": 420
    },
    {
      "path": "compatibility/native-linux-dirent-batch-v1-abi.json",
      "bytes": 6336,
      "sha256": "18854a3bb2ed14de4df1dd814bbe500fbf94a600a903c446f63601c37696195b",
      "git_blob": "8ef6970a23d6647375975b1a7b703beeb82c5cf5",
      "mode": 420
    },
    {
      "path": "compatibility/native-linux-dirent-batch-v1-linux-source-lock.json",
      "bytes": 13834,
      "sha256": "74c854b03c26a373fe467cc8ed7623ef73b8481a98bd3328d00ff45db13abd10",
      "git_blob": "c338a7ad2ebddbb2149fa593e5c2bf2936386cab",
      "mode": 420
    },
    {
      "path": "compatibility/native-linux-dirent64-batch-linux-source-lock.json",
      "bytes": 5201,
      "sha256": "48795618cce0f92f9a73d33d08263a9cd3053193a134cfd6789454c905543cd5",
      "git_blob": "ce4e3de51dedbd1cd991142254c67e081cfd7351",
      "mode": 420
    },
    {
      "path": "docs/native-ext2-dir-legacy-emit-batch-v1.md",
      "bytes": 10100,
      "sha256": "8d0172322f1bb2ee951d5b8b932dc89e6c484f8ccbf527e14842436b66ed80a2",
      "git_blob": "9f91df1998092eef4b1d01b2ffa8aa388540ef68",
      "mode": 420
    },
    {
      "path": "src/ext2_dir_emit_batch.hepta",
      "bytes": 13463,
      "sha256": "07954e852ac56d9d86a7c5fadd9908d2a01f3b5a716a5629bb8942de74222e0c",
      "git_blob": "05dd93deb65db593b0135cf53e41dc2eb0f28ba3",
      "mode": 420
    },
    {
      "path": "src/ext2_dir_legacy_emit_batch_v1.hepta",
      "bytes": 13549,
      "sha256": "c1ed8147b35a61da134a88288598e7eeb1c7d1f61aeb53a60394fcd7d92b6225",
      "git_blob": "9ba84bafcded1a8f1b52012e73873b9e322e8305",
      "mode": 420
    },
    {
      "path": "src/ext2_dir_linear.hepta",
      "bytes": 37782,
      "sha256": "28b6e511b40ce7302802f0cb29d1269bcc110111592f139adc7cbb72de8a1b9d",
      "git_blob": "944812fc213e6f9d1a2787fd6802076cffc55139",
      "mode": 420
    },
    {
      "path": "src/ext2_dir_snapshot.hepta",
      "bytes": 21858,
      "sha256": "25572e22b489d3b1459099ff4496d39e84c308068a057f3c62c1b0f492f87566",
      "git_blob": "b25099026f3b228809f4d1bdd7e35fb5d0032184",
      "mode": 420
    },
    {
      "path": "src/linux_dirent64_batch.hepta",
      "bytes": 15405,
      "sha256": "6130a8300cb12471f7a41de08829cfde702ccca58af4175c8c43d90b41f2634c",
      "git_blob": "7766cedb71ca87e49752e8d6c36b0c55ddcb9731",
      "mode": 420
    },
    {
      "path": "src/linux_dirent_batch_v1.hepta",
      "bytes": 15466,
      "sha256": "67d281f7a23eff927330fae9ca05c0f4b77852daca5870258ba66e75ae0ef731",
      "git_blob": "69c1b10148a538135c0caf4e2d0c80e302393250",
      "mode": 420
    },
    {
      "path": "tests/ext2_dir_legacy_emit_batch_v1_cases.py",
      "bytes": 28470,
      "sha256": "eb439d1bf6384ceac126092ca55bbb9fc92ecf42af79b504408617621481b3f5",
      "git_blob": "cc6ea398c129f07403d1096426e9dfc4e9f9f815",
      "mode": 420
    },
    {
      "path": "tests/ext2_dir_legacy_emit_batch_v1_hand_vectors.json",
      "bytes": 35385,
      "sha256": "38532cd193fcfc496dfcc789ba21f34bad6bb5f4614ffd443ff8fdfbc3d8d7d1",
      "git_blob": "bcb9f3491a2f1fe1953156261c97ed0afa93e2fd",
      "mode": 420
    },
    {
      "path": "tests/linux_reference/dirent64_locked/arch/x86/entry/syscalls/syscall_64.tbl",
      "bytes": 15906,
      "sha256": "37794e7f9eb8dde12f95257c9414b0255fb008a8767be010b77717379aaa37c2",
      "git_blob": "d5b6045b0090cce8f4fe91d113b53d6b814fde45",
      "mode": 420
    },
    {
      "path": "tests/linux_reference/dirent64_locked/fs/readdir.c",
      "bytes": 15649,
      "sha256": "6a0ecdcbd99e8ad8336ad73fa2f04d3d0b562eb929263e63131222343bea424f",
      "git_blob": "f2288841337ad10eea121f64db86109aff1ca104",
      "mode": 420
    },
    {
      "path": "tests/linux_reference/dirent64_locked/include/linux/dirent.h",
      "bytes": 215,
      "sha256": "f2e71177f3542c6876e718edef445471bfb6d7a62e5d0f8f7c2ee117cb1a15e6",
      "git_blob": "99002220cd452646b924f76f3c37909d804a67d4",
      "mode": 420
    },
    {
      "path": "tests/linux_reference/dirent64_locked/include/linux/fs.h",
      "bytes": 122888,
      "sha256": "6def74ebab45e42fe0ef053bae24a8747604c3bc8e87386bc0ceaaa5ddea7eae",
      "git_blob": "0296f1f98986ea0be41e58aad7f15e72130e2446",
      "mode": 420
    },
    {
      "path": "tests/linux_reference/dirent64_locked/include/linux/fs_dirent.h",
      "bytes": 2149,
      "sha256": "b5ba0af7f5f8249ba82505541b9e12f9700ce6ab2758ab0f13bdbcde4170200b",
      "git_blob": "92f75c5bac19022d2e28335d7722955764895ff3",
      "mode": 420
    },
    {
      "path": "tests/linux_reference/dirent64_locked/include/uapi/linux/limits.h",
      "bytes": 947,
      "sha256": "5c047eb319a61e211442af30493b420eb9e721a1eceee552258dce0d5a26dede",
      "git_blob": "6bcbe306876196e53064dcd2f4099696208a1a48",
      "mode": 420
    },
    {
      "path": "tests/linux_reference/dirent64_locked/include/uapi/linux/stat.h",
      "bytes": 7879,
      "sha256": "c900a05e031d999074db5ac3567f651ce2cf2f9f9e0a686810d6453c9f8b9526",
      "git_blob": "1686861aae20a6e4f3aec35a301016deaecae870",
      "mode": 420
    },
    {
      "path": "tests/linux_reference/dirent_batch_v1_locked/arch/x86/include/uapi/asm/bitsperlong.h",
      "bytes": 321,
      "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
      "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
      "mode": 420
    },
    {
      "path": "tests/linux_reference/dirent_batch_v1_locked/include/uapi/asm-generic/bitsperlong.h",
      "bytes": 1107,
      "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6",
      "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
      "mode": 420
    },
    {
      "path": "tests/linux_reference/ext2_dir_snapshot_locked/fs/ext2/dir.c",
      "bytes": 18918,
      "sha256": "d7195316f38d2d7ad0c47f95bec609d097c12735fafc9d61302e1fc3dcd29144",
      "git_blob": "e17bbc7598c143b5562df91b4dfee7e845a6b096",
      "mode": 420
    },
    {
      "path": "tests/linux_reference/ext2_dir_snapshot_locked/fs/ext2/ext2.h",
      "bytes": 28069,
      "sha256": "057180df37dddef8824583de3e882717ff8599fab40a8bb0c9aa9e36b06f4f65",
      "git_blob": "5642451bf191730b20d699afb2de96e72cd0c521",
      "mode": 420
    },
    {
      "path": "tests/linux_reference/ext2_dir_snapshot_locked/fs/fs_dirent.c",
      "bytes": 2606,
      "sha256": "ba2c7425832e2256d1fa28ce53c5d13b739870b7a0a18a82038f882c2bc1d898",
      "git_blob": "e5e08f21381653114e66f1841138c6452522fa87",
      "mode": 420
    },
    {
      "path": "tests/linux_reference/ext2_dir_snapshot_locked/include/linux/fs_dirent.h",
      "bytes": 2149,
      "sha256": "b5ba0af7f5f8249ba82505541b9e12f9700ce6ab2758ab0f13bdbcde4170200b",
      "git_blob": "92f75c5bac19022d2e28335d7722955764895ff3",
      "mode": 420
    },
    {
      "path": "tests/test_ext2_dir_legacy_emit_batch_v1_source.py",
      "bytes": 31724,
      "sha256": "16cdce9fa8d3cb05973b118f3254dc70dcb08a2bddfdd23dcde7426001c1bc65",
      "git_blob": "439b4c0465dc83c88e7a4da9adebbc40d94bc9d6",
      "mode": 420
    },
    {
      "path": "tools/author_ext2_dir_emit_batch.py",
      "bytes": 9317,
      "sha256": "77c0f75358ac6b42b58844de6916de7c5dfa1f5694e2b3fd1d051180aefc621e",
      "git_blob": "b674ae048adf9bc5d4b0191cac30e1176c411221",
      "mode": 420
    },
    {
      "path": "tools/author_ext2_dir_legacy_emit_batch_v1.py",
      "bytes": 17278,
      "sha256": "8a0d3cde26f1c1c18c11203ecc9fdbdfe19e077707d73e8db9e3c551a76a0b20",
      "git_blob": "bac7d6bc5f9df022a20d6023ad0641bedc422a2e",
      "mode": 420
    }
  ],
  "expected_tests": [
    "test_ext2_dir_legacy_emit_batch_v1_source.LegacyExt2CoordinatorSourceContracts.test_capacity_refusal_before_image",
    "test_ext2_dir_legacy_emit_batch_v1_source.LegacyExt2CoordinatorSourceContracts.test_catalog_model_full_owners_and_limits",
    "test_ext2_dir_legacy_emit_batch_v1_source.LegacyExt2CoordinatorSourceContracts.test_complete_preflight_precedes_inrange_cursor",
    "test_ext2_dir_legacy_emit_batch_v1_source.LegacyExt2CoordinatorSourceContracts.test_continuation_never_recomputes_model",
    "test_ext2_dir_legacy_emit_batch_v1_source.LegacyExt2CoordinatorSourceContracts.test_cross_block_cookie_is_next_live_position",
    "test_ext2_dir_legacy_emit_batch_v1_source.LegacyExt2CoordinatorSourceContracts.test_dtype_feature_and_unknown_value",
    "test_ext2_dir_legacy_emit_batch_v1_source.LegacyExt2CoordinatorSourceContracts.test_eof_skips_emitter_and_preserves_unused_slots",
    "test_ext2_dir_legacy_emit_batch_v1_source.LegacyExt2CoordinatorSourceContracts.test_exact_types_and_selected_model_domain",
    "test_ext2_dir_legacy_emit_batch_v1_source.LegacyExt2CoordinatorSourceContracts.test_first_negative_commits_first_live",
    "test_ext2_dir_legacy_emit_batch_v1_source.LegacyExt2CoordinatorSourceContracts.test_five_step_retained_capacity_retry",
    "test_ext2_dir_legacy_emit_batch_v1_source.LegacyExt2CoordinatorSourceContracts.test_full_width_controls_do_not_alias_low_words",
    "test_ext2_dir_legacy_emit_batch_v1_source.LegacyExt2CoordinatorSourceContracts.test_image_pack_matches_independent_literal",
    "test_ext2_dir_legacy_emit_batch_v1_source.LegacyExt2CoordinatorSourceContracts.test_linear_failure_mutates_only_request_word",
    "test_ext2_dir_legacy_emit_batch_v1_source.LegacyExt2CoordinatorSourceContracts.test_long_raw_name_preserves_padding_and_suffix",
    "test_ext2_dir_legacy_emit_batch_v1_source.LegacyExt2CoordinatorSourceContracts.test_manifest_summary_is_prepared_data_without_model_calls",
    "test_ext2_dir_legacy_emit_batch_v1_source.LegacyExt2CoordinatorSourceContracts.test_manual_retained_two_steps",
    "test_ext2_dir_legacy_emit_batch_v1_source.LegacyExt2CoordinatorSourceContracts.test_manual_vectors_ordinary",
    "test_ext2_dir_legacy_emit_batch_v1_source.LegacyExt2CoordinatorSourceContracts.test_model_leaves_input_mapping_and_byte_owners_unchanged",
    "test_ext2_dir_legacy_emit_batch_v1_source.LegacyExt2CoordinatorSourceContracts.test_ordinary_catalog_count_and_unique_ids",
    "test_ext2_dir_legacy_emit_batch_v1_source.LegacyExt2CoordinatorSourceContracts.test_out_of_range_cursor_precedes_structural_error",
    "test_ext2_dir_legacy_emit_batch_v1_source.LegacyExt2CoordinatorSourceContracts.test_pinned_sources",
    "test_ext2_dir_legacy_emit_batch_v1_source.LegacyExt2CoordinatorSourceContracts.test_positive_prefix_is_not_snapshot_end",
    "test_ext2_dir_legacy_emit_batch_v1_source.LegacyExt2CoordinatorSourceContracts.test_record_lengths_and_raw_type_values",
    "test_ext2_dir_legacy_emit_batch_v1_source.LegacyExt2CoordinatorSourceContracts.test_retained_rejects_cursor_reset",
    "test_ext2_dir_legacy_emit_batch_v1_source.LegacyExt2CoordinatorSourceContracts.test_retained_rejects_inode_or_image_replacement",
    "test_ext2_dir_legacy_emit_batch_v1_source.LegacyExt2CoordinatorSourceContracts.test_retained_rejects_output_reset",
    "test_ext2_dir_legacy_emit_batch_v1_source.LegacyExt2CoordinatorSourceContracts.test_retained_rejects_scratch_reset",
    "test_ext2_dir_legacy_emit_batch_v1_source.LegacyExt2CoordinatorSourceContracts.test_retained_wide_capacity_is_preserved_on_refusal",
    "test_ext2_dir_legacy_emit_batch_v1_source.LegacyExt2CoordinatorSourceContracts.test_shape_refuses_before_image",
    "test_ext2_dir_legacy_emit_batch_v1_source.LegacyExt2CoordinatorSourceContracts.test_snapshot_limit_uses_next_live_across_deleted_record",
    "test_ext2_dir_legacy_emit_batch_v1_source.LegacyExt2CoordinatorSourceContracts.test_zero_capacity_still_checks_image"
  ]
}
''')

ROOT = Path(EXPECTED["source_root"])
TEST_MODULE = "test_ext2_dir_legacy_emit_batch_v1_source"
PROJECT = {
    "author_ext2_dir_legacy_emit_batch_v1": ROOT / "tools/author_ext2_dir_legacy_emit_batch_v1.py",
    "ext2_dir_legacy_emit_batch_v1_cases": ROOT / "tests/ext2_dir_legacy_emit_batch_v1_cases.py",
    TEST_MODULE: ROOT / "tests/test_ext2_dir_legacy_emit_batch_v1_source.py",
}
SOURCE_PATHS = {str(ROOT / row["path"]) for row in EXPECTED["files"]}

def need(condition, message):
    if not condition:
        raise ValueError(message)

def exact(a, b):
    if type(a) is not type(b):
        return False
    if type(a) is dict:
        return a.keys() == b.keys() and all(exact(a[k], b[k]) for k in a)
    if type(a) in (list, tuple):
        return len(a) == len(b) and all(exact(x, y) for x, y in zip(a, b))
    return a == b

def strict_manifest(raw):
    def pairs(items):
        value = {}
        for key, item in items:
            need(key not in value, "Duplicate JSON key")
            value[key] = item
        return value
    def reject(token):
        raise ValueError("Non-integer JSON number: " + token)
    value = json.loads(raw, object_pairs_hook=pairs, parse_float=reject, parse_constant=reject)
    def types(item):
        need(type(item) in (dict, list, str, int), "Manifest type is not permitted")
        if type(item) is dict:
            for key, child in item.items():
                need(type(key) is str, "Manifest key must be a string")
                types(child)
        elif type(item) is list:
            for child in item:
                types(child)
    types(value)
    return value

def canonical(path):
    path = Path(path)
    need(path.is_absolute() and str(path) == os.path.normpath(str(path)),
         "Canonical absolute ordinary path required")
    need(all(not part.startswith(".hepta-") and part not in (".", "..") for part in path.parts),
         "Reserved or relative path")
    need(path.resolve(strict=False) == path, "Symlink or noncanonical path")
    for parent in reversed(path.parents):
        info = parent.lstat()
        need(stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode),
             "Parent is not an ordinary directory")
    return path

def stat_key(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)

def read(path):
    path = canonical(path)
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and not stat.S_ISLNK(before.st_mode),
         "Ordinary regular file required: " + str(path))
    need(0 <= before.st_size <= MAX_READ, "File exceeds explicit read bound")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        opened = os.fstat(fd)
        need(stat_key(before) == stat_key(opened), "Opened file changed")
        chunks = []
        remaining = MAX_READ + 1
        while remaining:
            chunk = os.read(fd, min(1024 * 1024, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        ended = os.fstat(fd)
        after = path.lstat()
        need(len(data) == before.st_size and stat_key(before) == stat_key(ended) == stat_key(after),
             "File changed while reading")
    finally:
        os.close(fd)
    identity = {
        "path": str(path), "bytes": len(data), "mode": stat.S_IMODE(before.st_mode),
        "sha256": hashlib.sha256(data).hexdigest(),
        "git_blob": hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest(),
        "stat": {"device": str(before.st_dev), "inode": str(before.st_ino),
                 "mtime_ns": str(before.st_mtime_ns), "ctime_ns": str(before.st_ctime_ns)},
    }
    return data, identity

def bound(path, pin):
    raw, observed = read(path)
    for key in ("bytes", "sha256", "git_blob", "mode"):
        if key in pin:
            need(exact(observed[key], pin[key]), "File identity differs: " + str(path) + " / " + key)
    return raw, observed

def write_bytes(path, data, mode=0o600):
    path = Path(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(data)
            stream.flush()
            os.fsync(fd)
    finally:
        os.close(fd)

def save(path, value):
    path = Path(path)
    temporary = path.with_name(path.name + ".next")
    data = (json.dumps(value, sort_keys=True, indent=2) + "\n").encode("utf-8")
    write_bytes(temporary, data)
    os.replace(temporary, path)

def freeze(manifest_path, self_path, self_sha):
    raw, manifest_id = bound(manifest_path, {"sha256": MANIFEST_SHA256})
    manifest = strict_manifest(raw)
    need(exact(manifest, EXPECTED), "Exact fixed thirty-five-source manifest required")
    own, own_id = bound(self_path, {"sha256": self_sha})
    interpreter = Path(sys.executable).resolve(strict=True)
    need(str(interpreter) == EXPECTED["python"]["path"], "Original interpreter path differs")
    _, python_id = bound(interpreter, EXPECTED["python"])
    frozen = {str(manifest_path): manifest_id, str(self_path): own_id,
              str(interpreter): python_id}
    contents = {}
    for row in EXPECTED["files"]:
        path = ROOT / row["path"]
        data, item = bound(path, row)
        frozen[str(path)] = item
        contents[row["path"]] = data
    return frozen, contents, raw, own

class Cancelled(BaseException):
    pass

class Boundary:
    """Audit the reviewed pure-Python import/test scope, not hostile Python."""
    def __init__(self, stream, sources, metadata_paths, output):
        self.stream = stream
        self.sources = set(sources)
        self.metadata = set(metadata_paths)
        self.output = str(output)
        self.stdlib = str(Path(sysconfig.get_path("stdlib")).resolve(strict=True))
        self.zip_roots = tuple(str(Path(p)) for p in sys.path
                               if p and re.fullmatch(r"python[0-9]+\.zip", Path(p).name))
        self.rows = []
        self.active = False
        self.closed = False
        self.completed = False
        self.process_attempts = 0
        self.ctypes_attempts = 0
        self.rejected_attempts = 0
        self.extra_project_import_attempts = 0
        self.cache_probe_refusals = 0
        self.cache_probes = {importlib.util.cache_from_source(str(path)): str(path)
                             for path in PROJECT.values()}

    def inside(self, path, root):
        return path == root or path.startswith(root + "/")

    def stdlib_file(self, filename):
        return self.inside(filename, self.stdlib) or any(
            self.inside(filename, path) for path in self.zip_roots)

    def record(self, name, fields, allowed):
        row = {"index": len(self.rows), "event": name, "allowed": allowed,
               "monotonic_ns": str(time.monotonic_ns()), **fields}
        self.rows.append(row)
        self.stream.write(json.dumps(row, sort_keys=True) + "\n")
        self.stream.flush()
        if not allowed:
            self.rejected_attempts += 1
            raise RuntimeError("File-only audit refused " + name)

    def observe(self, name, args):
        if not self.active:
            return
        process = name in {
            "subprocess.Popen", "os.system", "os.fork", "os.forkpty", "os.exec",
            "os.posix_spawn", "os.posix_spawnp", "pty.spawn", "os.startfile",
            "os.startfile/2", "_posixsubprocess.fork_exec",
        } or name.startswith("os.spawn")
        if process:
            self.process_attempts += 1
            self.record(name, {"classification": "process"}, False)
        if name.startswith("ctypes."):
            self.ctypes_attempts += 1
            self.record(name, {"classification": "ctypes"}, False)
        if name.startswith("socket."):
            self.record(name, {"classification": "network"}, False)
        if name == "import":
            module = args[0]
            top = module.split(".", 1)[0] if type(module) is str else ""
            permitted = type(module) is str and (
                module in PROJECT or top in sys.stdlib_module_names)
            if top in {"ctypes", "_ctypes", "subprocess", "_posixsubprocess", "multiprocessing"}:
                permitted = False
            if not permitted:
                self.extra_project_import_attempts += 1
            self.record(name, {"module": module if type(module) is str else repr(module)}, permitted)
        elif name in ("exec", "compile"):
            filename = args[0].co_filename if name == "exec" else args[1]
            permitted = type(filename) is str and (
                filename in {str(path) for path in PROJECT.values()} or self.stdlib_file(filename)
                or filename.startswith("<frozen "))
            self.record(name, {"filename": filename if type(filename) is str else repr(filename)}, permitted)
        elif name == "open":
            filename, mode, flags = args
            if type(filename) is int:
                self.record(name, {"descriptor": filename, "classification": "existing-fd"}, True)
                return
            filename = os.fsdecode(filename)
            absolute = os.path.abspath(filename)
            write_flags = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
            writing = (type(flags) is int and bool(flags & write_flags)) or (
                type(mode) is str and any(letter in mode for letter in "wax+"))
            if absolute in self.cache_probes and not writing:
                self.cache_probe_refusals += 1
                self.record("project-bytecode-cache-probe", {
                    "path": absolute, "source": self.cache_probes[absolute],
                    "expected_refusal": True, "action": "FileNotFoundError_before_open",
                }, True)
                # SourceLoader catches OSError and reads the frozen .py next.
                # Never open or read cached .pyc bytes, even when present.
                raise FileNotFoundError(2, "Frozen project bytecode cache is deliberately unavailable", absolute)
            permitted = not writing and (
                absolute in self.sources or absolute in self.metadata
                or self.stdlib_file(absolute) or self.inside(absolute, self.output))
            if any(piece.startswith(".hepta-") for piece in Path(absolute).parts):
                permitted = False
            self.record(name, {"path": absolute, "writing": writing}, permitted)
        elif name in {
            "os.remove", "os.rename", "os.rmdir", "os.mkdir", "os.link", "os.symlink",
            "os.chmod", "os.chown", "os.truncate", "os.utime", "shutil.copyfile",
            "shutil.copytree", "shutil.rmtree",
        }:
            self.record(name, {"classification": "filesystem-mutation"}, False)

    def start(self):
        need(not self.active and not self.closed, "Audit cannot be reused")
        need("ctypes" not in sys.modules and "_ctypes" not in sys.modules,
             "ctypes imported before file-only audit")
        self.active = True
        sys.addaudithook(self.observe)

    def finish(self, success):
        self.active = False
        self.closed = True
        self.completed = bool(success) and self.rejected_attempts == 0
        self.stream.flush()
        os.fsync(self.stream.fileno())

    def receipt(self):
        return {
            "active": self.active, "scope_closed": self.closed,
            "scope_completed": self.completed, "event_count": len(self.rows),
            "process_attempts": self.process_attempts,
            "ctypes_attempts": self.ctypes_attempts,
            "extra_project_import_attempts": self.extra_project_import_attempts,
            "project_cache_probe_refusals": self.cache_probe_refusals,
            "project_bytecode_reads": 0,
            "project_cache_probe_paths": dict(self.cache_probes),
            "rejected_attempt_scope": "Unexpected audit failures; expected source-cache misses counted separately",
            "rejected_attempts": self.rejected_attempts,
            "stdlib_root": self.stdlib, "stdlib_zip_roots": list(self.zip_roots),
        }

def load_module(name):
    path = PROJECT[name]
    need(name not in sys.modules, "Project module was imported before the audited scope")
    spec = importlib.util.spec_from_file_location(name, path)
    need(spec is not None and spec.loader is not None, "Cannot construct pinned source loader")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    need(Path(module.__file__).resolve(strict=True) == path, "Loaded project path differs")
    return module

def project_modules():
    result = {}
    for name, module in tuple(sys.modules.items()):
        filename = getattr(module, "__file__", None)
        if type(filename) is not str:
            continue
        path = Path(filename)
        if path.is_absolute() and (path == ROOT or ROOT in path.parents):
            need(name in PROJECT and path == PROJECT[name], "Extra project module was imported")
            result[name] = str(path)
    return result

class RecordedResult(unittest.TextTestResult):
    def __init__(self, stream, descriptions, verbosity, *, journal, signals):
        super().__init__(stream, descriptions, verbosity)
        self.journal = journal
        self.signals = signals
        self.rows = []
        self.events = []
        self.suite_errors = []
        self.expected = EXPECTED["expected_tests"]

    def emit(self, event, test, **fields):
        row = {"index": len(self.events), "event": event, "test": test.id(),
               "monotonic_ns": str(time.monotonic_ns()), **fields}
        self.events.append(row)
        self.journal.write(json.dumps(row, sort_keys=True) + "\n")
        self.journal.flush()

    def startTest(self, test):
        if self.signals:
            raise Cancelled("Signal observed before the next contract")
        need(len(self.rows) < len(self.expected) and test.id() == self.expected[len(self.rows)],
             "Unexpected actual contract order or extra test")
        self.rows.append({"id": test.id(), "status": "RUNNING",
                          "started_monotonic_ns": str(time.monotonic_ns()),
                          "outcomes": []})
        self.emit("start", test)
        super().startTest(test)

    def outcome(self, test, status, text=None):
        if not self.rows or self.rows[-1]["id"] != test.id():
            item = {"id": test.id(), "status": status, "detail": text}
            self.suite_errors.append(item)
            self.emit("suite-outcome", test, status=status, detail=text)
            return
        row = self.rows[-1]
        if row["status"] in ("RUNNING", "PASS"):
            row["status"] = status
        item = {"status": status}
        if text is not None:
            item["detail"] = text
        row["outcomes"].append(item)
        self.emit("outcome", test, **item)

    def addSuccess(self, test):
        self.outcome(test, "PASS")
        super().addSuccess(test)

    def addFailure(self, test, error):
        self.outcome(test, "FAIL", self._exc_info_to_string(error, test))
        super().addFailure(test, error)

    def addError(self, test, error):
        self.outcome(test, "ERROR", self._exc_info_to_string(error, test))
        super().addError(test, error)

    def addSkip(self, test, reason):
        self.outcome(test, "SKIP", str(reason))
        super().addSkip(test, reason)

    def addExpectedFailure(self, test, error):
        self.outcome(test, "EXPECTED_FAILURE", self._exc_info_to_string(error, test))
        super().addExpectedFailure(test, error)

    def addUnexpectedSuccess(self, test):
        self.outcome(test, "UNEXPECTED_SUCCESS")
        super().addUnexpectedSuccess(test)

    def addSubTest(self, test, subtest, error):
        if error is not None:
            self.outcome(test, "SUBTEST_FAILURE", self._exc_info_to_string(error, test))
        self.emit("subtest", test, subtest=str(subtest), passed=error is None)
        super().addSubTest(test, subtest, error)

    def stopTest(self, test):
        row = self.rows[-1]
        row["finished_monotonic_ns"] = str(time.monotonic_ns())
        row["duration_monotonic_ns"] = str(
            int(row["finished_monotonic_ns"]) - int(row["started_monotonic_ns"]))
        self.emit("stop", test, status=row["status"])
        os.fsync(self.journal.fileno())
        super().stopTest(test)
        if self.signals:
            self.stop()

def text_stream(path):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(fd, 0o600)
        return os.fdopen(fd, "w", encoding="utf-8", newline="\n")
    except BaseException:
        os.close(fd)
        raise

def inventory(suite):
    rows = []
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            rows.extend(inventory(item))
        else:
            need(isinstance(item, unittest.TestCase), "Unexpected unittest suite member")
            rows.append(item.id())
    return rows

def main():
    report = {
        "schema": SCHEMA, "status": "RUNNING", "pid": os.getpid(),
        "argv": list(sys.argv), "cwd": os.getcwd(), "source_root": str(ROOT),
        "source_freeze": EXPECTED["source_freeze"], "output": None,
        "started_monotonic_ns": str(time.monotonic_ns()),
        "prepared_tests": 31, "actual_test_records": [], "actual_tests_run": 0,
        "source_files": 35, "source_bytes": 528732,
        "prepared_case_definitions": {
            "ordinary_catalog": 57, "retained_steps": 5,
            "independent_literal_vectors": 16, "independent_literal_ordinary": 14,
            "independent_literal_retained_steps": 2,
        },
        "actual_model_calls": None, "model_call_count_status": "NOT_COUNTED_BY_THIS_RUNNER",
        "source_check_started": False, "source_check_completed": False, "source_check": None,
        "execution_scope": "pure-file-text-and-integer-model-contracts-only",
        "new_native_qualification": False, "new_kernel_image": False,
        "default_runtime_adopted": False, "full_linux_acceptance": "HOLD",
        "signals": [], "pending_signals_at_cutoff": [], "finalization_errors": [],
    }
    installed = {}
    phase = "argument-validation"
    failure = None
    failure_traceback = None
    boundary = None
    result = None
    streams = {}
    frozen_before = None
    declared = []
    manifest_path = self_path = output = report_path = None
    args = None
    def interrupted(number, frame):
        report["signals"].append({"signal": number, "phase": phase,
                                   "monotonic_ns": str(time.monotonic_ns())})
    try:
        for number in SIGNALS:
            installed[number] = signal.getsignal(number)
            signal.signal(number, interrupted)
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--manifest", required=True)
        parser.add_argument("--manifest-sha256", required=True)
        parser.add_argument("--self-sha256", required=True)
        parser.add_argument("--output", required=True)
        args = parser.parse_args()
        need(sys.flags.isolated == 1 and sys.flags.no_site == 1 and
             sys.flags.optimize == 0 and sys.dont_write_bytecode is True,
             "Run with the explicit unoptimized -I -S -B interpreter flags")
        need(args.manifest_sha256 == MANIFEST_SHA256 and
             re.fullmatch(r"[0-9a-f]{64}", args.self_sha256) is not None,
             "Exact manifest SHA256 and explicit controller SHA256 required")
        manifest_path = canonical(args.manifest)
        self_path = canonical(Path(__file__).absolute())
        output = canonical(args.output)
        report["output"] = str(output)
        need(str(manifest_path) == args.manifest and str(output) == args.output,
             "Argument paths must be canonical")
        need(manifest_path.parent == ROOT.parent, "Manifest must be beside the new worktree")
        need(ROOT not in self_path.parents, "Keep the controller outside the thirty-five-source worktree")
        need(output.parent == ROOT.parent and
             re.fullmatch(r"source-contracts-[a-zA-Z0-9_-]+", output.name) is not None,
             "Use a fresh source-contracts-* sibling output")
        need(output not in self_path.parents and output not in manifest_path.parents,
             "Output overlaps a controller or manifest input")
        expected_argv = [str(self_path), "--manifest", str(manifest_path),
            "--manifest-sha256", MANIFEST_SHA256, "--self-sha256", args.self_sha256,
            "--output", str(output)]
        need(sys.argv == expected_argv, "Complete controller argv differs from canonical order")
        need(sys.orig_argv == [EXPECTED["python"]["path"], "-I", "-S", "-B", *expected_argv],
             "Complete original interpreter argv differs")
        need(not report["signals"], "Signal observed before input freeze")
        phase = "freeze-before-import"
        frozen_before, contents, manifest_raw, own_raw = freeze(
            manifest_path, self_path, args.self_sha256)
        report["frozen_inputs_before"] = frozen_before
        need(not report["signals"], "Signal observed before fresh output creation")
        try:
            output.lstat()
        except FileNotFoundError:
            pass
        else:
            raise FileExistsError("Output already exists; preserve it and do not retry in place")
        output.mkdir(mode=0o700)
        report_path = output / "report.json"
        save(report_path, report)
        for name, raw in contents.items():
            path = output / "source-inputs" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            write_bytes(path, raw, 0o644)
            declared.append(path)
        for name, raw in (("input-manifest.json", manifest_raw), ("controller.py", own_raw)):
            path = output / name
            original_path = manifest_path if name == "input-manifest.json" else self_path
            write_bytes(path, raw, frozen_before[str(original_path)]["mode"])
            declared.append(path)
        for name in ("tests.stdout", "tests.stderr", "test-events.jsonl", "execution-events.jsonl"):
            path = output / name
            streams[name] = text_stream(path)
            declared.append(path)
        sys.pycache_prefix = str(output / "never-bytecode-cache")
        need(not Path(sys.pycache_prefix).exists(), "Fresh nonexisting bytecode prefix required")
        need(all(name not in sys.modules for name in PROJECT), "Preloaded project module")
        need(not report["signals"], "Signal observed before project import")
        boundary = Boundary(streams["execution-events.jsonl"], SOURCE_PATHS,
                            {str(manifest_path), str(self_path), EXPECTED["python"]["path"]}, output)
        boundary.start()
        phase = "audited-project-import"
        with contextlib.redirect_stdout(streams["tests.stdout"]), \
             contextlib.redirect_stderr(streams["tests.stderr"]):
            author = load_module("author_ext2_dir_legacy_emit_batch_v1")
            load_module("ext2_dir_legacy_emit_batch_v1_cases")
            module = load_module(TEST_MODULE)
            report["imported_project_files"] = project_modules()
            need(set(report["imported_project_files"]) == set(PROJECT), "Incomplete project import set")
            need(not report["signals"], "Signal observed before source check")
            phase = "source-check"
            report["source_check_started"] = True
            report["source_check"] = author.check(ROOT)
            need(type(report["source_check"]) is dict and
                 report["source_check"].get("status") == "PASS_SOURCE_ONLY" and
                 report["source_check"].get("native_or_default_runtime_qualification") is False,
                 "New coordinator file-only source check did not pass")
            report["source_check_completed"] = True
            need(not report["signals"], "Signal observed during source check")
            suite = unittest.defaultTestLoader.loadTestsFromTestCase(module.LegacyExt2CoordinatorSourceContracts)
            need(inventory(suite) == EXPECTED["expected_tests"] and suite.countTestCases() == 31,
                 "Exact thirty-one-method sorted contract inventory required")
            need(not report["signals"], "Signal observed before contracts")
            phase = "contracts"
            def make_result(stream, descriptions, verbosity):
                nonlocal result
                result = RecordedResult(stream, descriptions, verbosity,
                    journal=streams["test-events.jsonl"], signals=report["signals"])
                return result
            runner = unittest.TextTestRunner(stream=streams["tests.stderr"], verbosity=2,
                                            resultclass=make_result)
            observed = runner.run(suite)
            need(observed is result, "Unexpected unittest result instance")
            need(result.testsRun == 31 and len(result.rows) == 31 and result.wasSuccessful() and
                 all(row["status"] == "PASS" for row in result.rows) and
                 [row["id"] for row in result.rows] == EXPECTED["expected_tests"],
                 "Thirty-one actual successful contract results required")
            need(not report["signals"], "Signal observed during contracts")
            report["imported_project_files"] = project_modules()
    except BaseException as error:
        failure = error
        failure_traceback = traceback.format_exc()

    finally:
        phase = "finalization"
        try:
            signal.pthread_sigmask(signal.SIG_BLOCK, SIGNALS)
            report["terminal_signal_mask_blocked"] = True
        except BaseException as error:
            report["finalization_errors"].append({"stage": "block-terminal-signals", "error": repr(error)})
        if frozen_before is not None:
            try:
                after, _, _, _ = freeze(manifest_path, self_path, args.self_sha256)
                report["frozen_inputs_after"] = after
                need(exact(after, frozen_before), "A pinned input changed during file-only contracts")
                report["imported_project_files_after"] = project_modules()
            except BaseException as error:
                report["finalization_errors"].append({"stage": "input-after-check", "error": repr(error)})
        try:
            report["pending_signals_at_cutoff"] = sorted(set(signal.sigpending()) & set(SIGNALS))
        except BaseException as error:
            report["finalization_errors"].append({"stage": "pending-terminal-signals", "error": repr(error)})
        if boundary is not None:
            try:
                boundary.finish(failure is None and not report["finalization_errors"] and
                                not report["signals"] and not report["pending_signals_at_cutoff"])
            except BaseException as error:
                report["finalization_errors"].append({"stage": "close-audit", "error": repr(error)})
            report["execution_audit"] = boundary.receipt()
        for name, stream in streams.items():
            try:
                stream.flush()
                os.fsync(stream.fileno())
                stream.close()
            except BaseException as error:
                report["finalization_errors"].append({"stage": "close-stream", "name": name,
                                                      "error": repr(error)})
        if result is not None:
            report["actual_test_records"] = result.rows
            report["actual_tests_run"] = result.testsRun
            report["suite_errors"] = result.suite_errors
            report["unittest_summary"] = {
                "failures": len(result.failures), "errors": len(result.errors),
                "skipped": len(result.skipped), "expected_failures": len(result.expectedFailures),
                "unexpected_successes": len(result.unexpectedSuccesses),
                "successful": result.wasSuccessful(), "event_count": len(result.events),
            }
        report["declared_output_files"] = {}
        for path in declared:
            try:
                _, item = read(path)
                report["declared_output_files"][str(path.relative_to(output))] = item
            except BaseException as error:
                report["finalization_errors"].append({"stage": "capture-output", "path": str(path),
                                                      "error": repr(error)})
        if boundary is not None and "execution-events.jsonl" in report["declared_output_files"]:
            try:
                raw, _ = read(output / "execution-events.jsonl")
                rows = [json.loads(line) for line in raw.splitlines()]
                need(exact(rows, boundary.rows), "Audit journal differs from observed events")
            except BaseException as error:
                report["finalization_errors"].append({"stage": "audit-journal-readback", "error": repr(error)})
        if result is not None and "test-events.jsonl" in report["declared_output_files"]:
            try:
                raw, _ = read(output / "test-events.jsonl")
                rows = [json.loads(line) for line in raw.splitlines()]
                need(exact(rows, result.events), "Test journal differs from recorded results")
            except BaseException as error:
                report["finalization_errors"].append({"stage": "test-journal-readback", "error": repr(error)})
        for number, handler in installed.items():
            try:
                signal.signal(number, handler)
            except BaseException as error:
                report["finalization_errors"].append({"stage": "restore-handler", "signal": number,
                                                      "error": repr(error)})
        # Standalone process: retain the blocked INT/TERM mask after terminal sealing.
        try:
            report["pending_signals_at_cutoff"] = sorted(
                set(report["pending_signals_at_cutoff"]) | (set(signal.sigpending()) & set(SIGNALS)))
            report["terminal_signal_cutoff_monotonic_ns"] = str(time.monotonic_ns())
        except BaseException as error:
            report["finalization_errors"].append({"stage": "final-signal-cutoff", "error": repr(error)})
        report["error"] = None if failure is None else repr(failure)
        report["traceback"] = failure_traceback
        report["finished_monotonic_ns"] = str(time.monotonic_ns())
        report["elapsed_monotonic_ns"] = str(
            int(report["finished_monotonic_ns"]) - int(report["started_monotonic_ns"]))
        audit_ok = boundary is not None and boundary.closed and boundary.completed and not boundary.active
        tests_ok = (result is not None and result.testsRun == 31 and len(result.rows) == 31
                    and result.wasSuccessful() and not result.suite_errors
                    and all(row["status"] == "PASS" for row in result.rows))
        passed = (failure is None and not report["finalization_errors"] and not report["signals"]
                  and not report["pending_signals_at_cutoff"] and audit_ok and tests_ok
                  and report["source_check_completed"])
        report["status"] = "PASS" if passed else "FAIL"
        report["exit"] = 0 if passed else 1
        report["new_target_calls"] = 0
        report["new_compiler_processes"] = 0
        report["new_decoder_processes"] = 0
        report["new_subject_library_loads"] = 0
        report["new_ctypes_library_loads"] = 0
        report["new_guest_executions"] = 0
        report["new_source_vm_calls"] = 0
        terminal_saved = False
        if report_path is not None:
            try:
                save(report_path, report)
                terminal_saved = True
            except BaseException as error:
                report["finalization_errors"].append({
                    "stage": "save-terminal-report", "error": repr(error)})
                report["status"] = "FAIL"
                report["exit"] = 1
        if not terminal_saved:
            try:
                # Full no-root/save-failure receipt follows signal sealing and handler restoration.
                print(json.dumps(report, sort_keys=True, indent=2, allow_nan=False),
                      file=sys.stderr, flush=True)
            except BaseException as error:
                report["finalization_errors"].append({
                    "stage": "emit-unwritten-terminal-report", "error": repr(error)})
                report["status"] = "FAIL"
                report["exit"] = 1
    try:
        print(json.dumps({"schema": SCHEMA, "status": report["status"], "exit": report["exit"],
                          "actual_tests_run": report["actual_tests_run"],
                          "report": str(report_path) if report_path is not None else None},
                         sort_keys=True), flush=True)
        if failure_traceback:
            sys.stderr.write(failure_traceback)
            sys.stderr.flush()
    except BaseException as error:
        report["finalization_errors"].append({"stage": "emit-terminal-stream", "error": repr(error)})
        report["status"] = "FAIL"
        report["exit"] = 1
        if report_path is not None:
            try:
                save(report_path, report)
            except BaseException as save_error:
                report["finalization_errors"].append({
                    "stage": "save-stream-failure-report", "error": repr(save_error)})
        try:
            print(json.dumps(report, sort_keys=True, indent=2, allow_nan=False),
                  file=sys.stderr, flush=True)
        except BaseException:
            pass
    return report["exit"]

if __name__ == "__main__":
    raise SystemExit(main())
