#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned source author for the resident legacy nr78 owned enumeration.

Only ordinary source bytes, complete text sections and ABI JSON are read.
This module imports no project model, HIA VM, compiler, decoder or target.
Default --check is read-only; --write creates only the distinct new HIA when
absent, or accepts its identical existing bytes. No stack/native/default or
usercopy acceptance follows from this source check.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "heptakernel.ext2-dir-fd-stat-enumeration-legacy-v1.source-author.v1"
SOURCE_PATH = "src/ext2_dir_fd_stat_enumeration_legacy_v1.hepta"
ABI_PATH = "compatibility/native-ext2-dir-fd-stat-enumeration-legacy-v1-abi.json"
AUTHOR_PATH = "tools/author_ext2_dir_fd_stat_enumeration_legacy_v1.py"
ORIGINAL_PATH = "src/ext2_dir_fd_stat_enumeration_stack_v1.hepta"
ORIGINAL_ABI_PATH = "compatibility/native-ext2-dir-fd-stat-enumeration-stack-v1-abi.json"
OWNER_PATH = "src/ext2_dir_fd_stat_owner_legacy_v1.hepta"
OWNER_ABI_PATH = "compatibility/native-ext2-dir-fd-stat-owner-legacy-v1-abi.json"
EXPECTED_SOURCE = {
  "bytes": 54382,
  "sha256": "82f579448caa492b6d99da86f1667575b2b08d0c49e0963bd028879bbb35d407",
  "git_blob": "c3b09c2cc611fc6e8761073ee9efb8588beb2aa5"
}
EXPECTED_ABI = {
  "bytes": 12665,
  "sha256": "151e2da87e12f29346c59a97c57bc64aa06c88b5dfda3feb07bdddc28e1a420c",
  "git_blob": "578645e419f422938284d03eb308ebb4aaf70c9a"
}
PINNED_INPUTS = {
  "compatibility/hia-link-disjoint-toolchain-lock.json": {
    "bytes": 4436,
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04",
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f"
  },
  "compatibility/hia-link-views-toolchain-lock.json": {
    "bytes": 2823,
    "sha256": "2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67",
    "git_blob": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e"
  },
  "compatibility/native-ext2-dir-emit-batch-abi.json": {
    "bytes": 3901,
    "sha256": "664fa817b0e3f4c864a5f112c2aec06e6cacd735e2cdcc8c03dd357a8a4ee981",
    "git_blob": "4b3c145e34954312131359b772433a5a53a8e470"
  },
  "compatibility/native-ext2-dir-fd-stat-enumeration-stack-v1-abi.json": {
    "bytes": 8223,
    "sha256": "aa425df7dec0062ff21ec187f7b8bad311d4e580b15634547ce253941f7c0119",
    "git_blob": "b22ccdf1c55de3d8992ef84e2d3cb7ff3ab10d1e"
  },
  "compatibility/native-ext2-dir-fd-stat-owner-legacy-v1-abi.json": {
    "bytes": 26803,
    "sha256": "2c24aa73565d828d8d12e24586063a18848d33cc68d0c4fefde786d2589edc07",
    "git_blob": "2c008f3b1e670330f496597ca67ce2dfbe4a5e07"
  },
  "compatibility/native-ext2-dir-fd-stat-owner-stack-v1-abi.json": {
    "bytes": 18218,
    "sha256": "9b03e3d2896f6565dcaec72989ff5cde0d545447cdda5e0c2d30a29e5a29a9c3",
    "git_blob": "b5ca245c5980d05c2aff704ad18ec200a0c74c1b"
  },
  "compatibility/native-ext2-dir-fd-stat-owner-v1-abi.json": {
    "bytes": 15719,
    "sha256": "152baa3bcaa130ebd311c3150cc54a01141b6a5e22e04fcdcf031fb4f26be3c0",
    "git_blob": "133a558cee4d0b426d96cd04dd106d16b4504ca8"
  },
  "compatibility/native-ext2-dir-legacy-emit-batch-v1-abi.json": {
    "bytes": 15251,
    "sha256": "f568af32723012f972cab7c857c39ebe2c361addba252327efc391846b60479b",
    "git_blob": "f805fb2a1df7f6d749b2f48488fb409234429027"
  },
  "compatibility/native-ext2-dir-linear-abi.json": {
    "bytes": 2708,
    "sha256": "28d943ef24efb11c4c42b1c074b7e38a65c0f73154dc46011f2b13d79d1c87ab",
    "git_blob": "485de00bf09a55d4d3450069897cf42fda2d83ab"
  },
  "compatibility/native-ext2-dir-owned-enumeration-abi.json": {
    "bytes": 5123,
    "sha256": "bc8bf76e4529d5fe12da1dcb275e863c72615105034b271a74ecbe2ee891b49f",
    "git_blob": "e714932d693a2b675609419c81a4a9bb05a3683b"
  },
  "compatibility/native-ext2-dir-snapshot-abi.json": {
    "bytes": 4586,
    "sha256": "b9b751e0dd3869c44e866497f4d53dbdc0552c5b663116ff589499ef7bea8f90",
    "git_blob": "22854274bf1310ea7f11cca9c05ae9ac192cb7aa"
  },
  "compatibility/native-ext2-dir-snapshot-linux-lock.json": {
    "bytes": 1056,
    "sha256": "c8a55e35a34c9cc35fe8eef0b8d88a32f52be9063291c716ef3464ed96b9ddd2",
    "git_blob": "f08cdc8483d5c5ac2ff2fd2af0a8b1026fb048b3"
  },
  "compatibility/native-linux-dirent-batch-v1-abi.json": {
    "bytes": 6336,
    "sha256": "18854a3bb2ed14de4df1dd814bbe500fbf94a600a903c446f63601c37696195b",
    "git_blob": "8ef6970a23d6647375975b1a7b703beeb82c5cf5"
  },
  "compatibility/native-linux-dirent-batch-v1-linux-source-lock.json": {
    "bytes": 13834,
    "sha256": "74c854b03c26a373fe467cc8ed7623ef73b8481a98bd3328d00ff45db13abd10",
    "git_blob": "c338a7ad2ebddbb2149fa593e5c2bf2936386cab"
  },
  "compatibility/native-linux-dirent64-batch-linux-source-lock.json": {
    "bytes": 5201,
    "sha256": "48795618cce0f92f9a73d33d08263a9cd3053193a134cfd6789454c905543cd5",
    "git_blob": "ce4e3de51dedbd1cd991142254c67e081cfd7351"
  },
  "src/ext2_dir_emit_batch.hepta": {
    "bytes": 13463,
    "sha256": "07954e852ac56d9d86a7c5fadd9908d2a01f3b5a716a5629bb8942de74222e0c",
    "git_blob": "05dd93deb65db593b0135cf53e41dc2eb0f28ba3"
  },
  "src/ext2_dir_fd_stat_enumeration_stack_v1.hepta": {
    "bytes": 54270,
    "sha256": "cf770c2f87a88054070428029be57845b9f9ad8f10916d58524e4e34009d219c",
    "git_blob": "ecabf5fb1a335053f9c90ae4a5b3b54bb226ab4c"
  },
  "src/ext2_dir_fd_stat_owner_legacy_v1.hepta": {
    "bytes": 223702,
    "sha256": "b8b10673706b0123d3828beceb2904bf9aa06a1ef471aab61bc6e2463e93631d",
    "git_blob": "29fcd85631f4b7e71726f9e2a946dd1843f3f3ca"
  },
  "src/ext2_dir_fd_stat_owner_stack_v1.hepta": {
    "bytes": 219006,
    "sha256": "c724353c52799924d9778ce17f91dffe53b4be8b36f462e909a9c9a088f65cc0",
    "git_blob": "5ad5d74e992ebcaa7dc0f1076f51d6c0e33cc1fb"
  },
  "src/ext2_dir_fd_stat_owner_v1.hepta": {
    "bytes": 218788,
    "sha256": "3dabfe16902d1d147d492ae5c05cd697fbd3c89892543a3e7e31c87c9301036b",
    "git_blob": "968c6d28b15852cf169bfad3a0497854e354d4dd"
  },
  "src/ext2_dir_legacy_emit_batch_v1.hepta": {
    "bytes": 13549,
    "sha256": "c1ed8147b35a61da134a88288598e7eeb1c7d1f61aeb53a60394fcd7d92b6225",
    "git_blob": "9ba84bafcded1a8f1b52012e73873b9e322e8305"
  },
  "src/ext2_dir_linear.hepta": {
    "bytes": 37782,
    "sha256": "28b6e511b40ce7302802f0cb29d1269bcc110111592f139adc7cbb72de8a1b9d",
    "git_blob": "944812fc213e6f9d1a2787fd6802076cffc55139"
  },
  "src/ext2_dir_owned_enumeration.hepta": {
    "bytes": 50207,
    "sha256": "30c2f724937f143ae3c7789ececf4f82763defa627fb83f53287658c7cff92dc",
    "git_blob": "a5bb22be2310a363124f940d67e2e9bdf83d51ce"
  },
  "src/ext2_dir_snapshot.hepta": {
    "bytes": 21858,
    "sha256": "25572e22b489d3b1459099ff4496d39e84c308068a057f3c62c1b0f492f87566",
    "git_blob": "b25099026f3b228809f4d1bdd7e35fb5d0032184"
  },
  "src/linux_dirent64_batch.hepta": {
    "bytes": 15405,
    "sha256": "6130a8300cb12471f7a41de08829cfde702ccca58af4175c8c43d90b41f2634c",
    "git_blob": "7766cedb71ca87e49752e8d6c36b0c55ddcb9731"
  },
  "src/linux_dirent_batch_v1.hepta": {
    "bytes": 15466,
    "sha256": "67d281f7a23eff927330fae9ca05c0f4b77852daca5870258ba66e75ae0ef731",
    "git_blob": "69c1b10148a538135c0caf4e2d0c80e302393250"
  },
  "tests/linux_reference/dirent64_locked/arch/x86/entry/syscalls/syscall_64.tbl": {
    "bytes": 15906,
    "sha256": "37794e7f9eb8dde12f95257c9414b0255fb008a8767be010b77717379aaa37c2",
    "git_blob": "d5b6045b0090cce8f4fe91d113b53d6b814fde45"
  },
  "tests/linux_reference/dirent64_locked/fs/readdir.c": {
    "bytes": 15649,
    "sha256": "6a0ecdcbd99e8ad8336ad73fa2f04d3d0b562eb929263e63131222343bea424f",
    "git_blob": "f2288841337ad10eea121f64db86109aff1ca104"
  },
  "tests/linux_reference/dirent64_locked/include/linux/dirent.h": {
    "bytes": 215,
    "sha256": "f2e71177f3542c6876e718edef445471bfb6d7a62e5d0f8f7c2ee117cb1a15e6",
    "git_blob": "99002220cd452646b924f76f3c37909d804a67d4"
  },
  "tests/linux_reference/dirent64_locked/include/linux/fs.h": {
    "bytes": 122888,
    "sha256": "6def74ebab45e42fe0ef053bae24a8747604c3bc8e87386bc0ceaaa5ddea7eae",
    "git_blob": "0296f1f98986ea0be41e58aad7f15e72130e2446"
  },
  "tests/linux_reference/dirent64_locked/include/linux/fs_dirent.h": {
    "bytes": 2149,
    "sha256": "b5ba0af7f5f8249ba82505541b9e12f9700ce6ab2758ab0f13bdbcde4170200b",
    "git_blob": "92f75c5bac19022d2e28335d7722955764895ff3"
  },
  "tests/linux_reference/dirent64_locked/include/uapi/linux/limits.h": {
    "bytes": 947,
    "sha256": "5c047eb319a61e211442af30493b420eb9e721a1eceee552258dce0d5a26dede",
    "git_blob": "6bcbe306876196e53064dcd2f4099696208a1a48"
  },
  "tests/linux_reference/dirent64_locked/include/uapi/linux/stat.h": {
    "bytes": 7879,
    "sha256": "c900a05e031d999074db5ac3567f651ce2cf2f9f9e0a686810d6453c9f8b9526",
    "git_blob": "1686861aae20a6e4f3aec35a301016deaecae870"
  },
  "tests/linux_reference/dirent_batch_v1_locked/arch/x86/include/uapi/asm/bitsperlong.h": {
    "bytes": 321,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6"
  },
  "tests/linux_reference/dirent_batch_v1_locked/include/uapi/asm-generic/bitsperlong.h": {
    "bytes": 1107,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6",
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11"
  },
  "tests/linux_reference/ext2_dir_snapshot_locked/fs/ext2/dir.c": {
    "bytes": 18918,
    "sha256": "d7195316f38d2d7ad0c47f95bec609d097c12735fafc9d61302e1fc3dcd29144",
    "git_blob": "e17bbc7598c143b5562df91b4dfee7e845a6b096"
  },
  "tests/linux_reference/ext2_dir_snapshot_locked/fs/ext2/ext2.h": {
    "bytes": 28069,
    "sha256": "057180df37dddef8824583de3e882717ff8599fab40a8bb0c9aa9e36b06f4f65",
    "git_blob": "5642451bf191730b20d699afb2de96e72cd0c521"
  },
  "tests/linux_reference/ext2_dir_snapshot_locked/fs/fs_dirent.c": {
    "bytes": 2606,
    "sha256": "ba2c7425832e2256d1fa28ce53c5d13b739870b7a0a18a82038f882c2bc1d898",
    "git_blob": "e5e08f21381653114e66f1841138c6452522fa87"
  },
  "tests/linux_reference/ext2_dir_snapshot_locked/include/linux/fs_dirent.h": {
    "bytes": 2149,
    "sha256": "b5ba0af7f5f8249ba82505541b9e12f9700ce6ab2758ab0f13bdbcde4170200b",
    "git_blob": "92f75c5bac19022d2e28335d7722955764895ff3"
  },
  "tools/author_ext2_dir_emit_batch.py": {
    "bytes": 9317,
    "sha256": "77c0f75358ac6b42b58844de6916de7c5dfa1f5694e2b3fd1d051180aefc621e",
    "git_blob": "b674ae048adf9bc5d4b0191cac30e1176c411221"
  },
  "tools/author_ext2_dir_fd_stat_owner_legacy_v1.py": {
    "bytes": 26854,
    "sha256": "9c3662c87fcb0ed06afad262049f192db77b0259baf92633d466fd3d28d21f51",
    "git_blob": "3fed951c3ba7bb3a32e5164b5d25ae5b205cafd8"
  },
  "tools/author_ext2_dir_legacy_emit_batch_v1.py": {
    "bytes": 17278,
    "sha256": "8a0d3cde26f1c1c18c11203ecc9fdbdfe19e077707d73e8db9e3c551a76a0b20",
    "git_blob": "bac7d6bc5f9df022a20d6023ad0641bedc422a2e"
  }
}
WINDOWS = [
  {
    "label": "two distinct legacy public exports",
    "before": "exports(native_ext2_dir_owned_probe,native_ext2_dir_owned_replay)\n",
    "after": "exports(native_ext2_dir_owned_legacy_probe_v1,native_ext2_dir_owned_legacy_replay_v1)\n"
  },
  {
    "label": "legacy probe function name",
    "before": "fn native_ext2_dir_owned_probe(",
    "after": "fn native_ext2_dir_owned_legacy_probe_v1("
  },
  {
    "label": "legacy replay function name",
    "before": "fn native_ext2_dir_owned_replay(",
    "after": "fn native_ext2_dir_owned_legacy_replay_v1("
  },
  {
    "label": "probe full-u64 legacy selector",
    "before": "  v19:u64 = const() {\"value\":217}\n  v20:bool = compare.eq(v18,v19)\n",
    "after": "  v19:u64 = const() {\"value\":78}\n  v20:bool = compare.eq(v18,v19)\n"
  },
  {
    "label": "replay full-u64 legacy selector",
    "before": "  v11:u64 = const() {\"value\":217}\n  v12:bool = compare.eq(v10,v11)\n",
    "after": "  v11:u64 = const() {\"value\":78}\n  v12:bool = compare.eq(v10,v11)\n"
  },
  {
    "label": "candidate full-u64 legacy selector",
    "before": "  v64:u64 = const() {\"value\":217}\n  v65:bool = compare.eq(v63,v64)\n",
    "after": "  v64:u64 = const() {\"value\":78}\n  v65:bool = compare.eq(v63,v64)\n"
  },
  {
    "label": "legacy raw name begins at18",
    "before": "  v2:u64 = const() {\"value\":19}\n  v3:u64 = int.add.wrap(byte_stage,v2)\n",
    "after": "  v2:u64 = const() {\"value\":18}\n  v3:u64 = int.add.wrap(byte_stage,v2)\n"
  },
  {
    "label": "legacy terminator follows name18",
    "before": "  v18:u64 = const() {\"value\":19}\n  v19:u64 = int.add.wrap(nul_stage,v18)\n",
    "after": "  v18:u64 = const() {\"value\":18}\n  v19:u64 = int.add.wrap(nul_stage,v18)\n"
  },
  {
    "label": "legacy dtype is final validated record byte",
    "before": "  v205:u64 = const() {\"value\":18}\n  v206:u64 = int.add.wrap(v179,v205)\n",
    "after": "  v205:u64 = const() {\"value\":1}\n  legacy_dtype_end_v1:u64 = int.add.wrap(v179,record_reclen)\n  v206:u64 = int.sub.wrap(legacy_dtype_end_v1,v205)\n"
  }
]
PUBLIC_RENAMES = {
  "native_ext2_dir_owned_probe": "native_ext2_dir_owned_legacy_probe_v1",
  "native_ext2_dir_owned_replay": "native_ext2_dir_owned_legacy_replay_v1"
}

def require(condition, message):
    if not condition:
        raise ValueError(message)

def identity(raw):
    require(type(raw) is bytes, "exact byte string required")
    return {
        "bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "git_blob": hashlib.sha1(
            b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw
        ).hexdigest(),
    }

def read_exact(root, path, expected):
    raw = (Path(root) / path).read_bytes()
    require(identity(raw) == expected, "pinned source differs: " + path)
    return raw

def _inputs(root):
    sources = {}
    rows = []
    for path, expected in sorted(PINNED_INPUTS.items()):
        raw = read_exact(root, path, expected)
        sources[path] = raw
        rows.append({"path": path, **expected})
    return sources, rows

def source_paths(root=ROOT):
    root = Path(root)
    return [root / path for path in sorted(
        set(PINNED_INPUTS) | {SOURCE_PATH, ABI_PATH, AUTHOR_PATH}
    )]

def verify_inputs(root=ROOT):
    _, rows = _inputs(root)
    return {
        "schema": SCHEMA,
        "status": "SOURCE_INPUT_IDENTITIES_MATCH",
        "files": rows,
        "file_count": len(rows),
        "source_bytes": sum(row["bytes"] for row in rows),
        "scope": "ordinary file identity checks only",
        "native_or_default_runtime_qualified": False,
    }

def functions(text):
    """Whole text sections delimited by fn lines; no HIA parser or AST."""
    starts = list(re.finditer(r"(?m)^fn ([A-Za-z0-9_]+)\(", text))
    names = [match.group(1) for match in starts]
    require(len(names) == len(set(names)), "duplicate function name")
    return {
        match.group(1): text[match.start():(
            starts[index + 1].start() if index + 1 < len(starts) else len(text)
        )]
        for index, match in enumerate(starts)
    }

def _dispatch_names(text):
    blocks = re.findall(r"(?m)^block ([A-Za-z0-9_]+)\(", text)
    require(len(blocks) == len(set(blocks)), "duplicate dispatch block name")
    definitions = re.findall(
        r"(?m)^  ([A-Za-z0-9_]+):(?:u\d+|usize|bool|readbuf|mutbuf)\s*=", text
    )
    for fields in re.findall(r"(?m)^block [A-Za-z0-9_]+\(([^)]*)\)", text):
        definitions.extend(field.split(":", 1)[0] for field in fields.split(",") if field)
    require(len(definitions) == len(set(definitions)),
            "duplicate lexical dispatch definition")
    return {"blocks": len(blocks), "definitions": len(definitions),
            "scope": "lexical source names only; not compiler verification"}

def _derive(sources):
    original = sources[ORIGINAL_PATH].decode("utf-8")
    candidate = original
    proof = []
    for window in WINDOWS:
        before, after = window["before"], window["after"]
        require(candidate.count(before) == 1, "nonunique forward window")
        candidate = candidate.replace(before, after, 1)
        proof.append({"label": window["label"],
                      "before_bytes": len(before.encode("utf-8")),
                      "after_bytes": len(after.encode("utf-8"))})
    inverse = candidate
    for window in reversed(WINDOWS):
        require(inverse.count(window["after"]) == 1, "nonunique inverse window")
        inverse = inverse.replace(window["after"], window["before"], 1)
    require(inverse == original, "complete source inverse differs")
    require(identity(candidate.encode("utf-8")) == EXPECTED_SOURCE,
            "derived source identity differs")
    old, new = functions(original), functions(candidate)
    require(len(old) == 29 and len(new) == 29, "function inventory differs")
    exact, renamed, changed = [], [], []
    for name, old_text in old.items():
        new_name = PUBLIC_RENAMES.get(name, name)
        require(new_name in new, "missing original function")
        new_text = new[new_name]
        if name != new_name:
            require(new_text.replace("fn " + new_name + "(", "fn " + name + "(", 1)
                    == old_text, "public body changed beyond its name")
            renamed.append(name)
        elif old_text == new_text:
            exact.append(name)
        else:
            changed.append(name)
    require(len(exact) == 23 and len(renamed) == 2, "preserved function inventory")
    require(changed == ["doe_probe_prepare_v1", "doe_replay_prepare_v1",
                        "doe_name", "doe_candidate"], "private changes differ")
    require(set(new) == {PUBLIC_RENAMES.get(name, name) for name in old},
            "unlisted function added")
    require(candidate.splitlines()[0] == original.splitlines()[0],
            "profile line differs")
    require(candidate.splitlines()[1] ==
            "exports(native_ext2_dir_owned_legacy_probe_v1,native_ext2_dir_owned_legacy_replay_v1)",
            "new export surface differs")
    imports = [line for line in candidate.splitlines() if line.startswith("import ")]
    require(imports == [line for line in original.splitlines()
                        if line.startswith("import ")], "original import changed")
    require(imports == [
        "import native_ext2_dir_fd_dispatch(readbuf,mutbuf,mutbuf) -> (u64) effects(read,write,trap)"
    ], "provider declaration differs")
    require('const() {"value":217}' not in candidate, "old selector retained")
    # Reuse the original text-only local-name checker within each function.
    names = {name: _dispatch_names(text) for name, text in new.items()}
    targets = re.findall(r'"function":"([A-Za-z0-9_]+)"', candidate)
    require(set(targets) <= set(new) | {"native_ext2_dir_fd_dispatch"},
            "unresolved textual call target")
    return candidate, {
        "windows": proof,
        "complete_forward_and_inverse": True,
        "functions": 29,
        "complete_original_functions_unchanged": exact,
        "public_function_name_only_changes": renamed,
        "changed_private_functions": changed,
        "lexical_names": names,
        "scope": "source text only; not compiler or machine acceptance",
    }


def generate(root=ROOT):
    sources, _ = _inputs(root)
    candidate, _ = _derive(sources)
    return candidate

def _same_except(original, candidate, exceptions, label):
    require(set(original) == set(candidate), label + " keys differ")
    for key, value in original.items():
        if key not in exceptions:
            require(candidate[key] == value, label + "." + key + " changed")


def check(root=ROOT):
    root = Path(root)
    sources, rows = _inputs(root)
    require(len(rows) == 42 and sum(row["bytes"] for row in rows) == 1289966,
            "original owner core inventory differs")
    candidate, derivation = _derive(sources)
    actual = read_exact(root, SOURCE_PATH, EXPECTED_SOURCE)
    require(actual == candidate.encode("utf-8"), "candidate source differs")
    abi_raw = read_exact(root, ABI_PATH, EXPECTED_ABI)
    abi = json.loads(abi_raw)
    old = json.loads(sources[ORIGINAL_ABI_PATH])
    # CPython JSON integers preserve this complete unsigned64 value.
    require(abi["stack_decomposition"]["replay_observe_success_test"]
            ["observe_return_values"] == [0, (1 << 64) - 5],
            "complete unsigned64 observe errno differs")
    require(b"18446744073709551611" in abi_raw, "raw decimal differs")
    for key in (
        "compiler_lock", "contract", "default_runtime_integrated", "effects",
        "excluded", "fatal_reasons", "full_linux_acceptance", "imports",
        "original_contract", "parameter_codes", "parameters", "preconditions",
        "profile", "protocol", "register_words", "result", "returns", "roots",
        "stack_decomposition", "system",
    ):
        require(abi[key] == old[key], "inherited ABI differs: " + key)
    _same_except(old["authority"], abi["authority"],
                 {"nonpositive", "replay"}, "authority")
    _same_except(old["request"], abi["request"], {"number", "count"}, "request")
    _same_except(old["replay"], abi["replay"], {"zero"}, "replay")
    require(abi["schema"] ==
            "heptakernel.native-ext2-dir-fd-stat-enumeration-legacy-v1-abi.v1",
            "new ABI schema differs")
    require(abi["source"] == SOURCE_PATH and abi["source_identity"] == EXPECTED_SOURCE
            and abi["author"] == AUTHOR_PATH, "new source binding differs")
    require(abi["exports"] == list(PUBLIC_RENAMES.values()),
            "new export names differ")
    provider = abi["active_provider"]
    require(provider["source"] == OWNER_PATH and provider["abi"] == OWNER_ABI_PATH
            and provider["source_identity"] == PINNED_INPUTS[OWNER_PATH]
            and provider["abi_identity"] == PINNED_INPUTS[OWNER_ABI_PATH]
            and provider["symbol"] == "native_ext2_dir_fd_dispatch",
            "legacy owner binding differs")
    legacy = abi["legacy_v1"]
    require(legacy["format"]["name_offset"] == 18 and
            legacy["format"]["dtype"] == "record_length - 1",
            "legacy record layout differs")
    require(abi["roots"] == {"image": "Actual immutable image extent",
                            "owner_bytes": 1336192, "system_bytes": 122880},
            "resident root extents differ")
    require(abi["protocol"]["bytes"] == 416 and
            abi["protocol"]["offset"] == 18784 and
            abi["authority"]["owner_interval"] == [128, 18560],
            "protocol or authority extent differs")
    require(abi["replay"]["final_d_off_patch_implemented"] is False,
            "user-copy completion overclaimed")
    require(legacy["native_stack_status"] ==
            {"inherited_pass": False, "compiled_bound_available": False,
             "budget_bytes": 65536, "call_chain_multiplier": 3,
             "reserve_bytes": 4096}, "stack boundary differs")
    require(abi["source_preparation_status"] == "PREPARED_UNEXECUTED"
            and abi["default_runtime_integrated"] is False
            and abi["full_linux_acceptance"] == "HOLD", "scope differs")
    return {
        "schema": SCHEMA,
        "status": "PASS_SOURCE_ONLY",
        "source": {"path": SOURCE_PATH, **EXPECTED_SOURCE},
        "abi": {"path": ABI_PATH, **EXPECTED_ABI},
        "inputs": rows,
        "input_file_count": len(rows),
        "input_bytes": sum(row["bytes"] for row in rows),
        "source_paths_count": len(source_paths(root)),
        "derivation": derivation,
        "native_or_default_runtime_qualification": False,
        "scope": "source identities, exact inverse and ABI only",
    }


def _write_new_source(root):
    root = Path(root)
    candidate = generate(root).encode("utf-8")
    read_exact(root, ABI_PATH, EXPECTED_ABI)
    target = root / SOURCE_PATH
    if target.exists():
        require(target.read_bytes() == candidate,
                "refusing to replace an existing different candidate")
    else:
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as stream:
            stream.write(candidate)
    return check(root)

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--check", action="store_true",
                       help="check pinned source bytes; this is the default")
    modes.add_argument("--write", action="store_true",
                       help="create only the absent new HIA, then check")
    args = parser.parse_args(argv)
    result = _write_new_source(args.root) if args.write else check(args.root)
    print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
