#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact source author for the isolated resident legacy nr78 owner candidate.

Only ordinary source bytes and JSON metadata are inspected. This module does
not import a project model, compiler, decoder, loader, native campaign or VM.
--check is the default. --write may create only the distinct new HIA path and
refuses an existing different file. Original owner/default files are untouched.
No native, stack, owned-enumeration or default-runtime acceptance is implied.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "heptakernel.ext2-dir-fd-stat-owner-legacy-v1.source-author.v1"
SOURCE_PATH = "src/ext2_dir_fd_stat_owner_legacy_v1.hepta"
ABI_PATH = "compatibility/native-ext2-dir-fd-stat-owner-legacy-v1-abi.json"
AUTHOR_PATH = "tools/author_ext2_dir_fd_stat_owner_legacy_v1.py"
ORIGINAL_PATH = "src/ext2_dir_fd_stat_owner_v1.hepta"
ORIGINAL_ABI_PATH = "compatibility/native-ext2-dir-fd-stat-owner-v1-abi.json"
EXPECTED_SOURCE = {
  "bytes": 223702,
  "sha256": "b8b10673706b0123d3828beceb2904bf9aa06a1ef471aab61bc6e2463e93631d",
  "git_blob": "29fcd85631f4b7e71726f9e2a946dd1843f3f3ca"
}
EXPECTED_ABI = {
  "bytes": 26803,
  "sha256": "2c24aa73565d828d8d12e24586063a18848d33cc68d0c4fefde786d2589edc07",
  "git_blob": "2c008f3b1e670330f496597ca67ce2dfbe4a5e07"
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
  "src/linux_dirent_batch_v1.hepta": {
    "bytes": 15466,
    "sha256": "67d281f7a23eff927330fae9ca05c0f4b77852daca5870258ba66e75ae0ef731",
    "git_blob": "69c1b10148a538135c0caf4e2d0c80e302393250"
  },
  "src/linux_dirent64_batch.hepta": {
    "bytes": 15405,
    "sha256": "6130a8300cb12471f7a41de08829cfde702ccca58af4175c8c43d90b41f2634c",
    "git_blob": "7766cedb71ca87e49752e8d6c36b0c55ddcb9731"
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
  "tests/linux_reference/dirent64_locked/include/linux/fs_dirent.h": {
    "bytes": 2149,
    "sha256": "b5ba0af7f5f8249ba82505541b9e12f9700ce6ab2758ab0f13bdbcde4170200b",
    "git_blob": "92f75c5bac19022d2e28335d7722955764895ff3"
  },
  "tests/linux_reference/dirent64_locked/include/linux/fs.h": {
    "bytes": 122888,
    "sha256": "6def74ebab45e42fe0ef053bae24a8747604c3bc8e87386bc0ceaaa5ddea7eae",
    "git_blob": "0296f1f98986ea0be41e58aad7f15e72130e2446"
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
  "tools/author_ext2_dir_legacy_emit_batch_v1.py": {
    "bytes": 17278,
    "sha256": "8a0d3cde26f1c1c18c11203ecc9fdbdfe19e077707d73e8db9e3c551a76a0b20",
    "git_blob": "bac7d6bc5f9df022a20d6023ad0641bedc422a2e"
  }
}
WINDOWS = [
  {
    "label": "one additional legacy coordinator import",
    "before": "import native_ext2_dir_emit_batch(readbuf,mutbuf,mutbuf) -> (u64) effects(read,write,trap)\n",
    "after": "import native_ext2_dir_emit_batch(readbuf,mutbuf,mutbuf) -> (u64) effects(read,write,trap)\nimport native_ext2_dir_legacy_emit_batch_v1(readbuf,mutbuf,mutbuf) -> (u64) effects(read,write,trap)\n"
  },
  {
    "label": "known-number false edge and exact full-u64 nr78 gate",
    "before": "  branch v146 lookup(fd_number_image,fd_number_context,fd_number_output,fd_number_number) nosys()\n",
    "after": "  branch v146 lookup(fd_number_image,fd_number_context,fd_number_output,fd_number_number) legacy78_number(fd_number_image,fd_number_context,fd_number_output,fd_number_number)\nblock legacy78_number(legacy78_number_image:readbuf,legacy78_number_context:mutbuf,legacy78_number_output:mutbuf,legacy78_number_number:u64)\n  legacy78_nr:u64 = const() {\"value\":78}\n  legacy78_known:bool = compare.eq(legacy78_number_number,legacy78_nr)\n  branch legacy78_known lookup(legacy78_number_image,legacy78_number_context,legacy78_number_output,legacy78_number_number) nosys()\n"
  },
  {
    "label": "nr217 false edge and separate typed-directory nr78 call",
    "before": "  branch v158 directory_number(kind_image,kind_context,kind_output,kind_index,v156) stat_v1_number(kind_image,kind_context,kind_output,kind_number,kind_index,v156)\n",
    "after": "  branch v158 directory_number(kind_image,kind_context,kind_output,kind_index,v156) legacy78_kind(kind_image,kind_context,kind_output,kind_number,kind_index,v156)\nblock legacy78_kind(legacy78_kind_image:readbuf,legacy78_kind_context:mutbuf,legacy78_kind_output:mutbuf,legacy78_kind_number:u64,legacy78_kind_index:u64,legacy78_kind_kind:u64)\n  legacy78_selector:u64 = const() {\"value\":78}\n  legacy78_selected:bool = compare.eq(legacy78_kind_number,legacy78_selector)\n  branch legacy78_selected legacy78_directory(legacy78_kind_image,legacy78_kind_context,legacy78_kind_output,legacy78_kind_index,legacy78_kind_kind) stat_v1_number(legacy78_kind_image,legacy78_kind_context,legacy78_kind_output,legacy78_kind_number,legacy78_kind_index,legacy78_kind_kind)\nblock legacy78_directory(legacy78_directory_image:readbuf,legacy78_directory_context:mutbuf,legacy78_directory_output:mutbuf,legacy78_directory_index:u64,legacy78_directory_kind:u64)\n  legacy78_directory_tag:u64 = const() {\"value\":2}\n  legacy78_is_directory:bool = compare.eq(legacy78_directory_kind,legacy78_directory_tag)\n  branch legacy78_is_directory legacy78_getdents(legacy78_directory_image,legacy78_directory_context,legacy78_directory_output,legacy78_directory_index) notdir()\nblock legacy78_getdents(legacy78_getdents_image:readbuf,legacy78_getdents_context:mutbuf,legacy78_getdents_output:mutbuf,legacy78_getdents_index:u64)\n  legacy78_result:u64 = call(legacy78_getdents_image,legacy78_getdents_context,legacy78_getdents_output,legacy78_getdents_index) {\"function\":\"dfo_getdents_legacy_v1\"}\n  ret(legacy78_result)\n"
  },
  {
    "label": "complete 58-line legacy helper copied from old nr217 helper",
    "before": "fn dfo_shape(",
    "after": "fn dfo_getdents_legacy_v1(start_image:readbuf,start_context:mutbuf,start_output:mutbuf,start_index:u64) -> (u64) effects(read,write,trap) entry(start)\nblock start(start_image:readbuf,start_context:mutbuf,start_output:mutbuf,start_index:u64)\n  v430:u64 = const() {\"value\":40}\n  v431:u64 = call(start_context,v430) {\"function\":\"dfo_op_state_at\"}\n  v432:u64 = const() {\"value\":4294967295}\n  v433:u64 = bit.and(v431,v432)\n  v434:u64 = const() {\"value\":4096}\n  v435:bool = compare.le(v433,v434)\n  branch v435 prepare(start_image,start_context,start_output,start_index,v433) invalid()\nblock prepare(prepare_image:readbuf,prepare_context:mutbuf,prepare_output:mutbuf,prepare_index:u64,prepare_capacity:u64)\n  v436:u64 = const() {\"value\":64}\n  v437:u64 = int.mul.wrap(prepare_index,v436)\n  v438:u64 = const() {\"value\":192}\n  v439:u64 = int.add.wrap(v437,v438)\n  v440:u64 = const() {\"value\":48}\n  v441:u64 = int.mul.wrap(prepare_index,v440)\n  v442:u64 = const() {\"value\":1088}\n  v443:u64 = int.add.wrap(v441,v442)\n  v444:u64 = const() {\"value\":24}\n  v445:u64 = int.add.wrap(v439,v444)\n  v446:u64 = call(prepare_context,v445) {\"function\":\"dfo_op_state_at\"}\n  v447:u64 = const() {\"value\":23296}\n  v448:u32 = call(prepare_context,v447,v446) {\"function\":\"dfo_op_put\"}\n  v449:u64 = const() {\"value\":16}\n  v450:u64 = int.add.wrap(v443,v449)\n  v451:u64 = call(prepare_context,v450) {\"function\":\"dfo_op_state_at\"}\n  v452:u64 = const() {\"value\":23304}\n  v453:u32 = call(prepare_context,v452,v451) {\"function\":\"dfo_op_put\"}\n  v454:u64 = const() {\"value\":23312}\n  v455:u32 = call(prepare_context,v454,prepare_capacity) {\"function\":\"dfo_op_put\"}\n  v456:u64 = const() {\"value\":0}\n  v457:u64 = const() {\"value\":23320}\n  v458:u32 = call(prepare_context,v457,v456) {\"function\":\"dfo_op_put\"}\n  v459:u32 = call(prepare_context,prepare_output) {\"function\":\"dfo_stage_output\"}\n  v460:usize = const() {\"value\":23296}\n  v461:usize = const() {\"value\":1312896}\n  v462:mutbuf = borrow.mut_range(prepare_context,v460,v461)\n  v463:usize = const() {\"value\":19200}\n  v464:usize = const() {\"value\":4096}\n  v465:mutbuf = borrow.mut_range(prepare_context,v463,v464)\n  v466:u64 = call(prepare_image,v462,v465) {\"function\":\"native_ext2_dir_legacy_emit_batch_v1\"}\n  _ = loan.end(v465)\n  _ = loan.end(v462)\n  v467:u64 = const() {\"value\":23304}\n  v468:u64 = call(prepare_context,v467) {\"function\":\"dfo_op_state_at\"}\n  v469:u64 = call(prepare_context,prepare_index,v468) {\"function\":\"dfo_commit_cursor\"}\n  v470:u64 = const() {\"value\":9223372036854775808}\n  v471:bool = compare.lt(v469,v470)\n  branch v471 output(prepare_context,prepare_output,v466) returned(v469)\nblock output(output_context:mutbuf,output_output:mutbuf,output_result:u64)\n  v472:u32 = call(output_context,output_output) {\"function\":\"dfo_commit_output\"}\n  ret(output_result)\nblock returned(returned_value:u64)\n  ret(returned_value)\nblock invalid()\n  v473:u64 = const() {\"value\":18446744073709551594}\n  ret(v473)\nend\nfn dfo_shape("
  }
]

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
        require(candidate.count(before) == 1, "nonunique forward source window")
        candidate = candidate.replace(before, after, 1)
        proof.append({
            "label": window["label"],
            "before_bytes": len(before.encode("utf-8")),
            "after_bytes": len(after.encode("utf-8")),
            "occurrences": 1,
        })
    inverse = candidate
    for window in reversed(WINDOWS):
        require(inverse.count(window["after"]) == 1, "nonunique inverse window")
        inverse = inverse.replace(window["after"], window["before"], 1)
    require(inverse == original, "complete inverse differs")
    require(identity(candidate.encode("utf-8")) == EXPECTED_SOURCE,
            "derived HIA identity differs")
    old_functions, new_functions = functions(original), functions(candidate)
    require(len(old_functions) == 121 and len(new_functions) == 122,
            "complete function inventory differs")
    changed = [name for name in old_functions
               if old_functions[name] != new_functions.get(name)]
    require(changed == ["native_ext2_dir_fd_dispatch"],
            "unexpected original function change")
    require(set(new_functions) - set(old_functions) == {"dfo_getdents_legacy_v1"},
            "unexpected added private function")
    helper = old_functions["dfo_getdents"]
    require(len(helper.rstrip("\n").split("\n")) == 58, "original helper extent")
    require(helper.count("fn dfo_getdents(") == 1 and
            helper.count('"function":"native_ext2_dir_emit_batch"') == 1,
            "original helper anchors differ")
    expected_helper = helper.replace(
        "fn dfo_getdents(", "fn dfo_getdents_legacy_v1(", 1
    ).replace(
        '"function":"native_ext2_dir_emit_batch"',
        '"function":"native_ext2_dir_legacy_emit_batch_v1"', 1
    )
    require(new_functions["dfo_getdents_legacy_v1"] == expected_helper,
            "legacy helper is not the exact two-name copy")
    require(new_functions["dfo_getdents"] == helper,
            "original nr217 helper changed")
    old_imports = [line for line in original.splitlines() if line.startswith("import ")]
    new_imports = [line for line in candidate.splitlines() if line.startswith("import ")]
    require(new_imports == old_imports + [
        "import native_ext2_dir_legacy_emit_batch_v1(readbuf,mutbuf,mutbuf) -> (u64) effects(read,write,trap)"
    ], "import surface differs")
    require(candidate.splitlines()[:2] == original.splitlines()[:2],
            "profile or original public exports changed")
    names = _dispatch_names(new_functions["native_ext2_dir_fd_dispatch"])
    return candidate, {
        "windows": proof,
        "complete_inverse_matches": True,
        "original_function_count": 121,
        "candidate_function_count": 122,
        "unchanged_complete_functions": 120,
        "original_217_helper_unchanged": True,
        "legacy_helper_complete_lines": 58,
        "helper_two_name_derivation_exact": True,
        "dispatch_lexical_names": names,
        "scope": "source text only; no HIA execution or compiled-stack claim",
    }


def generate(root=ROOT):
    sources, _ = _inputs(root)
    candidate, _ = _derive(sources)
    return candidate


def check(root=ROOT):
    root = Path(root)
    sources, rows = _inputs(root)
    candidate, derivation = _derive(sources)
    actual = read_exact(root, SOURCE_PATH, EXPECTED_SOURCE)
    require(actual == candidate.encode("utf-8"), "candidate source differs")
    abi = json.loads(read_exact(root, ABI_PATH, EXPECTED_ABI))
    original_abi = json.loads(sources[ORIGINAL_ABI_PATH])
    require(abi["schema"] ==
            "heptakernel.native-ext2-dir-fd-stat-owner-legacy-v1-abi.v1",
            "new ABI schema differs")
    require(abi["source"] == SOURCE_PATH and abi["source_identity"] == EXPECTED_SOURCE
            and abi["author"] == AUTHOR_PATH, "new source/author binding differs")
    for key in (
        "canonical", "compiler_lock", "context", "contract", "cursor",
        "effects", "exports", "header", "mirror", "mutation", "order",
        "output", "parameter_codes", "parameters", "preconditions",
        "profile", "register_words", "request", "result", "stat_v1", "typed_row",
    ):
        require(abi[key] == original_abi[key], "inherited ABI field differs: " + key)
    require(abi["imports"][:-1] == original_abi["imports"] and
            abi["imports"][-1] == {
                "contract": 1, "effects": 14,
                "name": "native_ext2_dir_legacy_emit_batch_v1",
                "parameters": [6, 7, 7], "register_words": 6,
                "result": 1, "source_call_sites": 1,
            }, "legacy import metadata differs")
    require(set(abi["dispatch"]) == set(original_abi["dispatch"]) | {"78"},
            "dispatcher ABI keys differ")
    require(all(abi["dispatch"][key] == value
                for key, value in original_abi["dispatch"].items()),
            "old dispatcher declarations changed")
    require(abi["derived_from"]["preserved_complete_functions"] == 120
            and abi["derived_from"]["exact_text_windows"] == 4,
            "derivation declaration differs")
    authority = abi["legacy_v1"]["authoritative_state"]
    require(authority["offset"] == 128 and authority["bytes"] == 18560
            and authority["end_exclusive"] == 18688, "authority interval differs")
    require(abi["legacy_v1"]["owned_enumeration"]["applicable_to_legacy"] is False
            and abi["legacy_v1"]["stack_boundary"]["compiled_bound_available"] is False
            and abi["legacy_v1"]["stack_boundary"]["original_budget_bytes"] == 65536,
            "enumeration or stack boundary differs")
    require(abi["default_runtime_integrated"] is False
            and abi["full_linux_acceptance"] == "HOLD"
            and abi["source_preparation_status"] == "PREPARED_UNEXECUTED",
            "source-only scope differs")
    return {
        "schema": SCHEMA,
        "status": "PASS_SOURCE_ONLY",
        "source": {"path": SOURCE_PATH, **identity(actual)},
        "abi": {"path": ABI_PATH, **EXPECTED_ABI},
        "inputs": rows,
        "input_file_count": len(rows),
        "input_bytes": sum(row["bytes"] for row in rows),
        "derivation": derivation,
        "scope": "source identities, exact inverse and ABI only",
        "native_or_default_runtime_qualification": False,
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
