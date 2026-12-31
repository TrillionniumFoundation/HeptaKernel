#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure-file author/checker for the bounded LP64 legacy-getdents emitter.

This file never imports project code, compiles, interprets HIA, launches a
process, loads native code or modifies source files. --emit writes generated
text only to stdout. The first actual check/test execution belongs to the
operator after independent review.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = "src/linux_dirent_batch_v1.hepta"
PROVIDER = "src/linux_dirent64_batch.hepta"
ABI = "compatibility/native-linux-dirent-batch-v1-abi.json"
LOCK = "compatibility/native-linux-dirent-batch-v1-linux-source-lock.json"
EXPORT = "native_linux_dirent_batch_v1"
PINS = json.loads(r'''[
  {
    "path": "src/linux_dirent64_batch.hepta",
    "git_blob": "7766cedb71ca87e49752e8d6c36b0c55ddcb9731",
    "bytes": 15405,
    "sha256": "6130a8300cb12471f7a41de08829cfde702ccca58af4175c8c43d90b41f2634c"
  },
  {
    "path": "compatibility/native-linux-dirent64-batch-abi.json",
    "git_blob": "1ad6b02a70bd3a158856ff5f3f6178e29e1fb677",
    "bytes": 4166,
    "sha256": "772a0f65c8f177360acc226bb23b85df94015d5f4fc3b26ee5ce7ba951eaa1c2"
  },
  {
    "path": "compatibility/native-linux-dirent64-batch-linux-source-lock.json",
    "git_blob": "ce4e3de51dedbd1cd991142254c67e081cfd7351",
    "bytes": 5201,
    "sha256": "48795618cce0f92f9a73d33d08263a9cd3053193a134cfd6789454c905543cd5"
  },
  {
    "path": "tests/linux_reference/dirent64_locked/fs/readdir.c",
    "git_blob": "f2288841337ad10eea121f64db86109aff1ca104",
    "bytes": 15649,
    "sha256": "6a0ecdcbd99e8ad8336ad73fa2f04d3d0b562eb929263e63131222343bea424f"
  },
  {
    "path": "tests/linux_reference/dirent64_locked/include/linux/dirent.h",
    "git_blob": "99002220cd452646b924f76f3c37909d804a67d4",
    "bytes": 215,
    "sha256": "f2e71177f3542c6876e718edef445471bfb6d7a62e5d0f8f7c2ee117cb1a15e6"
  },
  {
    "path": "tests/linux_reference/dirent64_locked/arch/x86/entry/syscalls/syscall_64.tbl",
    "git_blob": "d5b6045b0090cce8f4fe91d113b53d6b814fde45",
    "bytes": 15906,
    "sha256": "37794e7f9eb8dde12f95257c9414b0255fb008a8767be010b77717379aaa37c2"
  },
  {
    "path": "tests/linux_reference/dirent64_locked/include/linux/fs.h",
    "git_blob": "0296f1f98986ea0be41e58aad7f15e72130e2446",
    "bytes": 122888,
    "sha256": "6def74ebab45e42fe0ef053bae24a8747604c3bc8e87386bc0ceaaa5ddea7eae"
  },
  {
    "path": "tests/linux_reference/dirent64_locked/include/linux/fs_dirent.h",
    "git_blob": "92f75c5bac19022d2e28335d7722955764895ff3",
    "bytes": 2149,
    "sha256": "b5ba0af7f5f8249ba82505541b9e12f9700ce6ab2758ab0f13bdbcde4170200b"
  },
  {
    "path": "tests/linux_reference/dirent64_locked/include/uapi/linux/stat.h",
    "git_blob": "1686861aae20a6e4f3aec35a301016deaecae870",
    "bytes": 7879,
    "sha256": "c900a05e031d999074db5ac3567f651ce2cf2f9f9e0a686810d6453c9f8b9526"
  },
  {
    "path": "tests/linux_reference/dirent64_locked/include/uapi/linux/limits.h",
    "git_blob": "6bcbe306876196e53064dcd2f4099696208a1a48",
    "bytes": 947,
    "sha256": "5c047eb319a61e211442af30493b420eb9e721a1eceee552258dce0d5a26dede"
  },
  {
    "path": "src/linux_dirent_batch_v1.hepta",
    "git_blob": "69c1b10148a538135c0caf4e2d0c80e302393250",
    "bytes": 15466,
    "sha256": "67d281f7a23eff927330fae9ca05c0f4b77852daca5870258ba66e75ae0ef731"
  },
  {
    "path": "compatibility/native-linux-dirent-batch-v1-abi.json",
    "git_blob": "8ef6970a23d6647375975b1a7b703beeb82c5cf5",
    "bytes": 6336,
    "sha256": "18854a3bb2ed14de4df1dd814bbe500fbf94a600a903c446f63601c37696195b"
  },
  {
    "path": "compatibility/native-linux-dirent-batch-v1-linux-source-lock.json",
    "git_blob": "c338a7ad2ebddbb2149fa593e5c2bf2936386cab",
    "bytes": 13834,
    "sha256": "74c854b03c26a373fe467cc8ed7623ef73b8481a98bd3328d00ff45db13abd10"
  },
  {
    "path": "tests/linux_reference/dirent_batch_v1_locked/arch/x86/include/uapi/asm/bitsperlong.h",
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "bytes": 321,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43"
  },
  {
    "path": "tests/linux_reference/dirent_batch_v1_locked/include/uapi/asm-generic/bitsperlong.h",
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "bytes": 1107,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6"
  },
  {
    "path": "tests/linux_dirent_batch_v1_cases.py",
    "git_blob": "d74af3fb9de42d2ef74e6dd9acd1bf2c6ef8e8fd",
    "bytes": 19046,
    "sha256": "4b7338fc8e3ee79ef6f7038811f6020ad6cfd8bcd4fb77c26565a1346d30165d"
  }
]''')

OLD_TYPE = ('  dtype_member:u64 = const() {"value":18}\n'
            '  output_dtype:u64 = int.add.wrap(emit_at,dtype_member)\n')
NEW_TYPE = ('  dtype_last:u64 = const() {"value":1}\n'
            '  dtype_delta:u64 = int.sub.wrap(emit_record_bytes,dtype_last)\n'
            '  output_dtype:u64 = int.add.wrap(emit_at,dtype_delta)\n')
OLD_NAME = '  output_name_member:u64 = const() {"value":19}\n'
NEW_NAME = '  output_name_member:u64 = const() {"value":18}\n'

def need(condition, message):
    if not condition:
        raise ValueError(message)

def identity(raw):
    need(type(raw) is bytes, "identity requires exact bytes")
    return {
        "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
        "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest(),
    }

def _pin(path):
    rows = [row for row in PINS if row["path"] == path]
    need(len(rows) == 1, "unique fixed source pin")
    return rows[0]

def _read(root, pin):
    path = Path(root) / pin["path"]
    need(path.is_file() and not path.is_symlink(), "ordinary source file required: " + str(path))
    raw = path.read_bytes()
    observed = identity(raw)
    need(all(type(observed[key]) is type(pin[key]) and observed[key] == pin[key]
             for key in ("bytes", "sha256", "git_blob")), "source identity differs: " + pin["path"])
    return raw

def _once(source, before, after):
    need(source.count(before) == 1, "unique full-text transformation anchor")
    return source.replace(before, after, 1)

def generate(root=ROOT):
    original = _read(root, _pin(PROVIDER)).decode("utf-8")
    renamed = original.replace("native_linux_dirent64_batch", EXPORT).replace("dirent64_", "ldent_v1_")
    candidate = _once(_once(renamed, OLD_TYPE, NEW_TYPE), OLD_NAME, NEW_NAME)
    need(identity(candidate.encode("utf-8")) == {key: _pin(SOURCE)[key]
          for key in ("bytes", "sha256", "git_blob")}, "generated HIA identity differs")
    need(inverse(candidate) == original, "complete HIA inverse differs")
    return candidate

def inverse(candidate):
    need(type(candidate) is str, "HIA text required")
    source = _once(_once(candidate, NEW_TYPE, OLD_TYPE), NEW_NAME, OLD_NAME)
    return source.replace(EXPORT, "native_linux_dirent64_batch").replace("ldent_v1_", "dirent64_")

def source_paths(root=ROOT):
    names = {row["path"] for row in PINS}
    names.update({
        "tools/author_linux_dirent_batch_v1.py",
        "tests/test_linux_dirent_batch_v1_source.py",
        "docs/native-linux-dirent-batch-v1.md",
    })
    return [Path(root) / name for name in sorted(names)]

def verify_inputs(root=ROOT):
    inputs = {}
    for pin in PINS:
        raw = _read(root, pin)
        inputs[pin["path"]] = {"path": pin["path"], **identity(raw)}
    lock = json.loads(_read(root, _pin(LOCK)))
    need(lock["schema"] == "heptakernel.native-linux-dirent-batch-v1-linux-source.v1", "lock schema")
    need(lock["commit"] == "ea5adf2e9e933a41805de530979d773340ee0cc0", "pinned Linux commit")
    need(len(lock["source_files"]) == 9 and len(lock["regions"]) == 11, "complete originals/maps")
    for original in lock["source_files"]:
        pin = _pin(original["path"])
        need(all(original[key] == pin[key] for key in ("bytes", "sha256", "git_blob")), "original pin")
    for region in lock["regions"]:
        pin = _pin(region["path"])
        original = _read(root, pin).decode("utf-8")
        first, last = region["first_line"], region["last_line"]
        need(type(first) is int and type(last) is int and 1 <= first <= last,
             "exact original line range")
        exact_region = "\n".join(original.split("\n")[first - 1:last]) + "\n"
        need(exact_region == region["source"], "original region bytes differ")
        observed = identity(exact_region.encode("utf-8"))
        need(observed["bytes"] == region["bytes"] and observed["sha256"] == region["sha256"],
             "original region identity")
        need(region["git_blob"] == pin["git_blob"], "region full-source binding")
    return inputs

def check(root=ROOT):
    inputs = verify_inputs(root)
    actual = _read(root, _pin(SOURCE)).decode("utf-8")
    need(actual == generate(root), "actual HIA is not the complete source derivation")
    abi = json.loads(_read(root, _pin(ABI)))
    need(abi["export"] == EXPORT and abi["effect_mask"] == 14, "export/effects")
    need(abi["parameters"] == ["snapshot:readbuf", "request:mutbuf", "output:mutbuf"], "physical ABI")
    need(type(abi["scalar_register_words"]) is int and abi["scalar_register_words"] == 6, "six words")
    need(abi["output"]["offsets"] == {
        "d_ino": 0, "d_name": 18, "d_off": 8, "d_reclen": 16, "d_type": "record_length - 1",
    }, "legacy LP64 record ABI")
    need(abi["default_runtime_integrated"] is False and abi["qualification"]["original_c_oracle"] is False,
         "narrow preparation scope")
    need(abi["full_linux_acceptance"] == "HOLD", "full Linux scope")
    complete = []
    for path in source_paths(root):
        need(path.is_file() and not path.is_symlink(), "source inventory incomplete")
        complete.append({"path": str(path), **identity(path.read_bytes())})
    need(len(complete) == 19, "nineteen complete source inputs")
    return {
        "schema": "heptakernel.linux-dirent-batch-v1-author-check.v1",
        "status": "SOURCE_CONTRACT_PASS", "scope": "pure file identity and text derivation only",
        "fixed_inputs": inputs, "all_source_inputs": complete,
        "inverse_complete_provider_bytes": True, "original_source_regions": 11,
        "native_or_source_vm_execution": False, "default_runtime_integrated": False,
    }

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--check", action="store_true")
    group.add_argument("--emit", action="store_true")
    args = parser.parse_args()
    if args.emit:
        print(generate(args.root), end="")
    else:
        print(json.dumps(check(args.root), sort_keys=True, indent=2))

if __name__ == "__main__":
    main()
