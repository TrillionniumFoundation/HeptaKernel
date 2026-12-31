#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive the resident LP64 legacy directory coordinator from exact source bytes.

This module has no project imports, target loader, compiler, decoder or model.
It reads files only when an explicit function or the CLI is invoked.
The original coordinator, providers, locks and Linux originals are immutable inputs.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE_PATH = "src/ext2_dir_legacy_emit_batch_v1.hepta"
AUTHOR_PATH = "tools/author_ext2_dir_legacy_emit_batch_v1.py"
ABI_PATH = "compatibility/native-ext2-dir-legacy-emit-batch-v1-abi.json"
ORIGINAL_SOURCE_PATH = "src/ext2_dir_emit_batch.hepta"
SNAPSHOT_SOURCE_PATH = "src/ext2_dir_snapshot.hepta"
ENTRY = "native_ext2_dir_legacy_emit_batch_v1"
SCHEMA = "heptakernel.ext2-dir-legacy-emit-batch-v1-source-author.v1"

EXPECTED_SOURCE = {
    "git_blob": "9ba84bafcded1a8f1b52012e73873b9e322e8305",
    "bytes": 13549,
    "sha256": "c1ed8147b35a61da134a88288598e7eeb1c7d1f61aeb53a60394fcd7d92b6225"
}

EXPECTED_ABI = {
    "git_blob": "f805fb2a1df7f6d749b2f48488fb409234429027",
    "bytes": 15251,
    "sha256": "f568af32723012f972cab7c857c39ebe2c361addba252327efc391846b60479b"
}

PINNED_INPUTS = {
    "compatibility/hia-link-disjoint-toolchain-lock.json": {
        "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",
        "bytes": 4436,
        "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04"
    },
    "compatibility/hia-link-views-toolchain-lock.json": {
        "git_blob": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e",
        "bytes": 2823,
        "sha256": "2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67"
    },
    "compatibility/native-ext2-dir-emit-batch-abi.json": {
        "git_blob": "4b3c145e34954312131359b772433a5a53a8e470",
        "bytes": 3901,
        "sha256": "664fa817b0e3f4c864a5f112c2aec06e6cacd735e2cdcc8c03dd357a8a4ee981"
    },
    "compatibility/native-ext2-dir-linear-abi.json": {
        "git_blob": "485de00bf09a55d4d3450069897cf42fda2d83ab",
        "bytes": 2708,
        "sha256": "28d943ef24efb11c4c42b1c074b7e38a65c0f73154dc46011f2b13d79d1c87ab"
    },
    "compatibility/native-ext2-dir-snapshot-abi.json": {
        "git_blob": "22854274bf1310ea7f11cca9c05ae9ac192cb7aa",
        "bytes": 4586,
        "sha256": "b9b751e0dd3869c44e866497f4d53dbdc0552c5b663116ff589499ef7bea8f90"
    },
    "compatibility/native-ext2-dir-snapshot-linux-lock.json": {
        "git_blob": "f08cdc8483d5c5ac2ff2fd2af0a8b1026fb048b3",
        "bytes": 1056,
        "sha256": "c8a55e35a34c9cc35fe8eef0b8d88a32f52be9063291c716ef3464ed96b9ddd2"
    },
    "compatibility/native-linux-dirent-batch-v1-abi.json": {
        "git_blob": "8ef6970a23d6647375975b1a7b703beeb82c5cf5",
        "bytes": 6336,
        "sha256": "18854a3bb2ed14de4df1dd814bbe500fbf94a600a903c446f63601c37696195b"
    },
    "compatibility/native-linux-dirent-batch-v1-linux-source-lock.json": {
        "git_blob": "c338a7ad2ebddbb2149fa593e5c2bf2936386cab",
        "bytes": 13834,
        "sha256": "74c854b03c26a373fe467cc8ed7623ef73b8481a98bd3328d00ff45db13abd10"
    },
    "compatibility/native-linux-dirent64-batch-linux-source-lock.json": {
        "git_blob": "ce4e3de51dedbd1cd991142254c67e081cfd7351",
        "bytes": 5201,
        "sha256": "48795618cce0f92f9a73d33d08263a9cd3053193a134cfd6789454c905543cd5"
    },
    "src/ext2_dir_emit_batch.hepta": {
        "git_blob": "05dd93deb65db593b0135cf53e41dc2eb0f28ba3",
        "bytes": 13463,
        "sha256": "07954e852ac56d9d86a7c5fadd9908d2a01f3b5a716a5629bb8942de74222e0c"
    },
    "src/ext2_dir_linear.hepta": {
        "git_blob": "944812fc213e6f9d1a2787fd6802076cffc55139",
        "bytes": 37782,
        "sha256": "28b6e511b40ce7302802f0cb29d1269bcc110111592f139adc7cbb72de8a1b9d"
    },
    "src/ext2_dir_snapshot.hepta": {
        "git_blob": "b25099026f3b228809f4d1bdd7e35fb5d0032184",
        "bytes": 21858,
        "sha256": "25572e22b489d3b1459099ff4496d39e84c308068a057f3c62c1b0f492f87566"
    },
    "src/linux_dirent_batch_v1.hepta": {
        "git_blob": "69c1b10148a538135c0caf4e2d0c80e302393250",
        "bytes": 15466,
        "sha256": "67d281f7a23eff927330fae9ca05c0f4b77852daca5870258ba66e75ae0ef731"
    },
    "src/linux_dirent64_batch.hepta": {
        "git_blob": "7766cedb71ca87e49752e8d6c36b0c55ddcb9731",
        "bytes": 15405,
        "sha256": "6130a8300cb12471f7a41de08829cfde702ccca58af4175c8c43d90b41f2634c"
    },
    "tests/linux_reference/dirent_batch_v1_locked/arch/x86/include/uapi/asm/bitsperlong.h": {
        "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
        "bytes": 321,
        "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43"
    },
    "tests/linux_reference/dirent_batch_v1_locked/include/uapi/asm-generic/bitsperlong.h": {
        "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
        "bytes": 1107,
        "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6"
    },
    "tests/linux_reference/dirent64_locked/arch/x86/entry/syscalls/syscall_64.tbl": {
        "git_blob": "d5b6045b0090cce8f4fe91d113b53d6b814fde45",
        "bytes": 15906,
        "sha256": "37794e7f9eb8dde12f95257c9414b0255fb008a8767be010b77717379aaa37c2"
    },
    "tests/linux_reference/dirent64_locked/fs/readdir.c": {
        "git_blob": "f2288841337ad10eea121f64db86109aff1ca104",
        "bytes": 15649,
        "sha256": "6a0ecdcbd99e8ad8336ad73fa2f04d3d0b562eb929263e63131222343bea424f"
    },
    "tests/linux_reference/dirent64_locked/include/linux/dirent.h": {
        "git_blob": "99002220cd452646b924f76f3c37909d804a67d4",
        "bytes": 215,
        "sha256": "f2e71177f3542c6876e718edef445471bfb6d7a62e5d0f8f7c2ee117cb1a15e6"
    },
    "tests/linux_reference/dirent64_locked/include/linux/fs_dirent.h": {
        "git_blob": "92f75c5bac19022d2e28335d7722955764895ff3",
        "bytes": 2149,
        "sha256": "b5ba0af7f5f8249ba82505541b9e12f9700ce6ab2758ab0f13bdbcde4170200b"
    },
    "tests/linux_reference/dirent64_locked/include/linux/fs.h": {
        "git_blob": "0296f1f98986ea0be41e58aad7f15e72130e2446",
        "bytes": 122888,
        "sha256": "6def74ebab45e42fe0ef053bae24a8747604c3bc8e87386bc0ceaaa5ddea7eae"
    },
    "tests/linux_reference/dirent64_locked/include/uapi/linux/limits.h": {
        "git_blob": "6bcbe306876196e53064dcd2f4099696208a1a48",
        "bytes": 947,
        "sha256": "5c047eb319a61e211442af30493b420eb9e721a1eceee552258dce0d5a26dede"
    },
    "tests/linux_reference/dirent64_locked/include/uapi/linux/stat.h": {
        "git_blob": "1686861aae20a6e4f3aec35a301016deaecae870",
        "bytes": 7879,
        "sha256": "c900a05e031d999074db5ac3567f651ce2cf2f9f9e0a686810d6453c9f8b9526"
    },
    "tests/linux_reference/ext2_dir_snapshot_locked/fs/ext2/dir.c": {
        "git_blob": "e17bbc7598c143b5562df91b4dfee7e845a6b096",
        "bytes": 18918,
        "sha256": "d7195316f38d2d7ad0c47f95bec609d097c12735fafc9d61302e1fc3dcd29144"
    },
    "tests/linux_reference/ext2_dir_snapshot_locked/fs/ext2/ext2.h": {
        "git_blob": "5642451bf191730b20d699afb2de96e72cd0c521",
        "bytes": 28069,
        "sha256": "057180df37dddef8824583de3e882717ff8599fab40a8bb0c9aa9e36b06f4f65"
    },
    "tests/linux_reference/ext2_dir_snapshot_locked/fs/fs_dirent.c": {
        "git_blob": "e5e08f21381653114e66f1841138c6452522fa87",
        "bytes": 2606,
        "sha256": "ba2c7425832e2256d1fa28ce53c5d13b739870b7a0a18a82038f882c2bc1d898"
    },
    "tests/linux_reference/ext2_dir_snapshot_locked/include/linux/fs_dirent.h": {
        "git_blob": "92f75c5bac19022d2e28335d7722955764895ff3",
        "bytes": 2149,
        "sha256": "b5ba0af7f5f8249ba82505541b9e12f9700ce6ab2758ab0f13bdbcde4170200b"
    },
    "tools/author_ext2_dir_emit_batch.py": {
        "git_blob": "b674ae048adf9bc5d4b0191cac30e1176c411221",
        "bytes": 9317,
        "sha256": "77c0f75358ac6b42b58844de6916de7c5dfa1f5694e2b3fd1d051180aefc621e"
    }
}

REPLACEMENTS = (
    ("native_ext2_dir_emit_batch", ENTRY, 2),
    ("edc_", "eldc1_", 32),
    ("native_linux_dirent64_batch", "native_linux_dirent_batch_v1", 2),
)
WORD_HELPERS = (
    ("ext2_snapshot_read_word", "eldc1_read_word"),
    ("ext2_snapshot_request_word", "eldc1_request_word"),
    ("ext2_snapshot_write_word", "eldc1_write_word"),
)


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _identity_bytes(raw):
    _require(type(raw) is bytes, "source identity requires exact bytes")
    header = b"blob " + str(len(raw)).encode("ascii") + b"\0"
    return {
        "git_blob": hashlib.sha1(header + raw).hexdigest(),
        "bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
    }


def _read_exact(root, relative, expected):
    path = Path(root) / relative
    raw = path.read_bytes()
    observed = _identity_bytes(raw)
    _require(observed == expected, "pinned source differs: " + relative)
    return raw


def source_paths(root=ROOT):
    """Complete direct checker closure, including its three new source files."""
    root = Path(root)
    names = set(PINNED_INPUTS) | {SOURCE_PATH, AUTHOR_PATH, ABI_PATH}
    return [root / relative for relative in sorted(names)]


def _pinned_sources(root):
    sources = {}
    identities = []
    for relative in sorted(PINNED_INPUTS):
        expected = PINNED_INPUTS[relative]
        raw = _read_exact(root, relative, expected)
        sources[relative] = raw
        identities.append({"path": relative, **_identity_bytes(raw)})
    return sources, identities


def verify_inputs(root=ROOT):
    """Verify the 28 complete old source inputs; never import or execute them."""
    _, identities = _pinned_sources(root)
    return {
        "schema": SCHEMA,
        "status": "PINNED_SOURCE_INPUTS_MATCH",
        "inputs": identities,
        "scope": "file bytes and identities only; no qualification",
    }


def _function_text(source, name):
    """Extract a fixed textual function region, not an AST or executable."""
    marker = "fn " + name + "("
    _require(source.count(marker) == 1, "function marker is not unique: " + name)
    first = source.index(marker)
    _require(first == 0 or source[first - 1] == "\n",
             "function marker is not line anchored: " + name)
    last = source.find("\nend\n", first)
    _require(last >= 0, "function terminator absent: " + name)
    return source[first:last + 5]


def _helper_evidence(originals, candidate_text):
    snapshot = originals[SNAPSHOT_SOURCE_PATH].decode("utf-8")
    rows = []
    for old_name, new_name in WORD_HELPERS:
        before = _function_text(snapshot, old_name)
        after = _function_text(candidate_text, new_name)
        transformed = before.replace("fn " + old_name + "(",
                                     "fn " + new_name + "(", 1)
        _require(transformed == after,
                 "whole helper body differs: " + new_name)
        _require(after.replace("fn " + new_name + "(",
                               "fn " + old_name + "(", 1) == before,
                 "whole helper inverse differs: " + new_name)
        rows.append({
            "original": old_name,
            "renamed": new_name,
            "original_identity": _identity_bytes(before.encode("utf-8")),
            "renamed_identity": _identity_bytes(after.encode("utf-8")),
            "exact_forward": True,
            "exact_inverse": True,
        })
    return rows


def _derive(originals):
    before_raw = originals[ORIGINAL_SOURCE_PATH]
    before = before_raw.decode("utf-8")
    after = before
    replacements = []
    for old, new, count in REPLACEMENTS:
        _require(new not in after, "new symbol already occurs in original input")
        _require(after.count(old) == count,
                 "replacement multiplicity differs: " + old)
        after = after.replace(old, new)
        replacements.append({"before": old, "after": new, "occurrences": count})
    inverse = after
    for old, new, count in reversed(REPLACEMENTS):
        _require(inverse.count(new) == count,
                 "inverse multiplicity differs: " + new)
        inverse = inverse.replace(new, old)
    _require(inverse.encode("utf-8") == before_raw,
             "names-only transformation is not exactly reversible")
    expected = after.encode("utf-8")
    _require(_identity_bytes(expected) == EXPECTED_SOURCE,
             "derived complete HIA identity differs")

    before_lines = before.splitlines(keepends=True)
    after_lines = after.splitlines(keepends=True)
    _require(len(before_lines) == len(after_lines) == 263,
             "source line count changed")
    changed = [
        {"line": index + 1, "before": left, "after": right}
        for index, (left, right) in enumerate(zip(before_lines, after_lines))
        if left != right
    ]
    _require(len(changed) == 36, "names-only changed-line count differs")
    helpers = _helper_evidence(originals, after)
    return expected, {
        "original": {"path": ORIGINAL_SOURCE_PATH,
                     **PINNED_INPUTS[ORIGINAL_SOURCE_PATH]},
        "candidate": {"path": SOURCE_PATH, **EXPECTED_SOURCE},
        "replacements": replacements,
        "changed_lines": changed,
        "complete_inverse_matches": True,
        "word_helpers": helpers,
        "providers_modified": False,
        "scope": "exact source derivation only; not HIA execution",
    }


def generate(root=ROOT):
    """Return the complete HIA text derived from the pinned original source."""
    originals, _ = _pinned_sources(root)
    expected, _ = _derive(originals)
    return expected.decode("utf-8")


def check(root=ROOT):
    """Verify complete sources and ABI by file reads only."""
    root = Path(root)
    originals, inputs = _pinned_sources(root)
    expected, derivation = _derive(originals)
    actual = _read_exact(root, SOURCE_PATH, EXPECTED_SOURCE)
    _require(actual == expected, "candidate HIA differs from exact derivation")
    abi_raw = _read_exact(root, ABI_PATH, EXPECTED_ABI)
    abi = json.loads(abi_raw)
    _require(abi["schema"] ==
             "heptakernel.native-ext2-dir-legacy-emit-batch-v1-abi.v1",
             "ABI schema differs")
    _require(abi["source"] == SOURCE_PATH and
             abi["source_identity"] == EXPECTED_SOURCE,
             "ABI does not bind this complete source")
    _require(abi["export"] == ENTRY and
             abi["profile"] == "hepta.hia.program.disjoint.v1",
             "ABI export/profile differs")
    _require(abi["parameters"] ==
             ["image:readbuf", "context:mutbuf", "output:mutbuf"] and
             abi["parameter_codes"] == [6, 7, 7] and
             abi["scalar_register_words"] == 6,
             "ABI public argument contract differs")
    _require(abi["effect_mask"] == 14 and
             abi["metadata_contract"] == 1 and
             abi["batch_limit"] == 64,
             "ABI effect/metadata/batch contract differs")
    _require(abi["context"]["exact_bytes"] == 1312896 and
             abi["context"]["scratch"]["snapshot_slots"] == [1048704, 264192],
             "ABI context layout differs")
    _require([row["name"] for row in abi["imports"]] == [
        "native_ext2_dir_linear", "native_ext2_dir_snapshot",
        "native_linux_dirent_batch_v1"], "ABI provider list differs")
    _require(abi["default_runtime_integrated"] is False and
             abi["full_linux_acceptance"] == "HOLD" and
             abi["source_preparation_status"] == "PREPARED_UNEXECUTED",
             "ABI scope differs")
    return {
        "schema": SCHEMA,
        "status": "PASS_SOURCE_ONLY",
        "source": {"path": SOURCE_PATH, **_identity_bytes(actual)},
        "abi": {"path": ABI_PATH, **_identity_bytes(abi_raw)},
        "inputs": inputs,
        "derivation": derivation,
        "scope": "file bytes, exact inverse and fixed ABI only",
        "native_or_default_runtime_qualification": False,
    }


def _write_new_source(root):
    root = Path(root)
    originals, _ = _pinned_sources(root)
    expected, _ = _derive(originals)
    _read_exact(root, ABI_PATH, EXPECTED_ABI)
    target = root / SOURCE_PATH
    if target.exists():
        _require(target.read_bytes() == expected,
                 "refusing to replace an existing different source")
    else:
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as stream:
            stream.write(expected)
    return check(root)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true",
                      help="check all pinned source bytes; this is the default")
    mode.add_argument("--write", action="store_true",
                      help="write only the new HIA if absent, then check")
    args = parser.parse_args(argv)
    result = _write_new_source(args.root) if args.write else check(args.root)
    print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
