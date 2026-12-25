#!/usr/bin/env python3
"""Pure data/ABI controls for bounded captured bitmap binary ordinary adapters.

Original SOURCE20 and the typed VM remain source data. Only the adapter,
original cases and original per-bit oracle are imported. Selected existing
pure validators are copied from pinned fixture ASTs; no complete machine
runner, compiler, loader, ctypes or native call is executed.
"""
from __future__ import annotations
import ast
from collections import Counter
from copy import deepcopy
import hashlib
import json
import re
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock
import linux_bitmap_binary_native_cases as adapter
import linux_bitmap_binary_v1_cases as source_cases
import linux_bitmap_binary_v1_reference as reference

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = "tests/fixtures/linux_bitmap_binary_native_adapter/"
DOC = "docs/native-linux-bitmap-binary-native-adapter.md"
MASK = (1 << 64) - 1
OBSERVATIONS = []
GOLDEN_OBSERVATIONS = []
REFUSAL_OBSERVATIONS = []
DOMAIN_OBSERVATIONS = []
FROZEN_INPUTS = tuple(json.loads(r'''[
  {
    "path": "compatibility/hia-link-disjoint-toolchain-lock.json",
    "bytes": 4436,
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04",
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",
    "mode": 420
  },
  {
    "path": "compatibility/native-linux-bitmap-binary-v1-abi.json",
    "bytes": 8292,
    "sha256": "e8e02db1c4dce0af253f412ece18469a7147bca9c813048027ef5547d0b37d52",
    "git_blob": "0160f91b5bafa9a14abff254281e5ffd90843315",
    "mode": 420
  },
  {
    "path": "compatibility/native-linux-bitmap-binary-v1-linux-source-lock.json",
    "bytes": 16499,
    "sha256": "1f8e07cc9e0a57f37a2d15f736568752e37f9a9e28f28ea2b899d3328364b693",
    "git_blob": "98f82a176c7337ecc6d3ca3b49135cb0fe9ad57a",
    "mode": 420
  },
  {
    "path": "docs/native-linux-bitmap-binary-v1.md",
    "bytes": 10420,
    "sha256": "73ef9c999bfbedf1600b7d25209b214dc08394a3bef832bfceb1fb28bb2754eb",
    "git_blob": "9c82fb2cff5f91f81f2438b28b75fc9a65068a9f",
    "mode": 420
  },
  {
    "path": "src/linux_bitmap_binary_v1.hepta",
    "bytes": 42815,
    "sha256": "130aa0048abd2aa161d24998441feb54f35ef612a1506480789cccc5f2d8a957",
    "git_blob": "c3db34ad33b255859bdc6a0b0d041a1c9001fab8",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_binary_v1/author-parent.py.txt",
    "bytes": 50798,
    "sha256": "015421f02d8735325b870bcb955cba7c5117722f8ad8ef203949929ef1d2f1bf",
    "git_blob": "c54112699d072527c0ecd666cce18cb3e05406b6",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_binary_v1/author-whole-inverse.json",
    "bytes": 142287,
    "sha256": "e8a70b8fe95a7812708c827cf39dac7cb9adc0768206eddf0198495f15bcf182",
    "git_blob": "7085f69bd5f16583eb85f77ecf79c51d32147e8d",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_binary_v1/controls-parent.py.txt",
    "bytes": 60523,
    "sha256": "9ea57fc0411ac0162a09be2eaefcc294fafea555cee1319f2235ce5981ef6f87",
    "git_blob": "5641104b77e05583f4c5221f62319a8420e68ba9",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_binary_v1/controls-whole-inverse.json",
    "bytes": 158634,
    "sha256": "4cf28f980a47a2430cf64a3ea8f765ec61e45606430acd185a33bdf7c42b14c0",
    "git_blob": "3899c8f29275984138ba9dddbe8e3c361aeab384",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_binary_v1/literal-goldens.py.txt",
    "bytes": 32338,
    "sha256": "690c6ec39277353d877108f66a41d925d035900c0a99918f0499748a08441f3b",
    "git_blob": "6a486b42fd0c017207784e05505dd471fce1736a",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_binary_v1/typed-parent.py.txt",
    "bytes": 17807,
    "sha256": "401c2049cfe9f8e40738464b2f1e68afcf82352c73210ac9b15b32ecfdd4ccd6",
    "git_blob": "dc7baba4645a73f4ca7b1292e07851a93d247920",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_binary_v1/typed-whole-inverse.json",
    "bytes": 3772,
    "sha256": "2215513bc1d3159b29e73a06e3f8d2e5ad274c065597c89216046489df26a1b2",
    "git_blob": "bb3382a88c2d7c51cc5e7a592e070e4e1ff3cce7",
    "mode": 420
  },
  {
    "path": "tests/linux_bitmap_binary_v1_cases.py",
    "bytes": 3011,
    "sha256": "c225b975a8cb38732bee91c15f0e09044a1d431b2c5dcd1126eb79526329d315",
    "git_blob": "09a9ae0367b92c2b40b87d3f534a380193a386f8",
    "mode": 420
  },
  {
    "path": "tests/linux_bitmap_binary_v1_reference.py",
    "bytes": 3232,
    "sha256": "a840c248ecc877e8824e7dfdc202e9d9f3c32454f31de1d7fbc29d2d243f2fed",
    "git_blob": "552254532a1f8c33cda9d21915f7bed0baef0dff",
    "mode": 420
  },
  {
    "path": "tests/linux_bitmap_binary_v1_text.py",
    "bytes": 17784,
    "sha256": "e0aec5eda1237c19599bd9e5e9201ef430f143193168d8ce0f588fd1278ca025",
    "git_blob": "83c3298df4c313bfda4f940f7abff7b4bd7ce8ed",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_binary_locked/arch/x86/include/uapi/asm/bitsperlong.h",
    "bytes": 321,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_binary_locked/include/asm-generic/bitsperlong.h",
    "bytes": 1466,
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b",
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_binary_locked/include/asm-generic/int-ll64.h",
    "bytes": 863,
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a",
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_binary_locked/include/linux/align.h",
    "bytes": 139,
    "sha256": "4da2b94e368dab1745dc81e83bd29f580c6620e4f3fa19c871a77b10c31bee36",
    "git_blob": "55debf105a5d610c592e5c53a4153018ea1ae2c6",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_binary_locked/include/linux/bitmap.h",
    "bytes": 31839,
    "sha256": "394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f",
    "git_blob": "7df1573a409c3c4959d119c337672965e27d5102",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_binary_locked/include/linux/bitops.h",
    "bytes": 10494,
    "sha256": "fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209",
    "git_blob": "657eab2725ceff50516fd807458620c5ea5a1b86",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_binary_locked/include/linux/bits.h",
    "bytes": 2901,
    "sha256": "6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c",
    "git_blob": "b7509f15718e620d5508040e84c456c9ce96618f",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_binary_locked/include/linux/const.h",
    "bytes": 100,
    "sha256": "17aaf8663019f1988881952a031fa12aefa9127af9ea1d546202af632b2f0adf",
    "git_blob": "81b8aae5a8559c9fabf0665c48d8e8659db4f239",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_binary_locked/include/linux/errno.h",
    "bytes": 1481,
    "sha256": "e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6",
    "git_blob": "8b0c754bab02562b28ac7e7a539c7652764cdbb7",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_binary_locked/include/linux/string.h",
    "bytes": 19201,
    "sha256": "4dbc380b35f81d4e3992abae48fbb23b4f392fd28f633d0d96114be166d5dfd5",
    "git_blob": "5702daca4326b7ebbfcecf6a84f710fe75ef8542",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_binary_locked/include/linux/types.h",
    "bytes": 7039,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6",
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_binary_locked/include/uapi/asm-generic/bitsperlong.h",
    "bytes": 1107,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6",
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_binary_locked/include/uapi/asm-generic/errno-base.h",
    "bytes": 1612,
    "sha256": "2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c",
    "git_blob": "9653140bff92dd2ee5a261a66dfe6c5687c3e956",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_binary_locked/include/uapi/asm-generic/errno.h",
    "bytes": 5826,
    "sha256": "66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be",
    "git_blob": "bd78e69e0a43f190dffb9870e9cc68d5391f2b8d",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_binary_locked/include/uapi/asm-generic/int-ll64.h",
    "bytes": 879,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc",
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_binary_locked/include/uapi/asm-generic/types.h",
    "bytes": 248,
    "sha256": "e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35",
    "git_blob": "7ad4dd01b8bf06ea32de159e04ab96bf2396dec0",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_binary_locked/include/uapi/linux/const.h",
    "bytes": 2185,
    "sha256": "806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855",
    "git_blob": "565f309b9df8b158b8c5f91ccec25b55e957480d",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_binary_locked/include/uapi/linux/errno.h",
    "bytes": 23,
    "sha256": "a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261",
    "git_blob": "70f2bd34e3354bc551ae6d0481f752c642ad6a40",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_binary_locked/include/uapi/linux/types.h",
    "bytes": 2035,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd",
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_binary_locked/include/vdso/align.h",
    "bytes": 551,
    "sha256": "8e7ce9486c193d4a46395d4f14d56c01a0f9e06e95fd4d5bdd9b35a236d98ff8",
    "git_blob": "02dd8626b5c5aa59d2ee0b15799b6e9adb343f65",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_binary_locked/include/vdso/const.h",
    "bytes": 196,
    "sha256": "063bec23979bceeb3207d1778776bd86eb44d0f5dd6e30b2b4c39cedc2e32490",
    "git_blob": "94b385ad438d3c0e1f120c89a9147cdbac1166b3",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_binary_locked/lib/bitmap.c",
    "bytes": 27989,
    "sha256": "6d4ec405b29e5392f5bbbc5d2314f2dd4e9a68c7aede1d0cbd6e1ed60882fa56",
    "git_blob": "ed685127a1073b175f8a15352b59749b790dd8d4",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_binary_locked/lib/string.c",
    "bytes": 18566,
    "sha256": "708fd782a7c09e0b04b2eafa87007004ffb81283e0ac37941f59738a9288f497",
    "git_blob": "a3778d5aab4afd2a1f1449ef8984ee6e33d8d56c",
    "mode": 420
  },
  {
    "path": "tests/test_linux_bitmap_binary_v1.py",
    "bytes": 92745,
    "sha256": "9ea52a058326274c4d437530f6f62261ec887b326b52c8b2ab8bb6771ab259c7",
    "git_blob": "52d9ab96433c2fafaf37dc46307504196fa74e3f",
    "mode": 420
  },
  {
    "path": "tools/author_linux_bitmap_binary_v1.py",
    "bytes": 85014,
    "sha256": "5541a34ed9ab4cdd4b982cc811913aa1f9de3eadf07e1c2b9bc28d229e88e538",
    "git_blob": "9a953426202de5dd42d70bc81c23d2c70e5470f2",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_binary_native_adapter/linux_find_bit_native_cases.py.txt",
    "bytes": 13440,
    "sha256": "f4f7d03229d10e45082518ae52ce41123072e95897f7ba40088c09890e06edc4",
    "git_blob": "25c289a2e7af55ee2b9a8b0a1164d51937b6a181",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_binary_native_adapter/test_linux_find_bit_native_cases.py.txt",
    "bytes": 70961,
    "sha256": "b0527f452446eead7bcaf5ba51b0a48310fd53a98dc03b4fe65a2e8b2edf1f63",
    "git_blob": "902ba6b7a3c13461bd558801c8e5b4c78c3e951a",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_binary_native_adapter/linux_time64_native.shared27.py.txt",
    "bytes": 56783,
    "sha256": "bb1718c3fcfc35f97ce7df17b026deb9c5b04e38581cd811342b583f7331e42c",
    "git_blob": "435acc7f033cf04a27fc9eb84ff0b14dd9310d4c",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_binary_native_adapter/linux_time64_native_static.py.txt",
    "bytes": 31673,
    "sha256": "a06dee6b3b442c1d397d1dbb2897a961c08568b97fc97eb07c450d89127ceb07",
    "git_blob": "8ee2dcae191015a71a8301a4559e853da09a16a6",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_binary_native_adapter/linux_time64_native.private.py.txt",
    "bytes": 57145,
    "sha256": "01d771949c903c2a6f017f3e03f21351eac3062214cccce1e3ebb77ba3afd46e",
    "git_blob": "e5d68415480a336f9936178e7dac34be9b1f9ff7",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_binary_native_adapter/adapter-whole-inverse.json",
    "bytes": 27816,
    "sha256": "8abf57b8f622dce031b446ff9d8cde4e7cea60d400fc19844611551055643563",
    "git_blob": "4af2cd79ce768ab0e8a6629ec6f2c6329c1d3ae3",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_binary_native_adapter/private-runner-proposal.json",
    "bytes": 4179,
    "sha256": "1def4724bae203f045af61c2eb6723ad564da78397fb9767f0dc31255ac50b84",
    "git_blob": "3d64cc3a82d3d56bed13197abdbfd8fe0e255217",
    "mode": 420
  },
  {
    "path": "docs/native-linux-bitmap-binary-native-adapter.md",
    "bytes": 5009,
    "sha256": "839ab07c55c1ef5f1ba941643ad3d466a8d4b7efcc17e7aeb031e130fbd12c0a",
    "git_blob": "84a446359fe92f5e0525ff2a5ae26e308c006bb0",
    "mode": 420
  }
]'''))
ALL_INPUT_PATHS = tuple(sorted([pin["path"] for pin in FROZEN_INPUTS] + [
    "tests/linux_bitmap_binary_native_cases.py",
    "tests/test_linux_bitmap_binary_native_cases.py",
    FIXTURES + "controls-whole-inverse.json",
]))


def git_blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob_sha": git_blob(raw)}


def read_frozen(pin):
    relative = Path(pin["path"])
    assert not relative.is_absolute() and ".." not in relative.parts
    path = ROOT / relative
    assert path.resolve(strict=True) == path
    before = path.lstat()
    assert stat.S_ISREG(before.st_mode) and before.st_nlink == 1
    raw = path.read_bytes()
    after = path.lstat()
    for field in ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns"):
        assert getattr(before, field) == getattr(after, field)
    assert len(raw) == pin["bytes"] == before.st_size
    assert hashlib.sha256(raw).hexdigest() == pin["sha256"]
    assert git_blob(raw) == pin["git_blob"]
    assert stat.S_IMODE(before.st_mode) == pin["mode"]
    return raw


def assignment(text, name):
    found = [node.value for node in ast.parse(text).body
             if isinstance(node, ast.Assign) and any(
                 isinstance(target, ast.Name) and target.id == name
                 for target in node.targets)]
    assert len(found) == 1
    return found[0]


def literal(text, name):
    return ast.literal_eval(assignment(text, name))


def json_literal(text, name):
    node = assignment(text, name)
    assert isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
    assert isinstance(node.func.value, ast.Name) and node.func.value.id == "json"
    assert node.func.attr == "loads" and len(node.args) == 1 and not node.keywords
    return json.loads(ast.literal_eval(node.args[0]))


def functions(text):
    return {node.name: ast.get_source_segment(text, node)
            for node in ast.parse(text).body
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}


def apply_edits(text, edits, reverse=False):
    for edit in reversed(edits) if reverse else edits:
        offset = edit["position"]
        before, after = (edit["new"], edit["old"]) if reverse else (
            edit["old"], edit["new"])
        assert type(offset) is int and 0 <= offset <= len(text)
        assert text[offset:offset + len(before)] == before
        text = text[:offset] + after + text[offset + len(before):]
    return text


def typed_value(value):
    if type(value) is dict:
        return ("dict", tuple((key, typed_value(item))
                              for key, item in sorted(value.items())))
    if type(value) in (list, tuple):
        return (type(value).__name__, tuple(map(typed_value, value)))
    return (type(value).__name__, value)


def guard(index, side, length):
    return bytes((101 + index * 19 + side * 73 + offset * 31) & 255
                 for offset in range(length))


def row(entry, pair, nbits, right, output=b"\xcd" * 11, label="independent"):
    return {"id": label, "entry": entry, "output_index": 3,
            "args": adapter.clone_args((pair, nbits, right, output))}


def synthetic_observation(case, alignment):
    assert type(alignment) is int and alignment in range(8)
    args = adapter.clone_args(case["args"])
    status, expected = adapter.expected(case)
    roots = []
    for index in (0, 3):
        prefix, suffix = guard(index, 0, 32 + alignment), guard(index, 1, 32)
        before, after = bytes(args[index]), bytes(expected[index])
        roots.append({"index": index, "view_offset": 32 + alignment,
                      "length": len(before),
                      "before_hex": (prefix + before + suffix).hex(),
                      "after_hex": (prefix + after + suffix).hex()})
    return {"kind": "synthetic-adapter-data", "id": case["id"],
            "entry": case["entry"], "offset": alignment,
            "raw_nbits": args[1], "raw_right_offset": args[2],
            "captured_hex": args[0].hex(), "output_index": 3,
            "result": status, "roots": roots, "machine_calls": 0}


def check_synthetic(case, observation):
    """Check both full roots and exact JSON types, including equality aliases."""
    assert type(observation) is dict
    assert set(observation) == {"kind", "id", "entry", "offset", "raw_nbits",
                                "raw_right_offset", "captured_hex", "output_index",
                                "result", "roots", "machine_calls"}
    args = adapter.clone_args(case["args"])
    assert type(observation["kind"]) is str and observation["kind"] == "synthetic-adapter-data"
    assert type(observation["id"]) is str and observation["id"] == case["id"]
    assert type(observation["entry"]) is str and observation["entry"] == case["entry"]
    assert type(observation["offset"]) is int and observation["offset"] in range(8)
    alignment = observation["offset"]
    for field, index in (("raw_nbits", 1), ("raw_right_offset", 2)):
        assert type(observation[field]) is int and 0 <= observation[field] <= MASK
        assert observation[field] == args[index]
    assert type(observation["captured_hex"]) is str
    assert observation["captured_hex"] == args[0].hex()
    assert type(observation["output_index"]) is int and observation["output_index"] == 3
    assert type(observation["machine_calls"]) is int and observation["machine_calls"] == 0
    answer = reference.expected(case["entry"], args[0], args[1], args[2], bytes(args[3]))
    assert type(observation["result"]) is int and observation["result"] == answer["return"]
    assert 0 <= observation["result"] <= MASK
    roots = observation["roots"]
    assert type(roots) is list and len(roots) == 2
    for expected_index, root in zip((0, 3), roots):
        assert type(root) is dict and set(root) == {
            "index", "view_offset", "length", "before_hex", "after_hex"}
        assert type(root["index"]) is int and root["index"] == expected_index
        assert type(root["view_offset"]) is int and root["view_offset"] == 32 + alignment
        before = bytes(args[expected_index])
        after = before if expected_index == 0 else answer["output"]
        assert type(root["length"]) is int and root["length"] == len(before)
        prefix, suffix = guard(expected_index, 0, 32 + alignment), guard(expected_index, 1, 32)
        assert type(root["before_hex"]) is str and type(root["after_hex"]) is str
        assert root["before_hex"] == (prefix + before + suffix).hex()
        assert root["after_hex"] == (prefix + after + suffix).hex()
    return answer["return"]


def pure_subset(text, names, namespace):
    """Compile only exact named top-level pure functions from pinned source data."""
    tree = ast.parse(text)
    selected = [node for node in tree.body
                if isinstance(node, ast.FunctionDef) and node.name in names]
    assert {node.name for node in selected} == set(names) and len(selected) == len(names)
    assert all(not node.decorator_list for node in selected)
    module = ast.Module(body=selected, type_ignores=[])
    exec(compile(module, __file__, "exec"), namespace)
    return namespace


def native_observation(case, alignment):
    """Produce synthetic integer address tokens; no allocation or pointer exists."""
    answer = reference.expected(case["entry"], case["args"][0], case["args"][1],
                                case["args"][2], bytes(case["args"][3]))
    roots = []
    for index in (0, 3):
        before = bytes(case["args"][index])
        after = before if index == 0 else answer["output"]
        prefix, suffix = guard(index, 0, 32 + alignment), guard(index, 1, 32)
        allocation = 0x400000 + index * 0x40000
        roots.append({"index": index, "allocation_address": allocation,
                      "address": allocation + len(prefix),
                      "before_hex": (prefix + before + suffix).hex(),
                      "after_hex": (prefix + after + suffix).hex()})
    return {"id": case["id"], "entry": case["entry"], "alignment": alignment,
            "result": answer["return"],
            "arguments": [{"hex": bytes(value).hex()} if index in (0, 3)
                          else {"word": value} for index, value in enumerate(case["args"])],
            "roots": roots}


def changed_at(original, path, value):
    changed = deepcopy(original)
    target = changed
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    return changed


def native_mutations(baseline):
    mutations = []
    mutations.append(("observation-list", []))
    mutations.append(("observation-null", None))
    mutations.append(("observation-extra", {**baseline, "extra": 0}))
    mutations.append(("observation-missing-roots", {key: value for key, value in baseline.items() if key != "roots"}))
    mutations.append(("id-int", changed_at(baseline, ("id",), 0)))
    mutations.append(("entry-int", changed_at(baseline, ("entry",), 0)))
    mutations.append(("id-value", changed_at(baseline, ("id",), "corrupt")))
    mutations.append(("entry-value", changed_at(baseline, ("entry",), "wrong_export")))
    mutations.append(("alignment-bool", changed_at(baseline, ("alignment",), False)))
    mutations.append(("alignment-float", changed_at(baseline, ("alignment",), float(baseline["alignment"]))))
    mutations.append(("alignment-negative", changed_at(baseline, ("alignment",), -1)))
    mutations.append(("alignment-range", changed_at(baseline, ("alignment",), 8)))
    mutations.append(("result-bool-zero", changed_at(baseline, ("result",), False)))
    mutations.append(("result-float", changed_at(baseline, ("result",), float(baseline["result"]))))
    mutations.append(("result-negative", changed_at(baseline, ("result",), -1)))
    mutations.append(("result-wide", changed_at(baseline, ("result",), 1 << 64)))
    mutations.append(("arguments-object", changed_at(baseline, ("arguments",), {})))
    mutations.append(("arguments-null", changed_at(baseline, ("arguments",), None)))
    mutations.append(("arguments-short", changed_at(baseline, ("arguments",), baseline["arguments"][:-1])))
    mutations.append(("arguments-long", changed_at(baseline, ("arguments",), baseline["arguments"] + [{}])))
    mutations.append(("word-1-bool", changed_at(baseline, ("arguments", 1, "word"), bool(baseline["arguments"][1]["word"]))))
    mutations.append(("word-1-float", changed_at(baseline, ("arguments", 1, "word"), float(baseline["arguments"][1]["word"]))))
    mutations.append(("word-1-negative", changed_at(baseline, ("arguments", 1, "word"), -1)))
    mutations.append(("word-1-wide", changed_at(baseline, ("arguments", 1, "word"), 1 << 64)))
    mutations.append(("word-1-extra", changed_at(baseline, ("arguments", 1), {**baseline["arguments"][1], "hex": ""})))
    mutations.append(("word-1-wrong-kind", changed_at(baseline, ("arguments", 1), {"hex": "00"})))
    mutations.append(("word-2-bool", changed_at(baseline, ("arguments", 2, "word"), bool(baseline["arguments"][2]["word"]))))
    mutations.append(("word-2-float", changed_at(baseline, ("arguments", 2, "word"), float(baseline["arguments"][2]["word"]))))
    mutations.append(("word-2-negative", changed_at(baseline, ("arguments", 2, "word"), -1)))
    mutations.append(("word-2-wide", changed_at(baseline, ("arguments", 2, "word"), 1 << 64)))
    mutations.append(("word-2-extra", changed_at(baseline, ("arguments", 2), {**baseline["arguments"][2], "hex": ""})))
    mutations.append(("word-2-wrong-kind", changed_at(baseline, ("arguments", 2), {"hex": "00"})))
    mutations.append(("view-0-int", changed_at(baseline, ("arguments", 0, "hex"), 0)))
    mutations.append(("view-0-uppercase", changed_at(baseline, ("arguments", 0, "hex"), baseline["arguments"][0]["hex"].upper())))
    mutations.append(("view-0-short", changed_at(baseline, ("arguments", 0, "hex"), baseline["arguments"][0]["hex"][:-2])))
    mutations.append(("view-0-long", changed_at(baseline, ("arguments", 0, "hex"), baseline["arguments"][0]["hex"] + "00")))
    mutations.append(("view-0-wrong-kind", changed_at(baseline, ("arguments", 0), {"word": 0})))
    mutations.append(("view-3-int", changed_at(baseline, ("arguments", 3, "hex"), 0)))
    mutations.append(("view-3-uppercase", changed_at(baseline, ("arguments", 3, "hex"), baseline["arguments"][3]["hex"].upper())))
    mutations.append(("view-3-short", changed_at(baseline, ("arguments", 3, "hex"), baseline["arguments"][3]["hex"][:-2])))
    mutations.append(("view-3-long", changed_at(baseline, ("arguments", 3, "hex"), baseline["arguments"][3]["hex"] + "00")))
    mutations.append(("view-3-wrong-kind", changed_at(baseline, ("arguments", 3), {"word": 0})))
    mutations.append(("roots-object", changed_at(baseline, ("roots",), {})))
    mutations.append(("roots-string", changed_at(baseline, ("roots",), "")))
    mutations.append(("roots-null", changed_at(baseline, ("roots",), None)))
    mutations.append(("roots-empty", changed_at(baseline, ("roots",), [])))
    mutations.append(("roots-reverse", changed_at(baseline, ("roots",), list(reversed(baseline["roots"])))))
    mutations.append(("roots-duplicate", changed_at(baseline, ("roots",), [baseline["roots"][0], baseline["roots"][0]])))
    mutations.append(("root-0-object-list", changed_at(baseline, ("roots", 0), [])))
    mutations.append(("root-0-extra", changed_at(baseline, ("roots", 0), {**baseline["roots"][0], "extra": 0})))
    mutations.append(("root-0-index-bool", changed_at(baseline, ("roots", 0, "index"), bool(baseline["roots"][0]["index"]))))
    mutations.append(("root-0-index-float", changed_at(baseline, ("roots", 0, "index"), float(baseline["roots"][0]["index"]))))
    mutations.append(("root-0-index-negative", changed_at(baseline, ("roots", 0, "index"), -1)))
    mutations.append(("root-0-allocation_address-bool", changed_at(baseline, ("roots", 0, "allocation_address"), False)))
    mutations.append(("root-0-allocation_address-float", changed_at(baseline, ("roots", 0, "allocation_address"), float(baseline["roots"][0]["allocation_address"]))))
    mutations.append(("root-0-allocation_address-zero", changed_at(baseline, ("roots", 0, "allocation_address"), 0)))
    mutations.append(("root-0-address-bool", changed_at(baseline, ("roots", 0, "address"), False)))
    mutations.append(("root-0-address-float", changed_at(baseline, ("roots", 0, "address"), float(baseline["roots"][0]["address"]))))
    mutations.append(("root-0-address-offset", changed_at(baseline, ("roots", 0, "address"), baseline["roots"][0]["address"] + 1)))
    mutations.append(("root-0-before_hex-int", changed_at(baseline, ("roots", 0, "before_hex"), 0)))
    mutations.append(("root-0-after_hex-int", changed_at(baseline, ("roots", 0, "after_hex"), 0)))
    mutations.append(("root-0-before_hex-uppercase", changed_at(baseline, ("roots", 0, "before_hex"), baseline["roots"][0]["before_hex"].upper())))
    mutations.append(("root-0-after_hex-uppercase", changed_at(baseline, ("roots", 0, "after_hex"), baseline["roots"][0]["after_hex"].upper())))
    mutations.append(("root-0-before_hex-short", changed_at(baseline, ("roots", 0, "before_hex"), baseline["roots"][0]["before_hex"][:-2])))
    mutations.append(("root-0-after_hex-long", changed_at(baseline, ("roots", 0, "after_hex"), baseline["roots"][0]["after_hex"] + "00")))
    mutations.append(("root-1-object-list", changed_at(baseline, ("roots", 1), [])))
    mutations.append(("root-1-extra", changed_at(baseline, ("roots", 1), {**baseline["roots"][1], "extra": 0})))
    mutations.append(("root-1-index-bool", changed_at(baseline, ("roots", 1, "index"), bool(baseline["roots"][1]["index"]))))
    mutations.append(("root-1-index-float", changed_at(baseline, ("roots", 1, "index"), float(baseline["roots"][1]["index"]))))
    mutations.append(("root-1-index-negative", changed_at(baseline, ("roots", 1, "index"), -1)))
    mutations.append(("root-1-allocation_address-bool", changed_at(baseline, ("roots", 1, "allocation_address"), False)))
    mutations.append(("root-1-allocation_address-float", changed_at(baseline, ("roots", 1, "allocation_address"), float(baseline["roots"][1]["allocation_address"]))))
    mutations.append(("root-1-allocation_address-zero", changed_at(baseline, ("roots", 1, "allocation_address"), 0)))
    mutations.append(("root-1-address-bool", changed_at(baseline, ("roots", 1, "address"), False)))
    mutations.append(("root-1-address-float", changed_at(baseline, ("roots", 1, "address"), float(baseline["roots"][1]["address"]))))
    mutations.append(("root-1-address-offset", changed_at(baseline, ("roots", 1, "address"), baseline["roots"][1]["address"] + 1)))
    mutations.append(("root-1-before_hex-int", changed_at(baseline, ("roots", 1, "before_hex"), 0)))
    mutations.append(("root-1-after_hex-int", changed_at(baseline, ("roots", 1, "after_hex"), 0)))
    mutations.append(("root-1-before_hex-uppercase", changed_at(baseline, ("roots", 1, "before_hex"), baseline["roots"][1]["before_hex"].upper())))
    mutations.append(("root-1-after_hex-uppercase", changed_at(baseline, ("roots", 1, "after_hex"), baseline["roots"][1]["after_hex"].upper())))
    mutations.append(("root-1-before_hex-short", changed_at(baseline, ("roots", 1, "before_hex"), baseline["roots"][1]["before_hex"][:-2])))
    mutations.append(("root-1-after_hex-long", changed_at(baseline, ("roots", 1, "after_hex"), baseline["roots"][1]["after_hex"] + "00")))
    overlap = deepcopy(baseline)
    overlap["roots"][1]["allocation_address"] = overlap["roots"][0]["allocation_address"]
    overlap["roots"][1]["address"] = overlap["roots"][0]["address"]
    mutations.append(("overlapping-whole-allocations", overlap))
    overflow = deepcopy(baseline)
    overflow["roots"][1]["allocation_address"] = MASK - 39
    overflow["roots"][1]["address"] = MASK
    mutations.append(("allocation-span-overflows-u64", overflow))
    assert len(mutations) == 84
    return mutations


def synthetic_mutations(baseline):
    mutations = []
    mutations.append(("record-list", []))
    mutations.append(("record-extra", {**baseline, "extra": 0}))
    mutations.append(("kind-int", changed_at(baseline, ("kind",), 0)))
    mutations.append(("id-value", changed_at(baseline, ("id",), "corrupt")))
    mutations.append(("entry-value", changed_at(baseline, ("entry",), "wrong_export")))
    mutations.append(("offset-bool", changed_at(baseline, ("offset",), True)))
    mutations.append(("offset-float", changed_at(baseline, ("offset",), float(baseline["offset"]))))
    mutations.append(("offset-value", changed_at(baseline, ("offset",), 0)))
    mutations.append(("capture-int", changed_at(baseline, ("captured_hex",), 0)))
    mutations.append(("capture-short", changed_at(baseline, ("captured_hex",), baseline["captured_hex"][:-2])))
    mutations.append(("output-bool", changed_at(baseline, ("output_index",), False)))
    mutations.append(("output-float", changed_at(baseline, ("output_index",), 3.0)))
    mutations.append(("output-value", changed_at(baseline, ("output_index",), 2)))
    mutations.append(("result-bool", changed_at(baseline, ("result",), False)))
    mutations.append(("result-float", changed_at(baseline, ("result",), 0.0)))
    mutations.append(("result-negative", changed_at(baseline, ("result",), -22)))
    mutations.append(("result-wide", changed_at(baseline, ("result",), 1 << 64)))
    mutations.append(("calls-bool", changed_at(baseline, ("machine_calls",), False)))
    mutations.append(("calls-float", changed_at(baseline, ("machine_calls",), 0.0)))
    mutations.append(("calls-nonzero", changed_at(baseline, ("machine_calls",), 1)))
    mutations.append(("roots-object", changed_at(baseline, ("roots",), {})))
    mutations.append(("roots-string", changed_at(baseline, ("roots",), "")))
    mutations.append(("roots-short", changed_at(baseline, ("roots",), baseline["roots"][:-1])))
    mutations.append(("roots-reverse", changed_at(baseline, ("roots",), list(reversed(baseline["roots"])))))
    mutations.append(("raw_nbits-bool", changed_at(baseline, ("raw_nbits",), True)))
    mutations.append(("raw_nbits-float", changed_at(baseline, ("raw_nbits",), float(baseline["raw_nbits"]))))
    mutations.append(("raw_nbits-masked", changed_at(baseline, ("raw_nbits",), baseline["raw_nbits"] & 0xFFFFFFFF)))
    mutations.append(("raw_nbits-negative", changed_at(baseline, ("raw_nbits",), -1)))
    mutations.append(("raw_nbits-wide", changed_at(baseline, ("raw_nbits",), 1 << 64)))
    mutations.append(("raw_right_offset-bool", changed_at(baseline, ("raw_right_offset",), True)))
    mutations.append(("raw_right_offset-float", changed_at(baseline, ("raw_right_offset",), float(baseline["raw_right_offset"]))))
    mutations.append(("raw_right_offset-masked", changed_at(baseline, ("raw_right_offset",), baseline["raw_right_offset"] & 0xFFFFFFFF)))
    mutations.append(("raw_right_offset-negative", changed_at(baseline, ("raw_right_offset",), -1)))
    mutations.append(("raw_right_offset-wide", changed_at(baseline, ("raw_right_offset",), 1 << 64)))
    mutations.append(("root-0-object-list", changed_at(baseline, ("roots", 0), [])))
    mutations.append(("root-0-extra", changed_at(baseline, ("roots", 0), {**baseline["roots"][0], "extra": 0})))
    mutations.append(("root-0-index-bool", changed_at(baseline, ("roots", 0, "index"), bool(baseline["roots"][0]["index"]))))
    mutations.append(("root-0-index-float", changed_at(baseline, ("roots", 0, "index"), float(baseline["roots"][0]["index"]))))
    mutations.append(("root-0-index-wrong", changed_at(baseline, ("roots", 0, "index"), -1)))
    mutations.append(("root-0-view_offset-bool", changed_at(baseline, ("roots", 0, "view_offset"), True)))
    mutations.append(("root-0-view_offset-float", changed_at(baseline, ("roots", 0, "view_offset"), float(baseline["roots"][0]["view_offset"]))))
    mutations.append(("root-0-view_offset-wrong", changed_at(baseline, ("roots", 0, "view_offset"), 38)))
    mutations.append(("root-0-length-bool", changed_at(baseline, ("roots", 0, "length"), True)))
    mutations.append(("root-0-length-float", changed_at(baseline, ("roots", 0, "length"), float(baseline["roots"][0]["length"]))))
    mutations.append(("root-0-length-wrong", changed_at(baseline, ("roots", 0, "length"), -1)))
    mutations.append(("root-0-before_hex-int", changed_at(baseline, ("roots", 0, "before_hex"), 0)))
    mutations.append(("root-0-after_hex-int", changed_at(baseline, ("roots", 0, "after_hex"), 0)))
    mutations.append(("root-0-before_hex-short", changed_at(baseline, ("roots", 0, "before_hex"), baseline["roots"][0]["before_hex"][:-2])))
    mutations.append(("root-0-after_hex-long", changed_at(baseline, ("roots", 0, "after_hex"), baseline["roots"][0]["after_hex"] + "00")))
    mutations.append(("root-1-object-list", changed_at(baseline, ("roots", 1), [])))
    mutations.append(("root-1-extra", changed_at(baseline, ("roots", 1), {**baseline["roots"][1], "extra": 0})))
    mutations.append(("root-1-index-bool", changed_at(baseline, ("roots", 1, "index"), bool(baseline["roots"][1]["index"]))))
    mutations.append(("root-1-index-float", changed_at(baseline, ("roots", 1, "index"), float(baseline["roots"][1]["index"]))))
    mutations.append(("root-1-index-wrong", changed_at(baseline, ("roots", 1, "index"), -1)))
    mutations.append(("root-1-view_offset-bool", changed_at(baseline, ("roots", 1, "view_offset"), True)))
    mutations.append(("root-1-view_offset-float", changed_at(baseline, ("roots", 1, "view_offset"), float(baseline["roots"][1]["view_offset"]))))
    mutations.append(("root-1-view_offset-wrong", changed_at(baseline, ("roots", 1, "view_offset"), 38)))
    mutations.append(("root-1-length-bool", changed_at(baseline, ("roots", 1, "length"), True)))
    mutations.append(("root-1-length-float", changed_at(baseline, ("roots", 1, "length"), float(baseline["roots"][1]["length"]))))
    mutations.append(("root-1-length-wrong", changed_at(baseline, ("roots", 1, "length"), -1)))
    mutations.append(("root-1-before_hex-int", changed_at(baseline, ("roots", 1, "before_hex"), 0)))
    mutations.append(("root-1-after_hex-int", changed_at(baseline, ("roots", 1, "after_hex"), 0)))
    mutations.append(("root-1-before_hex-short", changed_at(baseline, ("roots", 1, "before_hex"), baseline["roots"][1]["before_hex"][:-2])))
    mutations.append(("root-1-after_hex-long", changed_at(baseline, ("roots", 1, "after_hex"), baseline["roots"][1]["after_hex"] + "00")))
    for index in (0, 1):
        for field, offset in (("before_hex", 0), ("after_hex", 39), ("after_hex", -1)):
            changed = deepcopy(baseline)
            complete = bytearray.fromhex(changed["roots"][index][field])
            complete[offset] ^= 1
            changed["roots"][index][field] = complete.hex()
            mutations.append((f"root-{index}-{field}-byte-{offset}", changed))
    assert len(mutations) == 70
    return mutations


class AdapterControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = {pin["path"]: read_frozen(pin) for pin in FROZEN_INPUTS}
        # Original SOURCE20 remains data; only cases, oracle and adapter are imported.
        cls.original = tuple(source_cases.selected_cases())
        cls.cases = adapter.selected_cases()
        cls.abi = json.loads(cls.raw["compatibility/native-linux-bitmap-binary-v1-abi.json"])
        cls.lock = json.loads(cls.raw["compatibility/native-linux-bitmap-binary-v1-linux-source-lock.json"])
        cls.author = cls.raw["tools/author_linux_bitmap_binary_v1.py"].decode()
        cls.adapter_source = Path(adapter.__file__).read_text()
        cls.private_source = cls.raw[FIXTURES + "linux_time64_native.private.py.txt"].decode()
        cls.native = pure_subset(cls.private_source, {
            "guard", "encoded_arguments", "validate_observation", "validate_cases",
            "campaign_alignments", "expected_records"},
            {"__builtins__": __builtins__, "GUARD": 32, "ALIGNMENTS": (0, 1)})
        cls.static = pure_subset(cls.raw[FIXTURES + "linux_time64_native_static.py.txt"].decode(),
                                 {"expected_records", "composition"},
                                 {"__builtins__": __builtins__, "re": re})
        cls.subject = {"name": "bitmap_binary", "cases": adapter, "exports": cls.abi["exports"]}

    def fixture(self, name):
        return self.raw[FIXTURES + name].decode()

    def test_01_whole_sources_and_exact_six_word_abi(self):
        self.assertEqual(len(FROZEN_INPUTS), 48)
        self.assertEqual(len(set(ALL_INPUT_PATHS)), 51)
        for pin in FROZEN_INPUTS:
            self.assertEqual(read_frozen(pin), self.raw[pin["path"]])
        abi = self.abi
        self.assertEqual((abi["export_count"], abi["import_count"], abi["imports"]), (8, 0, []))
        self.assertEqual(abi["source_counts"], {"functions": 8, "blocks": 120, "instructions": 612})
        self.assertEqual(tuple(item["name"] for item in abi["exports"]), adapter.EXPORTS)
        for entry in abi["exports"]:
            self.assertEqual(entry["parameter_codes"], [6, 1, 1, 7])
            self.assertEqual((entry["scalar_register_words"], entry["result_code"],
                              entry["effect_mask"], entry["metadata_contract"]), (6, 1, 14, 1))
            width, operation = reference.ENTRIES[entry["name"]]
            self.assertEqual((entry["unsigned_long_bits"], entry["operation"]), (width, operation))
            self.assertEqual((entry["unsigned_int_bits"], entry["output_argument_index"]), (32, 3))
        self.assertEqual(abi["expected_metadata_bytes"], 2592)
        self.assertIs(abi["output"]["dynamic_bytes"], True)
        self.assertIs(abi["output"]["suffix_and_guards_unchanged"], True)
        self.assertEqual(abi["output"]["failure_return_u64"], {"invalid": str(reference.EINVAL)})
        self.assertIs(abi["failure_preserves_entire_input_and_output_roots"], True)
        self.assertEqual((abi["input"]["pair_max_bytes"], abi["input"]["logical_bitmap_max_bytes"],
                          abi["input"]["max_nbits"]), (8192, 4096, 32768))
        self.assertIs(abi["input"]["output_root_must_be_independent"], True)
        self.assertIs(abi["input"]["right_source_slices_may_overlap_left"], True)
        self.assertEqual(abi["source_identity"], {
            "bytes": len(self.raw[abi["source"]]),
            "sha256": hashlib.sha256(self.raw[abi["source"]]).hexdigest(),
            "git_blob": git_blob(self.raw[abi["source"]])})
        self.assertEqual((abi["source_interpreter_bounds"]["instruction_fuel"],
                          abi["source_interpreter_bounds"]["block_fuel"]), (65536, 8192))
        original = ast.parse(self.raw["tests/test_linux_bitmap_binary_v1.py"])
        self.assertEqual(sum(isinstance(node, ast.FunctionDef) and node.name.startswith("test_")
                             for node in ast.walk(original)), 20)
        plan = self.static["composition"](abi)
        self.assertEqual((plan["records"], plan["metadata_bytes"], plan["objects"]), (8, 2592, 1))
        self.assertEqual(self.native["expected_records"](self.subject), [
            [name, 2, [6, 1, 1, 7], 1, 14, 6, 0, 1] for name in adapter.EXPORTS])
        for code in (False, 0, 5, 8):
            bad = deepcopy(abi)
            bad["exports"][0]["parameter_codes"][0] = code
            with self.assertRaises(AssertionError):
                self.static["composition"](bad)
        bad = deepcopy(abi)
        bad["exports"][0]["scalar_register_words"] = 7
        with self.assertRaises(AssertionError):
            self.static["composition"](bad)

    def test_02_all_original_fields_full_words_and_order(self):
        self.assertEqual(len(self.original), 4640)
        self.assertEqual(len(self.cases), len(self.original))
        self.assertEqual(len({case["id"] for case in self.cases}), 4640)
        for original, case in zip(self.original, self.cases):
            self.assertEqual(set(original), {"label", "entry", "arguments"})
            self.assertEqual({key: case[key] for key in original}, original)
            self.assertEqual(case["id"], original["label"])
            self.assertEqual(case["entry"], original["entry"])
            self.assertEqual(case["origin"], "original-bitmap-binary-source-corpus")
            self.assertIs(type(case["output_index"]), int)
            self.assertEqual(case["output_index"], 3)
            self.assertEqual(case["args"], original["arguments"])
            self.assertIs(type(case["args"][0]), bytes)
            self.assertIs(type(case["args"][1]), int)
            self.assertIs(type(case["args"][2]), int)
            self.assertIs(type(case["args"][3]), bytearray)
            self.assertIsNot(case["arguments"][3], case["args"][3])
            self.assertIsNot(original["arguments"][3], case["args"][3])
        self.assertEqual(Counter(case["entry"] for case in self.cases),
                         {name: 580 for name in adapter.EXPORTS})
        for word_index in (1, 2):
            self.assertTrue(any(case["args"][word_index] > (1 << 32) for case in self.cases))
        for length in (0, 8192, 8193):
            self.assertTrue(any(len(case["args"][0]) == length for case in self.cases))
        for length in (0, 4096, 4097):
            self.assertTrue(any(len(case["args"][3]) == length for case in self.cases))

    def test_03_original_oracle_full_result_and_independent_ownership(self):
        for original, case in zip(self.original, self.cases):
            before = deepcopy(case)
            args = original["arguments"]
            expected = reference.expected(original["entry"], args[0], args[1], args[2], bytes(args[3]))
            got, roots = adapter.expected(case)
            self.assertIs(type(got), int)
            self.assertEqual(got, expected["return"])
            self.assertEqual(roots, (args[0], args[1], args[2], bytearray(expected["output"])))
            self.assertIsNot(roots[3], case["args"][3])
            self.assertEqual(case, before)
            if got == reference.EINVAL:
                self.assertEqual(bytes(roots[3]), bytes(args[3]))

    def test_04_full_eight_offset_synthetic_matrix(self):
        self.assertEqual(adapter.PLANNED_ALIGNMENTS, tuple(range(8)))
        self.assertEqual(OBSERVATIONS, [])
        statuses, exports = Counter(), Counter()
        for case in self.cases:
            for alignment in adapter.PLANNED_ALIGNMENTS:
                observation = synthetic_observation(case, alignment)
                statuses[check_synthetic(case, observation)] += 1
                exports[case["entry"]] += 1
                OBSERVATIONS.append(observation)
        self.assertEqual(len(OBSERVATIONS), 37120)
        self.assertEqual(sum(statuses.values()), 37120)
        self.assertEqual(set(statuses), {0, 1, reference.EINVAL})
        self.assertEqual(exports, {entry: 4640 for entry in adapter.EXPORTS})
        self.assertEqual({item["offset"] for item in OBSERVATIONS}, set(range(8)))
        self.assertTrue(all(item["machine_calls"] == 0 for item in OBSERVATIONS))

    def test_05_all_original_nine_field_literals(self):
        source = self.raw["tests/fixtures/linux_bitmap_binary_v1/literal-goldens.py.txt"].decode()
        facts = literal(source, "LITERALS")
        self.assertIs(type(facts), tuple)
        self.assertEqual(len(facts), 192)
        self.assertEqual(GOLDEN_OBSERVATIONS, [])
        for fact in facts:
            self.assertIs(type(fact), tuple)
            self.assertEqual(len(fact), 9)
            label, entry, pair_hex, count, right, initial_hex, status, expected_hex, required = fact
            self.assertTrue(all(type(value) is str for value in
                                (label, entry, pair_hex, initial_hex, expected_hex)))
            self.assertTrue(all(type(value) is int for value in (count, right, status)))
            self.assertTrue(required is None or type(required) is int)
            pair, initial, final = map(bytes.fromhex, (pair_hex, initial_hex, expected_hex))
            case = row(entry, pair, count, right, initial, label="literal/" + label)
            expected = reference.expected(entry, pair, count, right, initial)
            self.assertEqual((expected["return"], expected["output"], expected["required_bytes"]),
                             (status, final, required))
            got, roots = adapter.expected(case)
            self.assertEqual((got, bytes(roots[3])), (status, final))
            for alignment in range(8):
                observation = synthetic_observation(case, alignment)
                self.assertEqual(check_synthetic(case, observation), status)
                GOLDEN_OBSERVATIONS.append(observation)
        self.assertEqual(len(GOLDEN_OBSERVATIONS), 1536)

    def test_06_count_low32_aliases_and_full_u64_right_offset(self):
        for entry, (width, operation) in reference.ENTRIES.items():
            unit = width // 8
            pair, initial = b"\xab" * (2 * unit), b"\xcd" * (unit + 3)
            low = row(entry, pair, 1, unit, initial)
            baseline = adapter.expected(low)
            for high in (1 << 32, 1 << 63, 0xFFFFFFFF00000000):
                alias = row(entry, pair, high | 1, unit, initial)
                result, roots = adapter.expected(alias)
                self.assertEqual((result, bytes(roots[3])), (baseline[0], bytes(baseline[1][3])))
                self.assertEqual(roots[1:3], (high | 1, unit))
                wide_right = row(entry, pair, 1, high | unit, initial)
                self.assertEqual(adapter.expected(wide_right), (reference.EINVAL, wide_right["args"]))
                empty = row(entry, b"", high, MASK, initial)
                self.assertEqual(adapter.expected(empty), (0, empty["args"]))
                for case in (alias, wide_right, empty):
                    observation = native_observation(case, 7)
                    self.native["validate_observation"](case, 7, observation, self.subject)
                    for index in (1, 2):
                        if case["args"][index] > 0xFFFFFFFF:
                            changed = changed_at(observation, ("arguments", index, "word"),
                                                 case["args"][index] & 0xFFFFFFFF)
                            self.assertNotEqual(typed_value(changed), typed_value(observation))
                            with self.assertRaises(AssertionError):
                                self.native["validate_observation"](case, 7, changed, self.subject)

    def test_07_caps_then_zero_full_word_extent_tail_and_limit(self):
        for entry, (width, operation) in reference.ENTRIES.items():
            unit = width // 8
            for pair, count, right, initial in (
                    (b"", 0, 0, b""), (b"", 1 << 63, MASK, b"\xcd" * 11),
                    (bytes(8192), 0xFFFFFFFF00000000, MASK, bytes(4096))):
                case = row(entry, pair, count, right, initial)
                self.assertEqual(adapter.expected(case), (0, case["args"]))
                self.assertEqual(check_synthetic(case, synthetic_observation(case, 0)), 0)
            for pair, initial in ((bytes(8193), b""), (b"", bytes(4097))):
                case = row(entry, pair, 0, MASK, initial)
                self.assertEqual(adapter.expected(case), (reference.EINVAL, case["args"]))
            for length in range(unit):
                case = row(entry, b"\xff" * length, 1, 0, b"\xcd" * unit)
                self.assertEqual(adapter.expected(case), (reference.EINVAL, case["args"]))
                case = row(entry, b"\xff" * unit, 1, 0, b"\xcd" * length)
                self.assertEqual(adapter.expected(case), (reference.EINVAL, case["args"]))
            for right in (0, 1):
                pair = b"\xff" * (unit + right)
                initial = b"\xcd" * (unit + 3)
                case = row(entry, pair, 1, right, initial)
                status, roots = adapter.expected(case)
                self.assertIn(status, (0, 1))
                self.assertEqual(bytes(roots[3])[unit:], initial[unit:])
                self.assertEqual(roots[0], pair)
            # A bit outside nbits is masked only by the original AND family.
            left = b"\x80" + bytes(unit - 1)
            right_word = b"\xff" * unit if operation == "and" else bytes(unit)
            initial = b"\xcd" * (unit + 3)
            case = row(entry, left + right_word, 1, unit, initial)
            result, roots = adapter.expected(case)
            prefix = bytes(unit) if operation in ("and", "andnot") else left
            self.assertEqual((result, bytes(roots[3])), (0, prefix + initial[unit:]))
            if operation in ("and", "andnot"):
                left = b"\x81" + bytes(unit - 1)
                right_word = b"\xff" * unit if operation == "and" else bytes(unit)
                case = row(entry, left + right_word, 1, unit, initial)
                result, roots = adapter.expected(case)
                self.assertEqual((result, bytes(roots[3])),
                                 (1, b"\x01" + bytes(unit - 1) + initial[unit:]))
            for length in (2 * unit - 1, 2 * unit, 2 * unit + 1):
                pair, initial = b"\xff" * length, b"\xcd" * length
                case = row(entry, pair, width + 1, 0, initial)
                status, roots = adapter.expected(case)
                if length < 2 * unit:
                    self.assertEqual((status, roots), (reference.EINVAL, case["args"]))
                else:
                    self.assertIn(status, (0, 1))
                    self.assertEqual(bytes(roots[3])[2 * unit:], initial[2 * unit:])
            maximum = row(entry, b"\xff" * 8192, 32768, 4096, b"\xcd" * 4096)
            status, roots = adapter.expected(maximum)
            self.assertIn(status, (0, 1))
            self.assertEqual(len(roots[0]), 8192)
            self.assertEqual(len(roots[3]), 4096)
            too_many = row(entry, b"\xff" * 8192, 32769, 4096, b"\xcd" * 4096)
            self.assertEqual(adapter.expected(too_many), (reference.EINVAL, too_many["args"]))

    def test_08_every_refused_shape_keeps_both_complete_roots(self):
        for entry, (width, operation) in reference.ENTRIES.items():
            unit = width // 8
            invalid = (
                (b"\xab" * (unit - 1), 1, 0, b"\xcd" * unit),
                (b"\xab" * unit, 1, 0, b"\xcd" * (unit - 1)),
                (b"\xab" * (2 * unit), 1, unit + 1, b"\xcd" * (unit + 3)),
                (b"\xab" * (2 * unit), 1, MASK, b"\xcd" * (unit + 3)),
                (b"\xab" * (2 * unit), 32769, 0, b"\xcd" * (unit + 3)),
                (b"\xab" * 8193, 0, 0, b"\xcd" * (unit + 3)),
                (b"", 0, MASK, b"\xcd" * 4097),
            )
            for pair, count, right, initial in invalid:
                case = row(entry, pair, count, right, initial)
                before = deepcopy(case)
                self.assertEqual(adapter.expected(case), (reference.EINVAL, case["args"]))
                self.assertEqual(case, before)
                observation = synthetic_observation(case, 1)
                self.assertEqual(check_synthetic(case, observation), reference.EINVAL)
                self.assertTrue(all(root["before_hex"] == root["after_hex"]
                                    for root in observation["roots"]))

    def test_09_clone_ownership_and_both_strict_scalar_carriers(self):
        shared = bytearray(b"\x10abcdefg")
        args = (memoryview(shared), (1 << 63) | 8, 1 << 63, memoryview(shared))
        cloned, before = adapter.clone_args(args), bytes(shared)
        self.assertEqual(cloned, (before, args[1], args[2], bytearray(before)))
        shared[:] = b"x" * len(shared)
        self.assertEqual(cloned[0], before)
        self.assertEqual(bytes(cloned[3]), before)
        cloned[3][0] ^= 1
        self.assertEqual(cloned[0], before)
        for bad in (False, True, -1, 1 << 64, 0.0, 1.0, "8", None):
            for index in (1, 2):
                args = [bytes(4), 8, 0, bytes(8)]
                args[index] = bad
                with self.subTest(index=index, value=repr(bad)), self.assertRaises(ValueError):
                    adapter.clone_args(args)
        invalid_views = ("bytes", [1, 2], 3, None,
                         memoryview(b"12345678")[::2],
                         memoryview(b"12345678").cast("B", shape=[2, 4]),
                         memoryview(b"12345678").cast("b"))
        for bad in invalid_views:
            for index in (0, 3):
                args = [bytes(4), 8, 0, bytes(8)]
                args[index] = bad
                with self.subTest(index=index, kind=type(bad).__name__), self.assertRaises(ValueError):
                    adapter.clone_args(args)
        for args in (None, (), (b"", 8, 0), (b"", 8, 0, b"", 1),
                     {0: b"", 1: 8, 2: 0, 3: b""}):
            with self.assertRaises(ValueError):
                adapter.clone_args(args)
        self.assertEqual(adapter.clone_args((bytes(8193), MASK, MASK, b"")),
                         (bytes(8193), MASK, MASK, bytearray()))

    def test_10_malformed_oracle_records_cannot_publish(self):
        entry = adapter.EXPORTS[0]
        good = row(entry, b"\x03\0\0\0\x01\0\0\0", 1, 4, b"\xcd" * 7)
        for replacement in (None, (), {"entry": "other", "output_index": 3, "args": good["args"]},
                            {**good, "entry": 0}, {**good, "entry": []},
                            {**good, "output_index": False}, {**good, "output_index": 3.0},
                            {**good, "output_index": 2}):
            with self.assertRaises(ValueError):
                adapter.expected(replacement)
        complete = b"\x01\0\0\0" + b"\xcd" * 3
        valid = {"return": 1, "output": complete, "required_bytes": 4}
        invalid = [None, (), {"return": 1}, {**valid, "extra": 0}]
        invalid += [{**valid, "return": value} for value in (False, 1.0, -22, 1 << 64, 2, 0)]
        invalid += [{**valid, "output": value} for value in (
            bytearray(complete), complete[:-1], complete + b"\0",
            complete[:4] + b"\0" * 3, b"\0" * 4 + b"\xcd" * 3,
            b"\x81\0\0\0" + b"\xcd" * 3)]
        invalid += [{**valid, "required_bytes": value} for value in
                    (False, 4.0, -1, 0, 8, None)]
        invalid += [{"return": reference.EINVAL, "output": complete, "required_bytes": None},
                    {"return": reference.EINVAL, "output": b"\xcd" * 7, "required_bytes": 0}]
        before = deepcopy(good)
        for answer in invalid:
            with mock.patch.object(reference, "expected", return_value=answer):
                with self.assertRaises(ValueError):
                    adapter.expected(good)
            self.assertEqual(good, before)
        for entry, (width, operation) in reference.ENTRIES.items():
            unit = width // 8
            case = row(entry, b"\xab" * (2 * unit), 1, unit, b"\xcd" * (unit + 3))
            answer = reference.expected(entry, *case["args"][:3], bytes(case["args"][3]))
            if operation in ("or", "xor"):
                with mock.patch.object(reference, "expected", return_value={**answer, "return": 1}):
                    with self.assertRaises(ValueError):
                        adapter.expected(case)
            empty = row(entry, b"", 1 << 63, MASK, b"\xcd" * 3)
            for answer in (
                    {"return": 1, "output": b"\xcd" * 3, "required_bytes": 0},
                    {"return": 0, "output": b"\0" * 3, "required_bytes": 0},
                    {"return": 0, "output": b"\xcd" * 3, "required_bytes": unit}):
                with mock.patch.object(reference, "expected", return_value=answer):
                    with self.assertRaises(ValueError):
                        adapter.expected(empty)
        with mock.patch.object(reference, "expected", side_effect=RuntimeError("model sentinel")):
            with self.assertRaisesRegex(RuntimeError, "model sentinel"):
                adapter.expected(good)
        self.assertEqual(good, before)

    def test_11_original_author_literals_and_exact_linux_lock_unchanged(self):
        lock_path = "compatibility/native-linux-bitmap-binary-v1-linux-source-lock.json"
        self.assertEqual(set(self.lock), {"commit", "definitions", "exact_source_notes", "files",
                                         "repository", "schema", "scope", "selected_functions"})
        self.assertEqual(self.lock["repository"], "gregkh/linux")
        self.assertEqual(self.lock["commit"], self.abi["linux_reference"]["commit"])
        self.assertEqual(self.lock["commit"], "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d")
        self.assertEqual(self.abi["linux_reference"]["lock"], lock_path)
        self.assertEqual(literal(self.author, "LINUX_LOCK_BYTES").encode(), self.raw[lock_path])
        self.assertEqual(literal(self.author, "ABI_BYTES").encode(),
                         self.raw["compatibility/native-linux-bitmap-binary-v1-abi.json"])
        self.assertEqual(literal(self.author, "PUBLIC_SOURCE").encode(),
                         self.raw["src/linux_bitmap_binary_v1.hepta"])
        self.assertEqual(tuple(literal(self.author, "EXPORTS")), adapter.EXPORTS)
        self.assertEqual(tuple(source_cases.ENTRIES), adapter.EXPORTS)
        self.assertEqual(tuple(reference.ENTRIES), adapter.EXPORTS)

    def test_12_complete_twenty_nine_pins_and_twenty_three_linux_files(self):
        pins = tuple(json_literal(self.author, "PINS"))
        self.assertEqual(adapter.AUTHOR_DATA_PINS, pins)
        self.assertEqual(len(pins), 29)
        self.assertEqual(len({pin["path"] for pin in pins}), 29)
        linux = {pin["path"]: pin for pin in pins if pin["path"].startswith("tests/linux_reference/")}
        self.assertEqual(len(linux), 23)
        self.assertEqual(len(self.lock["files"]), 23)
        self.assertEqual({item["local_path"] for item in self.lock["files"]}, set(linux))
        for item in self.lock["files"]:
            self.assertEqual(set(item), {"bytes", "sha256", "git_blob", "mode",
                                         "local_path", "upstream_path"})
            self.assertEqual(item["local_path"],
                             "tests/linux_reference/bitmap_binary_locked/" + item["upstream_path"])
            for field in ("bytes", "sha256", "git_blob", "mode"):
                self.assertEqual(item[field], linux[item["local_path"]][field])
        before = {pin["path"]: read_frozen(pin) for pin in pins}
        self.assertEqual(adapter.author_data_paths(ROOT, component="bitmap_binary"),
                         {ROOT / pin["path"] for pin in pins})
        self.assertEqual({pin["path"]: read_frozen(pin) for pin in pins}, before)

    def test_13_path_identity_refusals_and_other_component_empty_branch(self):
        class UnreadableRoot:
            def __fspath__(self):
                raise AssertionError("other component converted a root")
        self.assertEqual(adapter.author_data_paths(UnreadableRoot(), component="values"), set())
        self.assertEqual(adapter.author_data_paths(UnreadableRoot(), component=None), set())
        # The bounded outer supplies TMPDIR within its fresh allowed evidence root.
        with tempfile.TemporaryDirectory(prefix="bitmap-binary-pin-",
                                         dir=Path(tempfile.gettempdir()).resolve()) as directory:
            root = Path(directory).resolve()
            path, raw = root / "data.bin", b"complete-pinned-data\0"
            path.write_bytes(raw)
            path.chmod(0o644)
            pin = {"path": "data.bin", "bytes": len(raw),
                   "sha256": hashlib.sha256(raw).hexdigest(),
                   "git_blob": git_blob(raw), "mode": 0o644}
            self.assertEqual(adapter._checked_pin(root, pin), path)
            for field, value in (("bytes", len(raw) + 1), ("sha256", "0" * 64),
                                 ("git_blob", "0" * 40), ("mode", 0o600),
                                 ("path", str(path)), ("path", "../data.bin")):
                with self.subTest(field=field), self.assertRaises(AssertionError):
                    adapter._checked_pin(root, {**pin, field: value})
            with self.assertRaises(FileNotFoundError):
                adapter._checked_pin(root, {**pin, "path": "missing.bin"})
            path.write_bytes(b"x" + raw[1:])
            with self.assertRaises(AssertionError):
                adapter._checked_pin(root, pin)
            path.write_bytes(raw)
            path.chmod(0o600)
            with self.assertRaises(AssertionError):
                adapter._checked_pin(root, pin)
            path.chmod(0o644)
            link = root / "link.bin"
            link.symlink_to(path)
            with self.assertRaises(AssertionError):
                adapter._checked_pin(root, {**pin, "path": "link.bin"})
            self.assertEqual(adapter._checked_pin(root, pin), path)

    def test_14_private_registration_full_ancestry_and_real_pure_validators(self):
        proposal = json.loads(self.fixture("private-runner-proposal.json"))
        parent = self.fixture("linux_time64_native.shared27.py.txt")
        candidate = self.private_source
        self.assertEqual(identity(parent.encode()), proposal["parent_identity"])
        self.assertEqual(len(proposal["edits"]), 4)
        self.assertEqual(apply_edits(parent, proposal["edits"]), candidate)
        self.assertEqual(identity(candidate.encode()), proposal["candidate_identity"])
        self.assertEqual(apply_edits(candidate, proposal["edits"], reverse=True), parent)
        old_components, new_components = literal(parent, "COMPONENTS"), literal(candidate, "COMPONENTS")
        self.assertEqual(len(old_components), 27)
        self.assertNotIn("bitmap_binary", old_components)
        self.assertEqual(new_components.pop("bitmap_binary"), "linux_bitmap_binary_v1")
        self.assertEqual(new_components, old_components)
        old_corpus, new_corpus = literal(parent, "CORPUS_MODULES"), literal(candidate, "CORPUS_MODULES")
        self.assertEqual(new_corpus.pop("bitmap_binary"),
                         ("linux_bitmap_binary_native_cases", "linux_bitmap_binary_native_cases"))
        self.assertEqual(new_corpus, old_corpus)
        old_functions, new_functions = functions(parent), functions(candidate)
        self.assertEqual(set(old_functions), set(new_functions))
        unchanged = set(old_functions) - {"source_paths", "campaign_alignments"}
        self.assertEqual(len(unchanged), 36)
        self.assertEqual(set(proposal["unchanged_functions"]), unchanged)
        for name in unchanged:
            self.assertEqual(new_functions[name], old_functions[name], name)
        for text in (parent, candidate):
            tree = ast.parse(text)
            guard_nodes = [node for node in tree.body
                           if isinstance(node, ast.ClassDef) and node.name == "GuardedRoot"]
            self.assertEqual(len(guard_nodes), 1)
            if text == parent:
                old_guard = ast.get_source_segment(text, guard_nodes[0])
            else:
                self.assertEqual(ast.get_source_segment(text, guard_nodes[0]), old_guard)
        self.assertIn('if subject["name"] == "bitmap_binary":', new_functions["source_paths"])
        self.assertEqual(self.native["campaign_alignments"](self.subject), tuple(range(8)))
        self.assertEqual(self.native["validate_cases"](self.subject), list(self.cases))
        self.assertEqual(git_blob(self.fixture("linux_time64_native_static.py.txt").encode()),
                         proposal["unchanged_static_git"])
        self.assertTrue(proposal["guarded_root_complete_unchanged"])
        self.assertTrue(proposal["strict_observer_complete_unchanged"])
        self.assertFalse(proposal["shared_files_modified"] or proposal["main_modified"])
        self.assertEqual(proposal["new_processes"], 0)
        count = 0
        for entry, (width, operation) in reference.ENTRIES.items():
            case = row(entry, b"\xab" * 16, 1, 1, b"\xcd" * (width // 8 + 3))
            for alignment in range(8):
                observation = native_observation(case, alignment)
                total = self.native["validate_observation"](case, alignment, observation, self.subject)
                self.assertEqual(total, sum(64 + alignment + len(case["args"][index])
                                            for index in (0, 3)))
                self.assertEqual(observation["arguments"],
                                 self.native["encoded_arguments"](case["args"]))
                count += 1
        self.assertEqual(count, 64)

    def test_15_synthetic_and_current_generic_json_refusals(self):
        self.assertEqual(REFUSAL_OBSERVATIONS, [])
        self.assertEqual(DOMAIN_OBSERVATIONS, [])
        case = row(adapter.EXPORTS[0], b"\xab" * 16,
                   1 << 63, (1 << 63) | 1)
        baseline = synthetic_observation(case, 7)
        self.assertEqual(check_synthetic(case, baseline), 0)
        mutants = synthetic_mutations(baseline)
        self.assertEqual(len(mutants), 70)
        for name, changed in mutants:
            self.assertNotEqual(typed_value(changed), typed_value(baseline))
            with self.subTest(name=name), self.assertRaises(AssertionError):
                check_synthetic(case, changed)
            REFUSAL_OBSERVATIONS.append({"name": name, "kind": "synthetic-record-refusal",
                                         "before": baseline, "mutation": changed,
                                         "machine_calls": 0})
        self.assertEqual(len(REFUSAL_OBSERVATIONS), 70)
        for entry, (width, operation) in reference.ENTRIES.items():
            for right in (0, 1):
                case = row(entry, b"\xab" * 16, 1, right, b"\xcd" * (width // 8 + 3),
                           label=f"json-types/{entry}/{right}")
                baseline = native_observation(case, 7)
                self.native["validate_observation"](case, 7, baseline, self.subject)
                mutants = native_mutations(baseline)
                self.assertEqual(len(mutants), 84)
                for name, changed in mutants:
                    self.assertNotEqual(typed_value(changed), typed_value(baseline))
                    # These are genuine JSON values, including bool and integral floats.
                    encoded = json.dumps(changed, separators=(",", ":"), allow_nan=False)
                    decoded = json.loads(encoded)
                    self.assertEqual(typed_value(decoded), typed_value(changed))
                    with self.subTest(entry=entry, right=right, name=name), self.assertRaises(AssertionError):
                        self.native["validate_observation"](case, 7, decoded, self.subject)
                    DOMAIN_OBSERVATIONS.append({
                        "name": name, "kind": "current-native-validator-json-refusal",
                        "id": case["id"], "entry": entry, "before": baseline,
                        "mutation": decoded, "refused": True, "machine_calls": 0})
        self.assertEqual(len(DOMAIN_OBSERVATIONS), 1344)

    def test_16_complete_adapter_and_controls_inverses_and_import_boundary(self):
        proof = json.loads(self.fixture("adapter-whole-inverse.json"))
        parent = self.fixture("linux_find_bit_native_cases.py.txt")
        self.assertEqual(len(proof["edits"]), 8)
        self.assertEqual(identity(parent.encode()), proof["parent_identity"])
        self.assertEqual(identity(self.adapter_source.encode()), proof["current_identity"])
        self.assertEqual(apply_edits(parent, proof["edits"]), self.adapter_source)
        self.assertEqual(apply_edits(self.adapter_source, proof["edits"], reverse=True), parent)
        self.assertEqual(functions(parent)["_checked_pin"],
                         functions(self.adapter_source)["_checked_pin"])
        controls = Path(__file__).read_text()
        controls_parent = self.fixture("test_linux_find_bit_native_cases.py.txt")
        controls_proof = json.loads((ROOT / FIXTURES / "controls-whole-inverse.json").read_bytes())
        self.assertEqual(len(controls_proof["edits"]), 6)
        self.assertEqual(len(controls_proof["unchanged_helpers"]), 14)
        self.assertEqual(identity(controls_parent.encode()), controls_proof["parent_identity"])
        self.assertEqual(identity(controls.encode()), controls_proof["current_identity"])
        self.assertEqual(apply_edits(controls_parent, controls_proof["edits"]), controls)
        self.assertEqual(apply_edits(controls, controls_proof["edits"], reverse=True), controls_parent)
        old_functions, new_functions = functions(controls_parent), functions(controls)
        for name in controls_proof["unchanged_helpers"]:
            self.assertEqual(new_functions[name], old_functions[name], name)
        for text, expected in (
                (self.adapter_source, {"__future__", "hashlib", "json", "pathlib", "stat",
                                       "linux_bitmap_binary_v1_cases", "linux_bitmap_binary_v1_reference"}),
                (controls, {"__future__", "ast", "collections", "copy", "hashlib", "json", "re",
                            "pathlib", "stat", "tempfile", "unittest",
                            "linux_bitmap_binary_native_cases", "linux_bitmap_binary_v1_cases",
                            "linux_bitmap_binary_v1_reference"})):
            imports = set()
            for node in ast.walk(ast.parse(text)):
                if isinstance(node, ast.Import):
                    imports.update(item.name for item in node.names)
                elif isinstance(node, ast.ImportFrom):
                    imports.add(node.module)
            self.assertEqual(imports, expected)
        own_tree = ast.parse(controls)
        own_methods = [node.name for node in ast.walk(own_tree)
                       if isinstance(node, ast.FunctionDef) and node.name.startswith("test_")]
        self.assertEqual(len(own_methods), 16)
        self.assertEqual(len(set(own_methods)), 16)
        self.assertEqual(adapter.COMPONENT, "bitmap_binary")
        self.assertEqual(adapter.EXPORTS, tuple(reference.ENTRIES))
        self.assertEqual(adapter.PLANNED_ALIGNMENTS, tuple(range(8)))
        doc = self.raw[DOC].decode()
        for phrase in ("37,120", "4,640", "2,592", "29 author", "23 are",
                       "BUILD/HOST/SAVED", "remain unexecuted"):
            self.assertIn(phrase, doc)


if __name__ == "__main__":
    unittest.main()
