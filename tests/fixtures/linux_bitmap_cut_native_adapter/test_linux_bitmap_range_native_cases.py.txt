#!/usr/bin/env python3
"""Pure data/ABI controls for the bounded bitmap-range ordinary adapter.

Original SOURCE20 and its typed VM remain immutable source data. The suite
imports only this adapter, the original corpus and the original independent
per-bit reference. Named existing pure validators are copied from fixed ASTs;
no machine runner, compiler, loader, ctypes or native call is executed.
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
import linux_bitmap_range_native_cases as adapter
import linux_bitmap_range_v1_cases as source_cases
import linux_bitmap_range_v1_reference as reference

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = "tests/fixtures/linux_bitmap_range_native_adapter/"
DOC = "docs/native-linux-bitmap-range-native-adapter.md"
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
    "path": "compatibility/native-linux-bitmap-range-v1-abi.json",
    "bytes": 7411,
    "sha256": "010dac55720befdb2606271ed8d340b59898de563eb9c0f0f596a03c4554f533",
    "git_blob": "b57571164ea60b820d032805b8093bc3693bff5e",
    "mode": 420
  },
  {
    "path": "compatibility/native-linux-bitmap-range-v1-linux-source-lock.json",
    "bytes": 20181,
    "sha256": "0639ef818454091394a18bd996380a75e582a81e2a84c2711d3be9a2efc0a9d9",
    "git_blob": "e596d29f75b5f9a664c584303acaa82725435504",
    "mode": 420
  },
  {
    "path": "docs/native-linux-bitmap-range-v1.md",
    "bytes": 9273,
    "sha256": "37d8e8bda0c00c1d9e9fa1276d054e44102e35a454efb7b3488e0d6487a5600c",
    "git_blob": "4babd759180d1ad6b1eb83fdbf8840fd33337be9",
    "mode": 420
  },
  {
    "path": "src/linux_bitmap_range_v1.hepta",
    "bytes": 21511,
    "sha256": "2b9f66bffeafce0e8feaea279add464e659a7a0c243720ebcafb2c88baac17f9",
    "git_blob": "3c76a9bda4998c1ddb87e4e29ea6b7d9ba3c4d3e",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_range_v1/author-parent.py.txt",
    "bytes": 80934,
    "sha256": "8e1d93b2e17463bd38aa8bcf6dde7080df5c62db4c6cf580281c1c25deb02a87",
    "git_blob": "1dc1da1dd1646145a152cbe8f6e99965c7aebef4",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_range_v1/author-whole-inverse.json",
    "bytes": 151932,
    "sha256": "0631fcc573bd0e9052f4eb09a3b8c8d1b5c11adf2b83e65857aaa963b4f632ee",
    "git_blob": "b98b7a62c0ab7b34d87a6a421cd122d659d09b87",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_range_v1/controls-parent.py.txt",
    "bytes": 61021,
    "sha256": "48c0290c0d0c3d0982d2e3299fe8b2086a612f1fa7a9adf44600b540fef6809b",
    "git_blob": "88109d994ce763d4639d1d863c86dac6ee1b0cca",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_range_v1/controls-whole-inverse.json",
    "bytes": 139546,
    "sha256": "d4e40984efeb4105c228caaf94f6a3007ee4c37cd45395d6e1f0eb4a502a7006",
    "git_blob": "79e33aaba1066698d05997725b46c94744f57249",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_range_v1/literal-goldens.py.txt",
    "bytes": 15246,
    "sha256": "60f7be5acd3091ebd83bb96afaf239425e57a8c23b90010c0f20fafebb38306a",
    "git_blob": "913cb4fb8f7071f01b1bd12624138c842d5fb5f3",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_range_v1/typed-parent.py.txt",
    "bytes": 17701,
    "sha256": "a100af28f87ccd15d043aada50c03d3a5bbf01ce9d77aecbcb2c718fd458b2d7",
    "git_blob": "ebb3709c44e5245bb4cbdc3f88d75831c71b10e0",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_range_v1/typed-whole-inverse.json",
    "bytes": 4328,
    "sha256": "9efddd8f3c822e8681a43e09a4830704743300490af98e9e699fb39aa2ac95c3",
    "git_blob": "f32981034526552d53e551b40a378c3e24a7c588",
    "mode": 420
  },
  {
    "path": "tests/linux_bitmap_range_v1_cases.py",
    "bytes": 4807,
    "sha256": "abc76aed142650bd0cff3f16748c4f7db05f793283f2e2785325698cead38824",
    "git_blob": "3826ac33049b9b08e90d9ca6eea52fd46757509a",
    "mode": 420
  },
  {
    "path": "tests/linux_bitmap_range_v1_reference.py",
    "bytes": 2197,
    "sha256": "e741c1d719eb456ed8a28d7a8e601a7c07153f6322c36493ca35877dce99c4e1",
    "git_blob": "f5d7937918f1929259642f173c59343a228e4b82",
    "mode": 420
  },
  {
    "path": "tests/linux_bitmap_range_v1_text.py",
    "bytes": 18211,
    "sha256": "d08f024dd4c63c724ed25b0cccd8110b052456d9e063c1272c0beaa2079bd872",
    "git_blob": "8a41eb6719921261daa3bd8aaf44a027bc8e29df",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_range_locked/arch/x86/include/asm/bitops.h",
    "bytes": 11342,
    "sha256": "90f9020b5b66d4d042cee0ed601133d77b27878fb2c839e8fe79fc36e58d7008",
    "git_blob": "c2ce213f2b9bf66960fe9ad9884b312875389db2",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_range_locked/arch/x86/include/uapi/asm/bitsperlong.h",
    "bytes": 321,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_range_locked/include/asm-generic/bitops/generic-non-atomic.h",
    "bytes": 5310,
    "sha256": "2a8c37f42a26734a4313527789c6ad5b0e3437558820456b3e64c08f497b5e80",
    "git_blob": "564a8c675d85898a601e889ab471880ef70c8068",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_range_locked/include/asm-generic/bitops/instrumented-non-atomic.h",
    "bytes": 4863,
    "sha256": "d11acfb0ed2115e39ec54a926e9b7766f4bddfd0679d06eccce47260cc0a0547",
    "git_blob": "2b238b161a6206e6702a34523ee4043d7dd65d96",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_range_locked/include/asm-generic/bitops/non-atomic.h",
    "bytes": 701,
    "sha256": "63fe3d20abd80251f1377a20dd4d6701ea57895070bf3e4d34101db28faec20c",
    "git_blob": "71f8d54a5195e919bb51e3311df3150b087fbacd",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_range_locked/include/asm-generic/bitops/non-instrumented-non-atomic.h",
    "bytes": 588,
    "sha256": "67efd9982f1951fd1f7b7edbc96f3078e9298b135317df27a7ba64fbc3ef06d0",
    "git_blob": "0ddc78dfc358bece4d4f6a40036e0e11e73684b5",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_range_locked/include/asm-generic/bitsperlong.h",
    "bytes": 1466,
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b",
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_range_locked/include/asm-generic/int-ll64.h",
    "bytes": 863,
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a",
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_range_locked/include/linux/bitmap.h",
    "bytes": 31839,
    "sha256": "394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f",
    "git_blob": "7df1573a409c3c4959d119c337672965e27d5102",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_range_locked/include/linux/bitops.h",
    "bytes": 10494,
    "sha256": "fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209",
    "git_blob": "657eab2725ceff50516fd807458620c5ea5a1b86",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_range_locked/include/linux/bits.h",
    "bytes": 2901,
    "sha256": "6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c",
    "git_blob": "b7509f15718e620d5508040e84c456c9ce96618f",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_range_locked/include/linux/const.h",
    "bytes": 100,
    "sha256": "17aaf8663019f1988881952a031fa12aefa9127af9ea1d546202af632b2f0adf",
    "git_blob": "81b8aae5a8559c9fabf0665c48d8e8659db4f239",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_range_locked/include/linux/errno.h",
    "bytes": 1481,
    "sha256": "e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6",
    "git_blob": "8b0c754bab02562b28ac7e7a539c7652764cdbb7",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_range_locked/include/linux/overflow.h",
    "bytes": 20051,
    "sha256": "2fe83917dd2718dec8a52c5eb0bb20b4e4bf6e2b2588c9e1a4d36c8a7d97dd3d",
    "git_blob": "a8cb6319b4fb7cffea42067464e4de817f8c3761",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_range_locked/include/linux/types.h",
    "bytes": 7039,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6",
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_range_locked/include/uapi/asm-generic/bitsperlong.h",
    "bytes": 1107,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6",
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_range_locked/include/uapi/asm-generic/errno-base.h",
    "bytes": 1612,
    "sha256": "2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c",
    "git_blob": "9653140bff92dd2ee5a261a66dfe6c5687c3e956",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_range_locked/include/uapi/asm-generic/errno.h",
    "bytes": 5826,
    "sha256": "66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be",
    "git_blob": "bd78e69e0a43f190dffb9870e9cc68d5391f2b8d",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_range_locked/include/uapi/asm-generic/int-ll64.h",
    "bytes": 879,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc",
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_range_locked/include/uapi/asm-generic/types.h",
    "bytes": 248,
    "sha256": "e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35",
    "git_blob": "7ad4dd01b8bf06ea32de159e04ab96bf2396dec0",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_range_locked/include/uapi/linux/bits.h",
    "bytes": 459,
    "sha256": "384a342b436c974782d101b5ba6e43d35c23d93de0f6530b22b513d46ff094e8",
    "git_blob": "a04afef9efca42f062e142fcb33f5d267512b1e5",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_range_locked/include/uapi/linux/const.h",
    "bytes": 2185,
    "sha256": "806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855",
    "git_blob": "565f309b9df8b158b8c5f91ccec25b55e957480d",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_range_locked/include/uapi/linux/errno.h",
    "bytes": 23,
    "sha256": "a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261",
    "git_blob": "70f2bd34e3354bc551ae6d0481f752c642ad6a40",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_range_locked/include/uapi/linux/types.h",
    "bytes": 2035,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd",
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_range_locked/include/vdso/bits.h",
    "bytes": 209,
    "sha256": "ef5190bae70874421bd1cd564885f483787203cb65485af5104d57991238538b",
    "git_blob": "388b212088ea6a38383918d9d46b82321b11c3d3",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_range_locked/lib/bitmap.c",
    "bytes": 27989,
    "sha256": "6d4ec405b29e5392f5bbbc5d2314f2dd4e9a68c7aede1d0cbd6e1ed60882fa56",
    "git_blob": "ed685127a1073b175f8a15352b59749b790dd8d4",
    "mode": 420
  },
  {
    "path": "tests/test_linux_bitmap_range_v1.py",
    "bytes": 73921,
    "sha256": "b7d7ea01e2c31884c558c4e535e4aa18d213d6410cd44114be1662a5a03d530b",
    "git_blob": "7d1c77b05bf7abc67cab887f115eb78d33a169b5",
    "mode": 420
  },
  {
    "path": "tools/author_linux_bitmap_range_v1.py",
    "bytes": 66654,
    "sha256": "adee2f27061e740f92eaa352f898f2cc82117547a2846e4478544daeca71a4e5",
    "git_blob": "058651fc2cff9450af0f3d4ff68cd4f464f59714",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_range_native_adapter/linux_find_bit_native_cases.py.txt",
    "bytes": 13440,
    "sha256": "f4f7d03229d10e45082518ae52ce41123072e95897f7ba40088c09890e06edc4",
    "git_blob": "25c289a2e7af55ee2b9a8b0a1164d51937b6a181",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_range_native_adapter/test_linux_find_bit_native_cases.py.txt",
    "bytes": 70961,
    "sha256": "b0527f452446eead7bcaf5ba51b0a48310fd53a98dc03b4fe65a2e8b2edf1f63",
    "git_blob": "902ba6b7a3c13461bd558801c8e5b4c78c3e951a",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_range_native_adapter/linux_time64_native.shared27.py.txt",
    "bytes": 56783,
    "sha256": "bb1718c3fcfc35f97ce7df17b026deb9c5b04e38581cd811342b583f7331e42c",
    "git_blob": "435acc7f033cf04a27fc9eb84ff0b14dd9310d4c",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_range_native_adapter/linux_time64_native.private.py.txt",
    "bytes": 57138,
    "sha256": "e67a38880e4943fbfab0383588d036af10700c42827d6d15fd695567a5783ef9",
    "git_blob": "3c53231738db481e304848da4c139e5ebc894c87",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_range_native_adapter/linux_time64_native_static.py.txt",
    "bytes": 31673,
    "sha256": "a06dee6b3b442c1d397d1dbb2897a961c08568b97fc97eb07c450d89127ceb07",
    "git_blob": "8ee2dcae191015a71a8301a4559e853da09a16a6",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_range_native_adapter/adapter-whole-inverse.json",
    "bytes": 28995,
    "sha256": "14f5c3c96c32f62f7df0797a56fe0f8af6b091ad08ca1d6f09f99d19953da5d6",
    "git_blob": "24e2e3c65f3063d4cc698096af7dd5178cc4147e",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_range_native_adapter/private-runner-proposal.json",
    "bytes": 3432,
    "sha256": "b6e2d111d8e999cbd0cedb260f1aa8bdec8fffc292ff14e041c31672416b73b7",
    "git_blob": "7c34bd7b58757dcc325b594f309ef7dd6d190fdc",
    "mode": 420
  },
  {
    "path": "docs/native-linux-bitmap-range-native-adapter.md",
    "bytes": 5294,
    "sha256": "af519c968033f681104208abdde3ef2e46ba4b8648040354bf51e4c372456a52",
    "git_blob": "8a53f76c77a3d51fef5f94f81721d96323d46dd2",
    "mode": 420
  }
]'''))
ALL_INPUT_PATHS = tuple(sorted([pin["path"] for pin in FROZEN_INPUTS] + [
    "tests/linux_bitmap_range_native_cases.py",
    "tests/test_linux_bitmap_range_native_cases.py",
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


def changed_at(original, path, value):
    changed = deepcopy(original)
    target = changed
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    return changed


def row(entry, bitmap, start, count, label="independent"):
    return {"id": label, "entry": entry, "output_index": 0,
            "args": adapter.clone_args((bitmap, start, count))}


def interval_expected(entry, initial, raw_start, raw_count):
    """Independent integer-mask equation; neither original per-bit loop nor HIA."""
    width, clear = reference.ENTRIES[entry]
    before = bytes(initial)
    start, count = raw_start % (1 << 32), raw_count % (1 << 32)
    if len(before) > 4096:
        return reference.EINVAL, before
    if count == 0:
        return 0, before
    end = start + count
    needed = ((end + width - 1) // width) * (width // 8)
    if end > 32768 or needed > len(before):
        return reference.EINVAL, before
    mask = ((1 << count) - 1) << start
    value = int.from_bytes(before, "little")
    value = value & ~mask if clear else value | mask
    return 0, value.to_bytes(len(before), "little")


def synthetic_observation(case, alignment):
    assert type(alignment) is int and alignment in range(8)
    args = adapter.clone_args(case["args"])
    status, expected = adapter.expected(case)
    prefix, suffix = guard(0, 0, 32 + alignment), guard(0, 1, 32)
    before, after = bytes(args[0]), bytes(expected[0])
    root = {"index": 0, "view_offset": 32 + alignment, "length": len(before),
            "before_hex": (prefix + before + suffix).hex(),
            "after_hex": (prefix + after + suffix).hex()}
    return {"kind": "synthetic-adapter-data", "id": case["id"],
            "entry": case["entry"], "offset": alignment,
            "raw_start": args[1], "raw_count": args[2],
            "bitmap_hex": before.hex(), "output_index": 0,
            "result": status, "roots": [root], "machine_calls": 0}


def check_synthetic(case, observation):
    """Compare the complete mutable allocation and exact JSON scalar/container types."""
    assert type(observation) is dict
    assert set(observation) == {"kind", "id", "entry", "offset", "raw_start",
                                "raw_count", "bitmap_hex", "output_index",
                                "result", "roots", "machine_calls"}
    args = adapter.clone_args(case["args"])
    assert type(observation["kind"]) is str and observation["kind"] == "synthetic-adapter-data"
    assert type(observation["id"]) is str and observation["id"] == case["id"]
    assert type(observation["entry"]) is str and observation["entry"] == case["entry"]
    assert type(observation["offset"]) is int and observation["offset"] in range(8)
    alignment = observation["offset"]
    for field, index in (("raw_start", 1), ("raw_count", 2)):
        assert type(observation[field]) is int and 0 <= observation[field] <= MASK
        assert observation[field] == args[index]
    assert type(observation["bitmap_hex"]) is str
    assert observation["bitmap_hex"] == bytes(args[0]).hex()
    assert type(observation["output_index"]) is int and observation["output_index"] == 0
    assert type(observation["machine_calls"]) is int and observation["machine_calls"] == 0
    answer = reference.expected(case["entry"], args[0], args[1], args[2])
    assert type(observation["result"]) is int and observation["result"] == answer["return"]
    assert 0 <= observation["result"] <= MASK
    roots = observation["roots"]
    assert type(roots) is list and len(roots) == 1
    root = roots[0]
    assert type(root) is dict and set(root) == {
        "index", "view_offset", "length", "before_hex", "after_hex"}
    assert type(root["index"]) is int and root["index"] == 0
    assert type(root["view_offset"]) is int and root["view_offset"] == 32 + alignment
    before, after = bytes(args[0]), answer["output"]
    assert type(root["length"]) is int and root["length"] == len(before)
    prefix, suffix = guard(0, 0, 32 + alignment), guard(0, 1, 32)
    assert type(root["before_hex"]) is str and type(root["after_hex"]) is str
    assert root["before_hex"] == (prefix + before + suffix).hex()
    assert root["after_hex"] == (prefix + after + suffix).hex()
    return answer["return"]


def native_observation(case, alignment):
    """Synthetic address tokens only; no actual allocation or native pointer."""
    answer = reference.expected(case["entry"], case["args"][0],
                                case["args"][1], case["args"][2])
    before, after = bytes(case["args"][0]), answer["output"]
    prefix, suffix = guard(0, 0, 32 + alignment), guard(0, 1, 32)
    allocation = 0x400000
    root = {"index": 0, "allocation_address": allocation,
            "address": allocation + len(prefix),
            "before_hex": (prefix + before + suffix).hex(),
            "after_hex": (prefix + after + suffix).hex()}
    return {"id": case["id"], "entry": case["entry"], "alignment": alignment,
            "result": answer["return"],
            "arguments": [{"hex": before.hex()}, {"word": case["args"][1]},
                          {"word": case["args"][2]}], "roots": [root]}


def synthetic_mutations(baseline):
    mutations = [("record-list", []), ("record-null", None),
                 ("record-extra", {**baseline, "extra": 0}),
                 ("record-missing-roots", {k: v for k, v in baseline.items() if k != "roots"})]
    changes = [
        ("kind-int", ("kind",), 0), ("id-int", ("id",), 0),
        ("id-value", ("id",), "corrupt"), ("entry-int", ("entry",), 0),
        ("entry-value", ("entry",), "wrong_export"),
        ("offset-bool", ("offset",), True),
        ("offset-float", ("offset",), float(baseline["offset"])),
        ("offset-negative", ("offset",), -1), ("offset-range", ("offset",), 8),
        ("offset-value", ("offset",), 0)]
    for field in ("raw_start", "raw_count"):
        for suffix, value in (("bool", bool(baseline[field])),
                              ("float", float(baseline[field])),
                              ("masked", baseline[field] & 0xFFFFFFFF),
                              ("negative", -1), ("wide", 1 << 64)):
            changes.append((field + "-" + suffix, (field,), value))
    for suffix, value in (("int", 0), ("uppercase", baseline["bitmap_hex"].upper()),
                          ("short", baseline["bitmap_hex"][:-2]),
                          ("long", baseline["bitmap_hex"] + "00")):
        changes.append(("bitmap-" + suffix, ("bitmap_hex",), value))
    for suffix, value in (("bool", False), ("float", 0.0), ("value", 1)):
        changes.append(("output-" + suffix, ("output_index",), value))
    for suffix, value in (("bool", False), ("float", 0.0), ("negative", -1),
                          ("wide", 1 << 64), ("value", 1)):
        changes.append(("result-" + suffix, ("result",), value))
    for suffix, value in (("bool", False), ("float", 0.0), ("nonzero", 1)):
        changes.append(("calls-" + suffix, ("machine_calls",), value))
    for suffix, value in (("object", {}), ("string", ""), ("null", None),
                          ("empty", []), ("long", baseline["roots"] * 2)):
        changes.append(("roots-" + suffix, ("roots",), value))
    root = baseline["roots"][0]
    changes.extend([
        ("root-list", ("roots", 0), []),
        ("root-extra", ("roots", 0), {**root, "extra": 0}),
        ("root-missing-after", ("roots", 0), {k: v for k, v in root.items() if k != "after_hex"})])
    for field, wrong in (("index", 1), ("view_offset", 38), ("length", root["length"] + 1)):
        for suffix, value in (("bool", bool(root[field])), ("float", float(root[field])),
                              ("value", wrong)):
            changes.append((field + "-" + suffix, ("roots", 0, field), value))
    for field in ("before_hex", "after_hex"):
        for suffix, value in (("int", 0), ("uppercase", root[field].upper()),
                              ("short", root[field][:-2]), ("long", root[field] + "00")):
            changes.append((field + "-" + suffix, ("roots", 0, field), value))
    changes.append(("before-hex-whitespace", ("roots", 0, "before_hex"), " " + root["before_hex"]))
    mutations.extend((name, changed_at(baseline, path, value)) for name, path, value in changes)
    for field, offset in (("before_hex", 0), ("after_hex", 0),
                          ("after_hex", root["view_offset"]),
                          ("after_hex", root["view_offset"] + root["length"] - 1),
                          ("after_hex", -1)):
        changed = deepcopy(baseline)
        complete = bytearray.fromhex(changed["roots"][0][field])
        complete[offset] ^= 1
        changed["roots"][0][field] = complete.hex()
        mutations.append((f"{field}-byte-{offset}", changed))
    assert len(mutations) == 70
    return mutations


def native_mutations(baseline):
    mutations = [("observation-list", []), ("observation-null", None),
                 ("observation-extra", {**baseline, "extra": 0}),
                 ("observation-missing-roots", {k: v for k, v in baseline.items() if k != "roots"})]
    changes = [
        ("id-int", ("id",), 0), ("entry-int", ("entry",), 0),
        ("id-value", ("id",), "corrupt"), ("entry-value", ("entry",), "wrong_export")]
    for suffix, value in (("bool", False), ("float", float(baseline["alignment"])),
                          ("negative", -1), ("range", 8)):
        changes.append(("alignment-" + suffix, ("alignment",), value))
    for suffix, value in (("bool", False), ("float", float(baseline["result"])),
                          ("negative", -1), ("wide", 1 << 64), ("value", 1)):
        changes.append(("result-" + suffix, ("result",), value))
    for suffix, value in (("object", {}), ("null", None),
                          ("short", baseline["arguments"][:-1]),
                          ("long", baseline["arguments"] + [{}])):
        changes.append(("arguments-" + suffix, ("arguments",), value))
    for index in (1, 2):
        word = baseline["arguments"][index]["word"]
        for suffix, value in (("bool", bool(word)), ("float", float(word)),
                              ("negative", -1), ("wide", 1 << 64)):
            changes.append((f"word-{index}-{suffix}", ("arguments", index, "word"), value))
        changes.extend([
            (f"word-{index}-extra", ("arguments", index),
             {**baseline["arguments"][index], "hex": ""}),
            (f"word-{index}-wrong-kind", ("arguments", index), {"hex": "00"})])
    raw_hex = baseline["arguments"][0]["hex"]
    for suffix, value in (("int", 0), ("uppercase", raw_hex.upper()),
                          ("short", raw_hex[:-2]), ("long", raw_hex + "00")):
        changes.append(("view-" + suffix, ("arguments", 0, "hex"), value))
    changes.extend([
        ("view-wrong-kind", ("arguments", 0), {"word": 0}),
        ("view-extra", ("arguments", 0), {**baseline["arguments"][0], "extra": 0})])
    for suffix, value in (("object", {}), ("string", ""), ("null", None),
                          ("empty", []), ("long", baseline["roots"] * 2)):
        changes.append(("roots-" + suffix, ("roots",), value))
    root = baseline["roots"][0]
    changes.extend([
        ("root-list", ("roots", 0), []),
        ("root-extra", ("roots", 0), {**root, "extra": 0}),
        ("root-missing-address", ("roots", 0), {k: v for k, v in root.items() if k != "address"})])
    for suffix, value in (("bool", False), ("float", 0.0), ("negative", -1), ("value", 1)):
        changes.append(("index-" + suffix, ("roots", 0, "index"), value))
    for suffix, value in (("bool", False), ("float", float(root["allocation_address"])),
                          ("zero", 0), ("negative", -1), ("wide", 1 << 64)):
        changes.append(("allocation-" + suffix, ("roots", 0, "allocation_address"), value))
    for suffix, value in (("bool", False), ("float", float(root["address"])),
                          ("value", root["address"] + 1)):
        changes.append(("address-" + suffix, ("roots", 0, "address"), value))
    for field in ("before_hex", "after_hex"):
        for suffix, value in (("int", 0), ("uppercase", root[field].upper()),
                              ("short", root[field][:-2]), ("long", root[field] + "00")):
            changes.append((field + "-" + suffix, ("roots", 0, field), value))
    mutations.extend((name, changed_at(baseline, path, value)) for name, path, value in changes)
    overflow = deepcopy(baseline)
    overflow["roots"][0]["allocation_address"] = MASK - 39
    overflow["roots"][0]["address"] = MASK
    mutations.append(("complete-allocation-overflows-u64", overflow))
    for field, offset in (("before_hex", 0), ("after_hex", 0),
                          ("after_hex", 39), ("after_hex", -1)):
        changed = deepcopy(baseline)
        complete = bytearray.fromhex(changed["roots"][0][field])
        complete[offset] ^= 1
        changed["roots"][0][field] = complete.hex()
        mutations.append((f"{field}-byte-{offset}", changed))
    assert len(mutations) == 72
    return mutations


class AdapterControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = {pin["path"]: read_frozen(pin) for pin in FROZEN_INPUTS}
        cls.original = tuple(source_cases.selected_cases())
        cls.cases = adapter.selected_cases()
        cls.abi = json.loads(cls.raw["compatibility/native-linux-bitmap-range-v1-abi.json"])
        cls.lock = json.loads(cls.raw["compatibility/native-linux-bitmap-range-v1-linux-source-lock.json"])
        cls.author = cls.raw["tools/author_linux_bitmap_range_v1.py"].decode()
        cls.adapter_source = Path(adapter.__file__).read_text()
        cls.private_source = cls.raw[FIXTURES + "linux_time64_native.private.py.txt"].decode()
        cls.native = pure_subset(cls.private_source, {
            "guard", "encoded_arguments", "validate_observation", "validate_cases",
            "campaign_alignments", "expected_records"},
            {"__builtins__": __builtins__, "GUARD": 32, "ALIGNMENTS": (0, 1)})
        cls.static = pure_subset(cls.raw[FIXTURES + "linux_time64_native_static.py.txt"].decode(),
                                 {"expected_records", "composition"},
                                 {"__builtins__": __builtins__, "re": re})
        cls.subject = {"name": "bitmap_range", "cases": adapter, "exports": cls.abi["exports"]}

    def fixture(self, name):
        return self.raw[FIXTURES + name].decode()

    def test_01_whole_sources_four_word_abi_and_dynamic_mutable_root(self):
        self.assertEqual(len(FROZEN_INPUTS), 51)
        self.assertEqual(len(set(ALL_INPUT_PATHS)), 54)
        for pin in FROZEN_INPUTS:
            self.assertEqual(read_frozen(pin), self.raw[pin["path"]])
        abi = self.abi
        self.assertEqual((abi["export_count"], abi["import_count"], abi["imports"]), (4, 0, []))
        self.assertEqual(abi["source_counts"], {"functions": 4, "blocks": 44, "instructions": 298})
        self.assertEqual(tuple(item["name"] for item in abi["exports"]), adapter.EXPORTS)
        for entry in abi["exports"]:
            self.assertEqual(entry["parameter_codes"], [7, 1, 1])
            self.assertEqual((entry["scalar_register_words"], entry["result_code"],
                              entry["effect_mask"], entry["metadata_contract"]), (4, 1, 14, 1))
            width, clear = reference.ENTRIES[entry["name"]]
            self.assertEqual((entry["unsigned_long_bits"], entry["unsigned_int_bits"],
                              entry["clear"]), (width, 32, clear))
        self.assertEqual(abi["expected_metadata_bytes"], 1312)
        self.assertEqual(abi["output"]["argument_index"], 0)
        self.assertEqual(abi["output"]["bytes"], "supplied bitmap view length")
        self.assertIs(abi["output"]["dynamic_bytes"], True)
        self.assertIs(abi["output"]["in_place"], True)
        self.assertEqual(abi["output"]["failure_return_u64"], {"invalid": str(reference.EINVAL)})
        self.assertIs(abi["input_is_readonly"], False)
        self.assertIs(abi["failure_preserves_entire_output_root"], True)
        self.assertFalse(abi["default_runtime_integrated"])
        self.assertEqual(abi["full_linux_acceptance"], "HOLD")
        self.assertEqual(abi["source_identity"], {
            "bytes": len(self.raw[abi["source"]]),
            "sha256": hashlib.sha256(self.raw[abi["source"]]).hexdigest(),
            "git_blob": git_blob(self.raw[abi["source"]])})
        original = ast.parse(self.raw["tests/test_linux_bitmap_range_v1.py"])
        self.assertEqual(sum(isinstance(node, ast.FunctionDef) and node.name.startswith("test_")
                             for node in ast.walk(original)), 20)
        plan = self.static["composition"](abi)
        self.assertEqual((plan["records"], plan["metadata_bytes"], plan["objects"]), (4, 1312, 1))
        self.assertEqual(self.native["expected_records"](self.subject), [
            [name, 2, [7, 1, 1], 1, 14, 4, 0, 1] for name in adapter.EXPORTS])
        for code in (False, 0, 5, 8):
            bad = deepcopy(abi)
            bad["exports"][0]["parameter_codes"][0] = code
            with self.assertRaises(AssertionError):
                self.static["composition"](bad)
        bad = deepcopy(abi)
        bad["exports"][0]["scalar_register_words"] = 5
        with self.assertRaises(AssertionError):
            self.static["composition"](bad)

    def test_02_all_original_fields_raw_words_buffers_and_order(self):
        self.assertEqual(len(self.original), 16300)
        self.assertEqual(len(self.cases), len(self.original))
        self.assertEqual(len({case["id"] for case in self.cases}), 16300)
        for original, case in zip(self.original, self.cases):
            self.assertEqual(set(original), {"label", "entry", "arguments"})
            self.assertEqual({key: case[key] for key in original}, original)
            self.assertEqual(case["id"], original["label"])
            self.assertEqual(case["entry"], original["entry"])
            self.assertEqual(case["origin"], "original-bitmap-range-source-corpus")
            self.assertIs(type(case["output_index"]), int)
            self.assertEqual(case["output_index"], 0)
            self.assertEqual(case["args"], original["arguments"])
            self.assertIs(type(case["args"][0]), bytearray)
            self.assertIs(type(case["args"][1]), int)
            self.assertIs(type(case["args"][2]), int)
            self.assertIsNot(case["arguments"][0], case["args"][0])
            self.assertIsNot(original["arguments"][0], case["args"][0])
            self.assertIsNot(original["arguments"][0], case["arguments"][0])
        self.assertEqual(Counter(case["entry"] for case in self.cases),
                         {name: 4075 for name in adapter.EXPORTS})
        for word_index in (1, 2):
            self.assertTrue(any(case["args"][word_index] > (1 << 32) for case in self.cases))
        for length in (0, 1, 4, 8, 4095, 4096, 4097):
            self.assertTrue(any(len(case["args"][0]) == length for case in self.cases))

    def test_03_original_per_bit_oracle_independent_integer_mask_and_ownership(self):
        for original, case in zip(self.original, self.cases):
            before = deepcopy(case)
            args = original["arguments"]
            expected = reference.expected(original["entry"], args[0], args[1], args[2])
            integer_result = interval_expected(original["entry"], args[0], args[1], args[2])
            self.assertEqual(integer_result, (expected["return"], expected["output"]))
            got, roots = adapter.expected(case)
            self.assertIs(type(got), int)
            self.assertEqual(got, expected["return"])
            self.assertEqual(roots, (bytearray(expected["output"]), args[1], args[2]))
            self.assertIsNot(roots[0], case["args"][0])
            self.assertEqual(case, before)
            if got:
                self.assertEqual(bytes(roots[0]), bytes(args[0]))

    def test_04_complete_eight_offset_synthetic_mutable_root_matrix(self):
        self.assertEqual(adapter.PLANNED_ALIGNMENTS, tuple(range(8)))
        self.assertEqual(OBSERVATIONS, [])
        statuses, exports = Counter(), Counter()
        for case in self.cases:
            for alignment in adapter.PLANNED_ALIGNMENTS:
                observation = synthetic_observation(case, alignment)
                statuses[check_synthetic(case, observation)] += 1
                exports[case["entry"]] += 1
                OBSERVATIONS.append(observation)
        self.assertEqual(len(OBSERVATIONS), 130400)
        self.assertEqual(sum(statuses.values()), 130400)
        self.assertEqual(set(statuses), {0, reference.EINVAL})
        self.assertEqual(exports, Counter({name: 32600 for name in adapter.EXPORTS}))
        self.assertEqual({item["offset"] for item in OBSERVATIONS}, set(range(8)))
        self.assertTrue(all(item["machine_calls"] == 0 for item in OBSERVATIONS))
        self.assertTrue(all(len(item["roots"]) == 1 for item in OBSERVATIONS))

    def test_05_all_original_six_field_goldens_at_eight_offsets(self):
        source = self.raw["tests/fixtures/linux_bitmap_range_v1/literal-goldens.py.txt"].decode()
        facts = literal(source, "GOLDENS")
        self.assertIs(type(facts), tuple)
        self.assertEqual(len(facts), 128)
        self.assertEqual(GOLDEN_OBSERVATIONS, [])
        for index, fact in enumerate(facts):
            self.assertIs(type(fact), tuple)
            self.assertEqual(len(fact), 6)
            entry, initial_hex, start, count, status, expected_hex = fact
            self.assertTrue(all(type(value) is str for value in (entry, initial_hex, expected_hex)))
            self.assertTrue(all(type(value) is int and 0 <= value <= MASK
                                for value in (start, count, status)))
            initial, final = bytes.fromhex(initial_hex), bytes.fromhex(expected_hex)
            self.assertEqual((initial.hex(), final.hex()), (initial_hex, expected_hex))
            case = row(entry, initial, start, count, label=f"golden/{index}")
            expected = reference.expected(entry, initial, start, count)
            self.assertEqual((expected["return"], expected["output"]), (status, final))
            self.assertEqual(interval_expected(entry, initial, start, count), (status, final))
            got, roots = adapter.expected(case)
            self.assertEqual((got, bytes(roots[0])), (status, final))
            for alignment in range(8):
                observation = synthetic_observation(case, alignment)
                self.assertEqual(check_synthetic(case, observation), status)
                GOLDEN_OBSERVATIONS.append(observation)
        self.assertEqual(len(GOLDEN_OBSERVATIONS), 1024)

    def test_06_unsigned_int_low32_aliases_in_both_word_width_profiles(self):
        highs = (1 << 32, 1 << 63, 0xFFFFFFFF00000000)
        for entry, (width, clear) in reference.ENTRIES.items():
            initial = b"\xab" + bytes((i * 17 + 83) & 255 for i in range(width // 8 * 3 - 1))
            low = row(entry, initial, 1, 5)
            status, low_args = adapter.expected(low)
            wanted = bytes([0x81 if clear else 0xBF]) + initial[1:]
            self.assertEqual((status, bytes(low_args[0])), (0, wanted))
            for high_start in highs:
                for high_count in highs:
                    case = row(entry, initial, high_start | 1, high_count | 5)
                    before = deepcopy(case)
                    got, args = adapter.expected(case)
                    self.assertEqual((got, bytes(args[0])), (0, wanted))
                    self.assertEqual(args[1:], (high_start | 1, high_count | 5))
                    self.assertEqual(case, before)
                    self.assertEqual(check_synthetic(case, synthetic_observation(case, 7)), 0)
                    observation = native_observation(case, 7)
                    self.native["validate_observation"](case, 7, observation, self.subject)
                    for index in (1, 2):
                        changed = changed_at(observation, ("arguments", index, "word"),
                                             case["args"][index] & 0xFFFFFFFF)
                        self.assertNotEqual(typed_value(changed), typed_value(observation))
                        with self.assertRaises(AssertionError):
                            self.native["validate_observation"](case, 7, changed, self.subject)
            for count in (0, 1 << 32, 1 << 63, 0xFFFFFFFF00000000):
                empty = row(entry, b"", MASK, count)
                self.assertEqual(adapter.expected(empty), (0, empty["args"]))

    def test_07_capture_zero_wide_interval_and_complete_word_extent_order(self):
        for entry, (width, clear) in reference.ENTRIES.items():
            unit = width // 8
            for length in (0, 1, unit, 4096):
                for start in (0, 32768, 0xFFFFFFFF, MASK):
                    case = row(entry, bytes([90]) * length, start, 1 << 63)
                    self.assertEqual(adapter.expected(case), (0, case["args"]))
            for count in (0, 1 << 32, 1, MASK):
                case = row(entry, bytes([90]) * 4097, MASK, count)
                self.assertEqual(adapter.expected(case), (reference.EINVAL, case["args"]))
            for start, count in ((0xFFFFFFFF, 1), (0xFFFFFFFF, 0xFFFFFFFF),
                                 (1 << 31, 1 << 31), (32768, 1), (1, 32768)):
                case = row(entry, bytes([195]) * 4096, start, count)
                self.assertEqual(adapter.expected(case), (reference.EINVAL, case["args"]))
            for start, count in ((0, 1), (width - 1, 1), (width - 1, 2),
                                 (width, 1), (2 * width - 1, 2), (32767, 1)):
                end = start + count
                needed = ((end + width - 1) // width) * unit
                for length in (needed - 1, needed, needed + 1):
                    initial = bytes((index * 73 + 17) & 255 for index in range(length))
                    case = row(entry, initial, start, count)
                    got, args = adapter.expected(case)
                    expected_status = 0 if length >= needed and length <= 4096 else reference.EINVAL
                    self.assertEqual(got, expected_status)
                    self.assertEqual((got, bytes(args[0])),
                                     interval_expected(entry, initial, start, count))
                    if got:
                        self.assertEqual(bytes(args[0]), initial)
                    else:
                        self.assertEqual(bytes(args[0])[needed:], initial[needed:])
                        self.assertEqual(args[1:], (start, count))
            initial = bytes([165]) * 4096
            case = row(entry, initial, 0, 32768)
            status, args = adapter.expected(case)
            self.assertEqual((status, bytes(args[0])),
                             (0, bytes([0 if clear else 255]) * 4096))
            for start, count in ((0, 7), (7, 1), (7, 2), (8, 7), (31, 2),
                                 (63, 2), (1, 32766), (32767, 1)):
                case = row(entry, initial, start, count)
                status, args = adapter.expected(case)
                self.assertEqual(status, 0)
                old_word, new_word = int.from_bytes(initial, "little"), int.from_bytes(args[0], "little")
                mask = ((1 << count) - 1) << start
                self.assertEqual((old_word ^ new_word) & ~mask, 0)
                self.assertEqual(new_word & mask, 0 if clear else mask)

    def test_08_every_refused_view_preserves_complete_root_and_guards(self):
        for entry, (width, clear) in reference.ENTRIES.items():
            unit = width // 8
            rejected = [(bytes([165]) * length, 0, 1) for length in range(unit)]
            rejected += [(bytes([195]) * length, start, count)
                         for length in (0, unit, 4096)
                         for start, count in ((0xFFFFFFFF, 1), (0xFFFFFFFF, 2),
                                              (0xFFFFFFFF, 32768), (0xFFFFFFFF, 0xFFFFFFFF),
                                              (32768, 1), (1, 32768), (32767, 2),
                                              (1 << 31, 1 << 31))]
            rejected += [(bytes([90]) * 4097, MASK, count) for count in (0, 1, 1 << 32)]
            rejected += [(bytes([165]) * (2 * unit - 1), width, 1)]
            for index, (initial, start, count) in enumerate(rejected):
                case = row(entry, initial, start, count, label=f"refused/{entry}/{index}")
                before = deepcopy(case)
                self.assertEqual(adapter.expected(case), (reference.EINVAL, case["args"]))
                self.assertEqual(case, before)
                for alignment in (0, 7):
                    observation = synthetic_observation(case, alignment)
                    self.assertEqual(check_synthetic(case, observation), reference.EINVAL)
                    self.assertEqual(observation["roots"][0]["before_hex"],
                                     observation["roots"][0]["after_hex"])
                    native = native_observation(case, alignment)
                    total = self.native["validate_observation"](case, alignment, native, self.subject)
                    self.assertEqual(total, 64 + alignment + len(initial))
                    self.assertEqual(native["roots"][0]["before_hex"], native["roots"][0]["after_hex"])

    def test_09_clone_ownership_and_strict_full_u64_carriers(self):
        shared = bytearray(b"\xababcdefg")
        args = (memoryview(shared), (1 << 63) | 1, (1 << 32) | 5)
        cloned, before = adapter.clone_args(args), bytes(shared)
        self.assertEqual(cloned, (bytearray(before), args[1], args[2]))
        shared[:] = b"x" * len(shared)
        self.assertEqual(bytes(cloned[0]), before)
        cloned[0][0] ^= 1
        self.assertEqual(bytes(shared), b"x" * len(shared))
        for bad in (False, True, -1, 1 << 64, 0.0, 1.0, "8", None):
            for index in (1, 2):
                arguments = [bytes(8), 1, 5]
                arguments[index] = bad
                with self.subTest(index=index, value=repr(bad)), self.assertRaises(ValueError):
                    adapter.clone_args(arguments)
        invalid_views = ("bytes", [1, 2], 3, None,
                         memoryview(b"12345678")[::2],
                         memoryview(b"12345678").cast("B", shape=[2, 4]),
                         memoryview(b"12345678").cast("b"))
        for bad in invalid_views:
            with self.subTest(kind=type(bad).__name__), self.assertRaises(ValueError):
                adapter.clone_args((bad, 0, 1))
        for arguments in (None, (), (b"", 0), (b"", 0, 1, 2), {0: b"", 1: 0, 2: 1}):
            with self.assertRaises(ValueError):
                adapter.clone_args(arguments)
        self.assertEqual(adapter.clone_args((bytes(4097), MASK, MASK)),
                         (bytearray(4097), MASK, MASK))
        valid = {"label": "strict-original", "entry": adapter.EXPORTS[0],
                 "arguments": (bytearray(8), 0, 1)}
        invalid = [None, [], {**valid, "extra": 0}, {**valid, "label": ""},
                   {**valid, "label": 0}, {**valid, "entry": 0},
                   {**valid, "entry": "missing"}, {**valid, "arguments": list(valid["arguments"])}]
        for original in invalid:
            with mock.patch.object(source_cases, "selected_cases", return_value=iter((original,))):
                with self.assertRaises(ValueError):
                    adapter.selected_cases()

    def test_10_malformed_oracle_records_cannot_publish_output(self):
        entry = adapter.EXPORTS[0]
        good = row(entry, b"\xab1234567", 1, 5)
        for replacement in (None, (), {"entry": "other", "output_index": 0, "args": good["args"]},
                            {**good, "entry": 0}, {**good, "entry": []},
                            {**good, "output_index": False}, {**good, "output_index": 0.0},
                            {**good, "output_index": 1}):
            with self.assertRaises(ValueError):
                adapter.expected(replacement)
        final = b"\xbf" + bytes(good["args"][0])[1:]
        valid = {"return": 0, "output": final}
        invalid = [None, (), {"return": 0}, {**valid, "extra": 0}]
        invalid += [{**valid, "return": value} for value in (False, 0.0, -22, 1 << 64, 1)]
        invalid += [{**valid, "output": value} for value in
                    (bytearray(final), final[:-1], final + b"\0", None, final.hex())]
        invalid += [{"return": reference.EINVAL, "output": final}]
        before = deepcopy(good)
        for answer in invalid:
            with mock.patch.object(reference, "expected", return_value=answer):
                with self.assertRaises(ValueError):
                    adapter.expected(good)
            self.assertEqual(good, before)
        large = row(entry, bytes(4097), 0, 0)
        with mock.patch.object(reference, "expected",
                               return_value={"return": 0, "output": bytes(4097)}):
            with self.assertRaises(ValueError):
                adapter.expected(large)
        self.assertEqual(large["args"][0], bytearray(4097))
        with mock.patch.object(reference, "expected", side_effect=RuntimeError("model sentinel")):
            with self.assertRaisesRegex(RuntimeError, "model sentinel"):
                adapter.expected(good)
        self.assertEqual(good, before)

    def test_11_complete_original_author_literals_and_discovery_lock(self):
        lock_path = "compatibility/native-linux-bitmap-range-v1-linux-source-lock.json"
        self.assertEqual(self.lock["commit"], self.lock["linux"]["commit"])
        self.assertEqual(self.lock["commit"], self.abi["linux_reference"]["commit"])
        self.assertEqual(self.lock["commit"], "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d")
        self.assertEqual(self.abi["linux_reference"]["lock"], lock_path)
        self.assertEqual(literal(self.author, "LINUX_LOCK_BYTES").encode(), self.raw[lock_path])
        self.assertEqual(literal(self.author, "ABI_BYTES").encode(),
                         self.raw["compatibility/native-linux-bitmap-range-v1-abi.json"])
        self.assertEqual(literal(self.author, "PUBLIC_SOURCE").encode(),
                         self.raw["src/linux_bitmap_range_v1.hepta"])
        self.assertEqual(tuple(literal(self.author, "EXPORTS")), adapter.EXPORTS)
        self.assertEqual(tuple(name for name, _, _ in source_cases.ENTRIES), adapter.EXPORTS)
        self.assertEqual(tuple(reference.ENTRIES), adapter.EXPORTS)

    def test_12_complete_thirty_two_pins_and_twenty_six_linux_files(self):
        pins = tuple(json_literal(self.author, "PINS"))
        self.assertEqual(adapter.AUTHOR_DATA_PINS, pins)
        self.assertEqual(len(pins), 32)
        self.assertEqual(len({pin["path"] for pin in pins}), 32)
        linux = {pin["path"]: pin for pin in pins if pin["path"].startswith("tests/linux_reference/")}
        self.assertEqual(len(linux), 26)
        self.assertEqual(len(self.lock["files"]), 26)
        self.assertEqual({item["local_path"] for item in self.lock["files"]}, set(linux))
        for item in self.lock["files"]:
            self.assertEqual(item["commit"], self.lock["commit"])
            for field in ("bytes", "sha256", "git_blob", "mode"):
                self.assertEqual(item[field], linux[item["local_path"]][field])
        before = {pin["path"]: read_frozen(pin) for pin in pins}
        self.assertEqual(adapter.author_data_paths(ROOT, component="bitmap_range"),
                         {ROOT / pin["path"] for pin in pins})
        self.assertEqual({pin["path"]: read_frozen(pin) for pin in pins}, before)

    def test_13_path_identity_refusals_and_other_component_empty_branch(self):
        class UnreadableRoot:
            def __fspath__(self):
                raise AssertionError("other component converted a root")
        self.assertEqual(adapter.author_data_paths(UnreadableRoot(), component="values"), set())
        self.assertEqual(adapter.author_data_paths(UnreadableRoot(), component=None), set())
        # The bounded outer supplies TMPDIR within its fresh allowed evidence root.
        with tempfile.TemporaryDirectory(prefix="bitmap-range-pin-",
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

    def test_14_private_four_edits_full_parent_and_actual_pure_validators(self):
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
        self.assertNotIn("bitmap_range", old_components)
        self.assertEqual(new_components.pop("bitmap_range"), "linux_bitmap_range_v1")
        self.assertEqual(new_components, old_components)
        old_corpus, new_corpus = literal(parent, "CORPUS_MODULES"), literal(candidate, "CORPUS_MODULES")
        self.assertEqual(new_corpus.pop("bitmap_range"),
                         ("linux_bitmap_range_native_cases", "linux_bitmap_range_native_cases"))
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
        self.assertIn('if subject["name"] == "bitmap_range":', new_functions["source_paths"])
        self.assertEqual(self.native["campaign_alignments"](self.subject), tuple(range(8)))
        self.assertEqual(self.native["validate_cases"](self.subject), list(self.cases))
        self.assertEqual(git_blob(self.fixture("linux_time64_native_static.py.txt").encode()),
                         proposal["unchanged_static_git"])
        self.assertTrue(proposal["guarded_root_complete_unchanged"])
        self.assertTrue(proposal["strict_observer_complete_unchanged"])
        self.assertFalse(proposal["shared_files_modified"] or proposal["main_modified"])
        self.assertEqual(proposal["new_processes"], 0)
        checked = 0
        for entry, (width, clear) in reference.ENTRIES.items():
            initial = b"\xab" + bytes([85]) * (width // 8 * 3 - 1)
            for case in (row(entry, initial, 1, 5),
                         row(entry, b"", MASK, 1 << 63),
                         row(entry, b"", 0, 1)):
                for alignment in range(8):
                    observation = native_observation(case, alignment)
                    total = self.native["validate_observation"](case, alignment, observation, self.subject)
                    self.assertEqual(total, 64 + alignment + len(case["args"][0]))
                    self.assertEqual(len(observation["roots"]), 1)
                    self.assertEqual(observation["arguments"],
                                     self.native["encoded_arguments"](case["args"]))
                    checked += 1
        self.assertEqual(checked, 96)

    def test_15_strict_synthetic_and_generic_json_refusals(self):
        self.assertEqual(REFUSAL_OBSERVATIONS, [])
        self.assertEqual(DOMAIN_OBSERVATIONS, [])
        case = row(adapter.EXPORTS[0], b"\xab12345678901",
                   (1 << 63) | 1, (1 << 32) | 5)
        baseline = synthetic_observation(case, 7)
        self.assertEqual(check_synthetic(case, baseline), 0)
        mutants = synthetic_mutations(baseline)
        self.assertEqual(len(mutants), 70)
        self.assertEqual(len({name for name, _ in mutants}), 70)
        for name, changed in mutants:
            self.assertNotEqual(typed_value(changed), typed_value(baseline))
            with self.subTest(name=name), self.assertRaises(AssertionError):
                check_synthetic(case, changed)
            REFUSAL_OBSERVATIONS.append({"name": name, "kind": "synthetic-record-refusal",
                                         "before": baseline, "mutation": changed,
                                         "machine_calls": 0})
        self.assertEqual(len(REFUSAL_OBSERVATIONS), 70)
        for entry, (width, clear) in reference.ENTRIES.items():
            initial = b"\xab" + bytes([85]) * (width // 8 * 3 - 1)
            for start in (0, 1):
                case = row(entry, initial, start, 1, label=f"json-types/{entry}/{start}")
                baseline = native_observation(case, 7)
                self.native["validate_observation"](case, 7, baseline, self.subject)
                mutants = native_mutations(baseline)
                self.assertEqual(len(mutants), 72)
                self.assertEqual(len({name for name, _ in mutants}), 72)
                for name, changed in mutants:
                    self.assertNotEqual(typed_value(changed), typed_value(baseline))
                    encoded = json.dumps(changed, separators=(",", ":"), allow_nan=False)
                    decoded = json.loads(encoded)
                    self.assertEqual(typed_value(decoded), typed_value(changed))
                    with self.subTest(entry=entry, start=start, name=name), self.assertRaises(AssertionError):
                        self.native["validate_observation"](case, 7, decoded, self.subject)
                    DOMAIN_OBSERVATIONS.append({
                        "name": name, "kind": "current-native-validator-json-refusal",
                        "id": case["id"], "entry": entry, "before": baseline,
                        "mutation": decoded, "refused": True, "machine_calls": 0})
        self.assertEqual(len(DOMAIN_OBSERVATIONS), 576)

    def test_16_complete_parent_inverses_and_bounded_import_graph(self):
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
        self.assertEqual(identity(controls_parent.encode()), controls_proof["parent_identity"])
        self.assertEqual(identity(controls.encode()), controls_proof["current_identity"])
        self.assertEqual(apply_edits(controls_parent, controls_proof["edits"]), controls)
        self.assertEqual(apply_edits(controls, controls_proof["edits"], reverse=True), controls_parent)
        old_functions, new_functions = functions(controls_parent), functions(controls)
        self.assertEqual(len(controls_proof["unchanged_helpers"]), 12)
        for name in controls_proof["unchanged_helpers"]:
            self.assertEqual(new_functions[name], old_functions[name], name)
        for text, expected in (
                (self.adapter_source, {"__future__", "hashlib", "json", "pathlib", "stat",
                                       "linux_bitmap_range_v1_cases", "linux_bitmap_range_v1_reference"}),
                (controls, {"__future__", "ast", "collections", "copy", "hashlib", "json", "re",
                            "pathlib", "stat", "tempfile", "unittest",
                            "linux_bitmap_range_native_cases", "linux_bitmap_range_v1_cases",
                            "linux_bitmap_range_v1_reference"})):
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
        self.assertEqual(adapter.COMPONENT, "bitmap_range")
        self.assertEqual(adapter.EXPORTS, tuple(reference.ENTRIES))
        self.assertEqual(adapter.PLANNED_ALIGNMENTS, tuple(range(8)))
        doc = self.raw[DOC].decode()
        for phrase in ("130,400", "16,300", "1,312", "32 author", "26 are",
                       "BUILD/HOST/SAVED", "remain unexecuted", "72 JSON"):
            self.assertIn(phrase, doc)


if __name__ == "__main__":
    unittest.main()
