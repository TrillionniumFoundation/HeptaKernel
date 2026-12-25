#!/usr/bin/env python3
"""Pure data/ABI controls for the bounded one-arena bitmap-cut ordinary adapter.

The complete SOURCE20/typed VM stay immutable source data. Only this adapter,
the original corpus and the independent original reference are imported.
Named existing pure validators are copied from fixed ASTs; no compiler,
loader, ctypes, source VM, machine allocation or native call is executed.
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
import linux_bitmap_cut_native_cases as adapter
import linux_bitmap_cut_v1_cases as source_cases
import linux_bitmap_cut_v1_reference as reference

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = "tests/fixtures/linux_bitmap_cut_native_adapter/"
DOC = "docs/native-linux-bitmap-cut-native-adapter.md"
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
    "path": "compatibility/native-linux-bitmap-cut-v1-abi.json",
    "bytes": 9154,
    "sha256": "d871dff35140246b3813deb4643225c0d3d1816c69e83f765e84c1d84e5cc285",
    "git_blob": "d8d52793b8d3998a1e45e39acf9b15b189d2eb21",
    "mode": 420
  },
  {
    "path": "compatibility/native-linux-bitmap-cut-v1-linux-source-lock.json",
    "bytes": 16551,
    "sha256": "bec7dcc240ee0be5e9bc446ce6a5717da92d7e77be4245cf4948c9a600ab62f1",
    "git_blob": "f546de1788e01fdc778f3bd4b3a689a65e0b1cbe",
    "mode": 420
  },
  {
    "path": "docs/native-linux-bitmap-cut-native-adapter.md",
    "bytes": 8600,
    "sha256": "6be120ae133b07751872026964751c2491e9347b2414f200f0741bb5d99d0fa7",
    "git_blob": "ba0ac3fd7c1a58256d67e587e90b73060525f028",
    "mode": 420
  },
  {
    "path": "docs/native-linux-bitmap-cut-v1.md",
    "bytes": 10169,
    "sha256": "f944f149b6c76bee7fba05ff176b2bf2ac414775dc7c609b123652e302a6c4f3",
    "git_blob": "913186cafcd6103ae7d60118b0800abdd8b0b106",
    "mode": 420
  },
  {
    "path": "src/linux_bitmap_cut_v1.hepta",
    "bytes": 58951,
    "sha256": "17d6b4a1ee84ee88ab4f84e7327e6ca0042da316b56bbc509d25eb4dac9f92b4",
    "git_blob": "b69a61da93cf3d7e438ecd3a87c8aca5ef0236b1",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_cut_native_adapter/adapter-whole-inverse.json",
    "bytes": 30685,
    "sha256": "2cf4b0f6ea05a3a3fda8779923fb05a0fa78d235d5738c185a32e41f4bea9d53",
    "git_blob": "f3fdd19ca1397d57aa3e4aa4f377a3a6562a5eb2",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_cut_native_adapter/linux_bitmap_range_native_cases.py.txt",
    "bytes": 13847,
    "sha256": "790c5e81c2bc34ae32df0bae9f1340af6c83a01715c7d5f49f75d984786a18c8",
    "git_blob": "6e924a6944df366d544104fff91412afb042f5da",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_cut_native_adapter/linux_time64_native.private.py.txt",
    "bytes": 57124,
    "sha256": "38cf2bd54c09d1d5ea80a895685e9f865e1bb23076d8076699f70316fbc07452",
    "git_blob": "68c9fd969757a58eb657c40eae95c78b3522846b",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_cut_native_adapter/linux_time64_native.shared27.py.txt",
    "bytes": 56783,
    "sha256": "bb1718c3fcfc35f97ce7df17b026deb9c5b04e38581cd811342b583f7331e42c",
    "git_blob": "435acc7f033cf04a27fc9eb84ff0b14dd9310d4c",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_cut_native_adapter/linux_time64_native_static.py.txt",
    "bytes": 31673,
    "sha256": "a06dee6b3b442c1d397d1dbb2897a961c08568b97fc97eb07c450d89127ceb07",
    "git_blob": "8ee2dcae191015a71a8301a4559e853da09a16a6",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_cut_native_adapter/private-runner-proposal.json",
    "bytes": 3420,
    "sha256": "01fe6f82cdf89cf735c5684fab119b9d065c52def8cdaac526bd17e3138c3cf5",
    "git_blob": "04ccc679c678df947719c7398a45f36db4d77feb",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_cut_native_adapter/test_linux_bitmap_range_native_cases.py.txt",
    "bytes": 66065,
    "sha256": "8b85b6dd8ec5386fa5e1a55f48207ae7c4d6caf1cc7d15db21f851b28cd505ec",
    "git_blob": "e67bcdb482d81a7585415f9d19a75061668c46ec",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_cut_v1/author-whole-inverse.json",
    "bytes": 193733,
    "sha256": "eee53a2ebfe9d58db21f59ccb68ec1cb902f7c36d59dd960a90e1595da3bf53e",
    "git_blob": "f36ca2d160c05edd2ca0cde3c0d16075dd2bec8f",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_cut_v1/controls-whole-inverse.json",
    "bytes": 133144,
    "sha256": "70c9c8c116edbc7b9c5bdf57a175f9e86116af3b1b592ddff0cfa85bc7048441",
    "git_blob": "3c62da4954432cc7c87bdd0b0f545264dd3dd64c",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_cut_v1/hia-text-builder.js.txt",
    "bytes": 15091,
    "sha256": "a612ae4f53bf8b93e0523960cb72733855e8341fe7f41abd9825ef57e049d5fc",
    "git_blob": "dda6544dd8284a37df9be28b17127301cc23c36f",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_cut_v1/hia-whole-inverse.json",
    "bytes": 85249,
    "sha256": "008960b47337f4b9e125c2e4ba1c92f82cfacd788ff781dfa381883582bdbaff",
    "git_blob": "a9f957bfd0048bda4886d1c84c882887043841b1",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_cut_v1/independent-literal-proof.json",
    "bytes": 33928,
    "sha256": "cd982fa15f38fe4bdba8b56d421da04b9545a812c8bd1a5183b58113d36c1341",
    "git_blob": "7abcfbdafe51c3d452ae28df03a69ca0df191551",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_cut_v1/literal-goldens.py.txt",
    "bytes": 39046,
    "sha256": "05665ed8e62805f2c38407e663aa115cec010147efcc3ac24e2d04518f32e896",
    "git_blob": "e63add19464bbfa509a4a93d7b43200c4f4a5806",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_cut_v1/parent-range-author.py.txt",
    "bytes": 66654,
    "sha256": "adee2f27061e740f92eaa352f898f2cc82117547a2846e4478544daeca71a4e5",
    "git_blob": "058651fc2cff9450af0f3d4ff68cd4f464f59714",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_cut_v1/parent-range-controls.py.txt",
    "bytes": 73921,
    "sha256": "b7d7ea01e2c31884c558c4e535e4aa18d213d6410cd44114be1662a5a03d530b",
    "git_blob": "7d1c77b05bf7abc67cab887f115eb78d33a169b5",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_cut_v1/parent-range-typed.py.txt",
    "bytes": 18211,
    "sha256": "d08f024dd4c63c724ed25b0cccd8110b052456d9e063c1272c0beaa2079bd872",
    "git_blob": "8a41eb6719921261daa3bd8aaf44a027bc8e29df",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_cut_v1/parent-shift.hepta.txt",
    "bytes": 23641,
    "sha256": "c3cdecdc9137f782cfe2b4c615688dc500e84bf3dd58dbd376b96258f2d28667",
    "git_blob": "238ceb0ab9612b339af359194596fa02ebc8c042",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_cut_v1/parser-refusals.json",
    "bytes": 10012,
    "sha256": "bf357404e38687e817d01b4febae527e49d3a188cf291c9bbf0eb852689c9d86",
    "git_blob": "aeea5dcd3e8a3138385fad40fcba3687a3d853d9",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_cut_v1/semantic-mutants.json",
    "bytes": 64535,
    "sha256": "291c905b596103606e879f87aeb29cb34a09a6d9e4308333803424278931c855",
    "git_blob": "d1a3f4614e019552b4fa51e961d210d7aa0f4f24",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_cut_v1/static-core-proof.json",
    "bytes": 483693,
    "sha256": "52c4574b94cc057c3d3b00abbd6226850e0a58616c71c6929c03fbe79e623e27",
    "git_blob": "2e8321d60c8f7035eb718e52e7dab3141254bc03",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_bitmap_cut_v1/typed-whole-inverse.json",
    "bytes": 3576,
    "sha256": "5d416340dc77ba3708df91467fefa7c860802a4e1be78edd99bd44b8a8a1010b",
    "git_blob": "35e9319f8469d2dda316cdac1c187ad7d1b5fa27",
    "mode": 420
  },
  {
    "path": "tests/linux_bitmap_cut_v1_cases.py",
    "bytes": 6292,
    "sha256": "b57e7d1db20a9383adabbe85142a40cfe9f4e6b0e62fc4503c5502bf37380022",
    "git_blob": "d2eae33891c9255ee4179637a0d91c66464d0f64",
    "mode": 420
  },
  {
    "path": "tests/linux_bitmap_cut_v1_reference.py",
    "bytes": 4404,
    "sha256": "1710b00f1ec78fb6a1c2eed7807801d7ea8fe1e968464c939346f42d1578fb63",
    "git_blob": "e10359f720a8d044118bdcaca36612778d20838f",
    "mode": 420
  },
  {
    "path": "tests/linux_bitmap_cut_v1_text.py",
    "bytes": 18447,
    "sha256": "9b0111805dc4e3f06f8e9454c19dc2c1792218082182fb08675256bbefc831ad",
    "git_blob": "998cacf64d6a908de2e87c04b81bcb6ddb0801c5",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/arch/x86/include/uapi/asm/bitsperlong.h",
    "bytes": 321,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/asm-generic/bitsperlong.h",
    "bytes": 1466,
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b",
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/asm-generic/int-ll64.h",
    "bytes": 863,
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a",
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/linux/align.h",
    "bytes": 139,
    "sha256": "4da2b94e368dab1745dc81e83bd29f580c6620e4f3fa19c871a77b10c31bee36",
    "git_blob": "55debf105a5d610c592e5c53a4153018ea1ae2c6",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/linux/bitmap.h",
    "bytes": 31839,
    "sha256": "394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f",
    "git_blob": "7df1573a409c3c4959d119c337672965e27d5102",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/linux/bitops.h",
    "bytes": 10494,
    "sha256": "fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209",
    "git_blob": "657eab2725ceff50516fd807458620c5ea5a1b86",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/linux/bits.h",
    "bytes": 2901,
    "sha256": "6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c",
    "git_blob": "b7509f15718e620d5508040e84c456c9ce96618f",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/linux/const.h",
    "bytes": 100,
    "sha256": "17aaf8663019f1988881952a031fa12aefa9127af9ea1d546202af632b2f0adf",
    "git_blob": "81b8aae5a8559c9fabf0665c48d8e8659db4f239",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/linux/errno.h",
    "bytes": 1481,
    "sha256": "e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6",
    "git_blob": "8b0c754bab02562b28ac7e7a539c7652764cdbb7",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/linux/string.h",
    "bytes": 19201,
    "sha256": "4dbc380b35f81d4e3992abae48fbb23b4f392fd28f633d0d96114be166d5dfd5",
    "git_blob": "5702daca4326b7ebbfcecf6a84f710fe75ef8542",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/linux/types.h",
    "bytes": 7039,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6",
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/uapi/asm-generic/bitsperlong.h",
    "bytes": 1107,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6",
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/uapi/asm-generic/errno-base.h",
    "bytes": 1612,
    "sha256": "2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c",
    "git_blob": "9653140bff92dd2ee5a261a66dfe6c5687c3e956",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/uapi/asm-generic/errno.h",
    "bytes": 5826,
    "sha256": "66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be",
    "git_blob": "bd78e69e0a43f190dffb9870e9cc68d5391f2b8d",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/uapi/asm-generic/int-ll64.h",
    "bytes": 879,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc",
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/uapi/asm-generic/types.h",
    "bytes": 248,
    "sha256": "e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35",
    "git_blob": "7ad4dd01b8bf06ea32de159e04ab96bf2396dec0",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/uapi/linux/const.h",
    "bytes": 2185,
    "sha256": "806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855",
    "git_blob": "565f309b9df8b158b8c5f91ccec25b55e957480d",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/uapi/linux/errno.h",
    "bytes": 23,
    "sha256": "a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261",
    "git_blob": "70f2bd34e3354bc551ae6d0481f752c642ad6a40",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/uapi/linux/types.h",
    "bytes": 2035,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd",
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/vdso/align.h",
    "bytes": 551,
    "sha256": "8e7ce9486c193d4a46395d4f14d56c01a0f9e06e95fd4d5bdd9b35a236d98ff8",
    "git_blob": "02dd8626b5c5aa59d2ee0b15799b6e9adb343f65",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/include/vdso/const.h",
    "bytes": 196,
    "sha256": "063bec23979bceeb3207d1778776bd86eb44d0f5dd6e30b2b4c39cedc2e32490",
    "git_blob": "94b385ad438d3c0e1f120c89a9147cdbac1166b3",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/lib/bitmap.c",
    "bytes": 27989,
    "sha256": "6d4ec405b29e5392f5bbbc5d2314f2dd4e9a68c7aede1d0cbd6e1ed60882fa56",
    "git_blob": "ed685127a1073b175f8a15352b59749b790dd8d4",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/bitmap_cut_locked/lib/string.c",
    "bytes": 18566,
    "sha256": "708fd782a7c09e0b04b2eafa87007004ffb81283e0ac37941f59738a9288f497",
    "git_blob": "a3778d5aab4afd2a1f1449ef8984ee6e33d8d56c",
    "mode": 420
  },
  {
    "path": "tests/test_linux_bitmap_cut_v1.py",
    "bytes": 53744,
    "sha256": "24ce3704378dfb3a1b43d11c4e4df5b1ff56953a8cbffd4a2f5825254fa043d0",
    "git_blob": "03d67d63931f5a05797d4d4c9420723a5ff4fcb1",
    "mode": 420
  },
  {
    "path": "tools/author_linux_bitmap_cut_v1.py",
    "bytes": 115780,
    "sha256": "0d5d8026a4f7b2aefc61b76a7f1873134b36171cd2ea8c084b5f90de8ff35271",
    "git_blob": "b5e57b8aeb024b1a4195cb6d982bc09143fa449f",
    "mode": 420
  }
]'''))
ALL_INPUT_PATHS = tuple(sorted([pin["path"] for pin in FROZEN_INPUTS] + [
    "tests/linux_bitmap_cut_native_cases.py",
    "tests/test_linux_bitmap_cut_native_cases.py",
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


def row(entry, arena, packed, first, cut, nbits, label="independent"):
    return {"id": label, "entry": entry, "output_index": 0,
            "args": adapter.clone_args((arena, packed, first, cut, nbits))}


def bit_expected(entry, initial, packed, raw_first, raw_cut, raw_nbits):
    """Independent bit-addressed model; no oracle, layout, HIA or VM execution."""
    width = 32 if entry == "native_linux_bitmap_cut32_v1" else 64
    assert entry in ("native_linux_bitmap_cut32_v1", "native_linux_bitmap_cut64_v1")
    before = bytes(initial)
    source, destination = packed % (1 << 32), packed // (1 << 32)
    first, cut, nbits = (value % (1 << 32) for value in (raw_first, raw_cut, raw_nbits))
    unit = width // 8
    extent = ((nbits + width - 1) // width) * unit
    first_byte, remainder = (first // width) * unit, first % width
    gates = (len(before) <= 8192, nbits <= 32768,
             source <= len(before), destination <= len(before),
             extent <= len(before) - source, extent <= len(before) - destination,
             first_byte + unit <= len(before) - destination,
             remainder == 0 or first_byte + unit <= len(before) - source)
    if not all(gates):
        return reference.EINVAL, before
    def bit(data, position):
        return (data[position // 8] >> (position % 8)) & 1
    def put(data, position, value):
        mask = 1 << (position % 8)
        if value:
            data[position // 8] |= mask
        else:
            data[position // 8] &= 255 ^ mask
    keep = tuple(bit(before, (source + first_byte) * 8 + index)
                 for index in range(remainder))
    result = bytearray(before)
    for index in range(extent):
        result[destination + index] = before[source + index]
    if first_byte < extent and cut:
        copied = bytes(result)
        suffix = (extent - first_byte) * 8
        for index in range(suffix):
            wanted = index + cut
            value = bit(copied, (destination + first_byte) * 8 + wanted) if wanted < suffix else 0
            put(result, (destination + first_byte) * 8 + index, value)
    for index, value in enumerate(keep):
        put(result, (destination + first_byte) * 8 + index, value)
    return 0, bytes(result)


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
            "packed_offsets": args[1], "raw_first": args[2], "raw_cut": args[3],
            "raw_nbits": args[4], "arena_hex": before.hex(), "output_index": 0,
            "result": status, "roots": [root], "machine_calls": 0}


def check_synthetic(case, observation):
    """Check every arena/guard byte and exact raw-word/container JSON types."""
    assert type(observation) is dict
    assert set(observation) == {"kind", "id", "entry", "offset", "packed_offsets",
                                "raw_first", "raw_cut", "raw_nbits", "arena_hex",
                                "output_index", "result", "roots", "machine_calls"}
    args = adapter.clone_args(case["args"])
    assert type(observation["kind"]) is str and observation["kind"] == "synthetic-adapter-data"
    assert type(observation["id"]) is str and observation["id"] == case["id"]
    assert type(observation["entry"]) is str and observation["entry"] == case["entry"]
    assert type(observation["offset"]) is int and observation["offset"] in range(8)
    alignment = observation["offset"]
    for field, index in (("packed_offsets", 1), ("raw_first", 2), ("raw_cut", 3), ("raw_nbits", 4)):
        assert type(observation[field]) is int and 0 <= observation[field] <= MASK
        assert observation[field] == args[index]
    assert type(observation["arena_hex"]) is str
    assert observation["arena_hex"] == bytes(args[0]).hex()
    assert type(observation["output_index"]) is int and observation["output_index"] == 0
    assert type(observation["machine_calls"]) is int and observation["machine_calls"] == 0
    status, after = reference.expected(case["entry"], args[0], *args[1:])
    assert type(observation["result"]) is int and observation["result"] == status
    assert 0 <= observation["result"] <= MASK
    roots = observation["roots"]
    assert type(roots) is list and len(roots) == 1
    root = roots[0]
    assert type(root) is dict and set(root) == {
        "index", "view_offset", "length", "before_hex", "after_hex"}
    assert type(root["index"]) is int and root["index"] == 0
    assert type(root["view_offset"]) is int and root["view_offset"] == 32 + alignment
    before = bytes(args[0])
    assert type(root["length"]) is int and root["length"] == len(before)
    prefix, suffix = guard(0, 0, 32 + alignment), guard(0, 1, 32)
    assert type(root["before_hex"]) is str and type(root["after_hex"]) is str
    assert root["before_hex"] == (prefix + before + suffix).hex()
    assert root["after_hex"] == (prefix + after + suffix).hex()
    return status


def native_observation(case, alignment):
    """Synthetic address tokens for data validation; no allocation or native call."""
    status, after = reference.expected(case["entry"], case["args"][0], *case["args"][1:])
    before = bytes(case["args"][0])
    prefix, suffix = guard(0, 0, 32 + alignment), guard(0, 1, 32)
    allocation = 0x400000
    root = {"index": 0, "allocation_address": allocation,
            "address": allocation + len(prefix),
            "before_hex": (prefix + before + suffix).hex(),
            "after_hex": (prefix + after + suffix).hex()}
    return {"id": case["id"], "entry": case["entry"], "alignment": alignment,
            "result": status,
            "arguments": [{"hex": before.hex()}] + [{"word": word} for word in case["args"][1:]],
            "roots": [root]}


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
    for field in ("packed_offsets", "raw_first", "raw_cut", "raw_nbits"):
        for suffix, value in (("bool", bool(baseline[field])),
                              ("float", float(baseline[field])),
                              ("masked", baseline[field] & 0xFFFFFFFF),
                              ("negative", -1), ("wide", 1 << 64)):
            changes.append((field + "-" + suffix, (field,), value))
    for suffix, value in (("int", 0), ("uppercase", baseline["arena_hex"].upper()),
                          ("short", baseline["arena_hex"][:-2]),
                          ("long", baseline["arena_hex"] + "00")):
        changes.append(("arena-" + suffix, ("arena_hex",), value))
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
    assert len(mutations) == 80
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
    for index in (1, 2, 3, 4):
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
    assert len(mutations) == 84
    return mutations


class AdapterControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = {pin["path"]: read_frozen(pin) for pin in FROZEN_INPUTS}
        cls.original = tuple(source_cases.selected_cases())
        cls.cases = adapter.selected_cases()
        cls.abi = json.loads(cls.raw["compatibility/native-linux-bitmap-cut-v1-abi.json"])
        cls.lock = json.loads(cls.raw["compatibility/native-linux-bitmap-cut-v1-linux-source-lock.json"])
        cls.author = cls.raw["tools/author_linux_bitmap_cut_v1.py"].decode()
        cls.adapter_source = Path(adapter.__file__).read_text()
        cls.private_source = cls.raw[FIXTURES + "linux_time64_native.private.py.txt"].decode()
        cls.native = pure_subset(cls.private_source, {
            "guard", "encoded_arguments", "validate_observation", "validate_cases",
            "campaign_alignments", "expected_records"},
            {"__builtins__": __builtins__, "GUARD": 32, "ALIGNMENTS": (0, 1)})
        cls.static = pure_subset(cls.raw[FIXTURES + "linux_time64_native_static.py.txt"].decode(),
                                 {"expected_records", "composition"},
                                 {"__builtins__": __builtins__, "re": re})
        cls.subject = {"name": "bitmap_cut", "cases": adapter, "exports": cls.abi["exports"]}

    def fixture(self, name):
        return self.raw[FIXTURES + name].decode()

    def test_01_exact_source47_six_word_single_arena_abi_and_fixed_caps(self):
        self.assertEqual(len(FROZEN_INPUTS), 55)
        self.assertEqual(len(set(ALL_INPUT_PATHS)), 58)
        for pin in FROZEN_INPUTS:
            self.assertEqual(read_frozen(pin), self.raw[pin["path"]])
        abi = self.abi
        self.assertEqual((abi["export_count"], abi["import_count"], abi["imports"]), (2, 0, []))
        self.assertEqual(abi["source_counts"], {"functions": 2, "blocks": 74, "instructions": 456})
        self.assertEqual(tuple(item["name"] for item in abi["exports"]), adapter.EXPORTS)
        for entry in abi["exports"]:
            self.assertEqual(entry["parameter_codes"], [7, 1, 1, 1, 1])
            self.assertEqual(entry["effects"], ["read", "write", "trap"])
            self.assertEqual(entry["parameters"], ["arena:mutbuf", "packed_offsets:u64",
                                                  "raw_first:u64", "raw_cut:u64", "raw_nbits:u64"])
            self.assertEqual((entry["scalar_register_words"], entry["result_code"],
                              entry["effect_mask"], entry["metadata_contract"]), (6, 1, 14, 1))
            self.assertEqual((entry["unsigned_long_bits"], entry["unsigned_int_bits"],
                              entry["output_argument_index"]),
                             (reference.WIDTHS[entry["name"]], 32, 0))
        self.assertEqual(abi["expected_metadata_bytes"], 672)
        self.assertIs(abi["output"]["dynamic_bytes"], True)
        self.assertIs(abi["output"]["in_place"], True)
        self.assertEqual(abi["output"]["roots"], 1)
        self.assertEqual(abi["output"]["failure_return_u64"], {"invalid": str(reference.EINVAL)})
        self.assertIs(abi["failure_preserves_entire_output_root"], True)
        self.assertFalse(abi["default_runtime_integrated"])
        self.assertEqual(abi["full_linux_acceptance"], "HOLD")
        bounds = abi["source_interpreter_bounds"]
        self.assertEqual((bounds["instruction_fuel"], bounds["block_fuel"],
                          bounds["blocks_per_function"]), (65536, 8192, 40))
        self.assertEqual((bounds["typed_parameters_per_block"],
                          bounds["physical_parameters_per_block"]), (16, 16))
        self.assertEqual((bounds["actual_max_typed_parameters"],
                          bounds["actual_max_physical_parameters"]), (11, 12))
        source = self.raw[abi["source"]]
        self.assertEqual(abi["source_identity"], {
            "bytes": len(source), "sha256": hashlib.sha256(source).hexdigest(),
            "git_blob": git_blob(source)})
        self.assertLessEqual(len(source), 65536)
        self.assertLessEqual(len(source.splitlines()), 1024)
        # Complete lexical block/edge lists check the fixed compiler's two caps.
        blocks, edges, types, function = {}, [], {}, None
        for line in source.decode().splitlines():
            if line.startswith("fn "):
                function = line.split("(", 1)[0][3:]
            elif line.startswith("block "):
                match = re.fullmatch(r"block ([A-Za-z_]\w*)\(([^()]*)\)", line)
                self.assertIsNotNone(match)
                pairs = [part.split(":") for part in match[2].split(",") if part]
                self.assertTrue(all(len(pair) == 2 for pair in pairs))
                types = dict(pairs)
                self.assertEqual(len(types), len(pairs))
                self.assertLessEqual(len(pairs), 16)
                self.assertLessEqual(sum(2 if kind in ("readbuf", "mutbuf") else 1
                                         for _, kind in pairs), 16)
                blocks[(function, match[1])] = tuple(kind for _, kind in pairs)
            elif line.startswith("  "):
                stripped = line.strip()
                if " = " in stripped:
                    target, instruction = stripped.split(" = ", 1)
                    if target == "_":
                        store = re.fullmatch(r"buffer.store\(([^()]*)\)", instruction)
                        self.assertIsNotNone(store)
                        names = store[1].split(",")
                        self.assertTrue(all(name in types for name in names))
                        self.assertEqual(tuple(types[name] for name in names),
                                         ("mutbuf", "usize", "u8"))
                    else:
                        name, kind = target.split(":")
                        self.assertNotIn(name, types)
                        types[name] = kind
                if stripped.startswith(("jump ", "branch ")):
                    for destination, arguments in re.findall(r"([A-Za-z_]\w*)\(([^()]*)\)", stripped):
                        names = tuple(value for value in arguments.split(",") if value)
                        self.assertTrue(all(name in types for name in names))
                        kinds = tuple(types[name] for name in names)
                        self.assertLessEqual(len(kinds), 16)
                        self.assertLessEqual(sum(2 if kind in ("readbuf", "mutbuf") else 1
                                                 for kind in kinds), 16)
                        edges.append(((function, destination), kinds))
        self.assertEqual(len(blocks), 74)
        self.assertEqual(Counter(name for name, _ in blocks),
                         Counter({name: 37 for name in adapter.EXPORTS}))
        for destination, kinds in edges:
            self.assertEqual(kinds, blocks[destination])
        original = ast.parse(self.raw["tests/test_linux_bitmap_cut_v1.py"])
        self.assertEqual(sum(isinstance(node, ast.FunctionDef) and node.name.startswith("test_")
                             for node in ast.walk(original)), 20)
        plan = self.static["composition"](abi)
        self.assertEqual((plan["records"], plan["metadata_bytes"], plan["objects"]), (2, 672, 1))
        self.assertEqual(self.native["expected_records"](self.subject), [
            [name, 2, [7, 1, 1, 1, 1], 1, 14, 6, 0, 1] for name in adapter.EXPORTS])
        for code in (False, 0, 5, 8):
            bad = deepcopy(abi)
            bad["exports"][0]["parameter_codes"][0] = code
            with self.assertRaises(AssertionError):
                self.static["composition"](bad)
        bad = deepcopy(abi)
        bad["exports"][0]["scalar_register_words"] = 7
        with self.assertRaises(AssertionError):
            self.static["composition"](bad)

    def test_02_original_order_duplicates_packed_offsets_and_all_raw_words(self):
        self.assertEqual(len(self.original), 4544)
        self.assertEqual(len(self.cases), len(self.original))
        self.assertEqual(len({case["id"] for case in self.cases}), 4544)
        labels = Counter(case["label"] for case in self.cases)
        self.assertEqual(len(labels), 4534)
        self.assertEqual(sorted(count for count in labels.values() if count > 1), [3, 3, 4, 4])
        for ordinal, (original, case) in enumerate(zip(self.original, self.cases)):
            self.assertEqual(set(original), {"label", "entry", "arguments"})
            self.assertEqual({key: case[key] for key in original}, original)
            self.assertEqual(case["id"], "%06d/%s" % (ordinal, original["label"]))
            self.assertIs(type(case["source_ordinal"]), int)
            self.assertEqual(case["source_ordinal"], ordinal)
            self.assertEqual(case["origin"], "original-bitmap-cut-source-corpus")
            self.assertIs(type(case["output_index"]), int)
            self.assertEqual(case["output_index"], 0)
            self.assertEqual(case["args"], original["arguments"])
            self.assertIs(type(case["args"][0]), bytearray)
            self.assertTrue(all(type(value) is int for value in case["args"][1:]))
            self.assertIsNot(case["arguments"][0], case["args"][0])
            self.assertIsNot(original["arguments"][0], case["args"][0])
            self.assertIsNot(original["arguments"][0], case["arguments"][0])
            packed = case["args"][1]
            source, destination = packed & 0xFFFFFFFF, packed >> 32
            self.assertEqual(source | (destination << 32), packed)
        self.assertEqual(Counter(case["entry"] for case in self.cases),
                         Counter({name: 2272 for name in adapter.EXPORTS}))
        for index in (1, 2, 3, 4):
            self.assertTrue(any(case["args"][index] > (1 << 32) for case in self.cases))
        for length in (0, 3, 4, 7, 8, 17, 4096, 4097, 8192, 8193):
            self.assertTrue(any(len(case["args"][0]) == length for case in self.cases))

    def test_03_independent_per_bit_complete_arena_oracle_and_clone_ownership(self):
        statuses = Counter()
        for original, case in zip(self.original, self.cases):
            before = deepcopy(case)
            args = original["arguments"]
            expected = reference.expected(original["entry"], args[0], *args[1:])
            self.assertEqual(bit_expected(original["entry"], args[0], *args[1:]), expected)
            got, roots = adapter.expected(case)
            self.assertIs(type(got), int)
            self.assertEqual((got, bytes(roots[0])), expected)
            self.assertEqual(roots[1:], args[1:])
            self.assertIsNot(roots[0], case["args"][0])
            self.assertEqual(case, before)
            if got:
                self.assertEqual(bytes(roots[0]), bytes(args[0]))
            statuses[(case["entry"], got)] += 1
        self.assertEqual(statuses, Counter({
            (adapter.EXPORTS[0], 0): 1521, (adapter.EXPORTS[0], reference.EINVAL): 751,
            (adapter.EXPORTS[1], 0): 1325, (adapter.EXPORTS[1], reference.EINVAL): 947}))

    def test_04_complete_eight_offset_one_root_capture_matrix(self):
        self.assertEqual(adapter.PLANNED_ALIGNMENTS, tuple(range(8)))
        self.assertEqual(OBSERVATIONS, [])
        statuses, exports, full_span = Counter(), Counter(), 0
        for case in self.cases:
            for alignment in adapter.PLANNED_ALIGNMENTS:
                observation = synthetic_observation(case, alignment)
                statuses[check_synthetic(case, observation)] += 1
                exports[case["entry"]] += 1
                full_span += len(bytes.fromhex(observation["roots"][0]["before_hex"]))
                OBSERVATIONS.append(observation)
        self.assertEqual(len(OBSERVATIONS), 36352)
        self.assertEqual(statuses, Counter({0: 22768, reference.EINVAL: 13584}))
        self.assertEqual(exports, Counter({name: 18176 for name in adapter.EXPORTS}))
        self.assertEqual(full_span, 4669184)
        self.assertEqual(full_span * 2, 9338368)
        self.assertEqual({item["offset"] for item in OBSERVATIONS}, set(range(8)))
        self.assertTrue(all(item["machine_calls"] == 0 for item in OBSERVATIONS))
        self.assertTrue(all(len(item["roots"]) == 1 for item in OBSERVATIONS))

    def test_05_all128_original_eight_field_complete_arena_literals(self):
        source = self.raw["tests/fixtures/linux_bitmap_cut_v1/literal-goldens.py.txt"].decode()
        facts = literal(source, "GOLDENS")
        self.assertIs(type(facts), tuple)
        self.assertEqual(len(facts), 128)
        self.assertEqual(GOLDEN_OBSERVATIONS, [])
        statuses = Counter()
        for index, fact in enumerate(facts):
            self.assertIs(type(fact), tuple)
            self.assertEqual(len(fact), 8)
            entry, initial_hex, packed, first, cut, nbits, status, expected_hex = fact
            self.assertTrue(all(type(value) is str for value in (entry, initial_hex, expected_hex)))
            self.assertTrue(all(type(value) is int and 0 <= value <= MASK
                                for value in (packed, first, cut, nbits, status)))
            initial, final = bytes.fromhex(initial_hex), bytes.fromhex(expected_hex)
            self.assertEqual((initial.hex(), final.hex()), (initial_hex, expected_hex))
            self.assertEqual(len(initial), len(final))
            case = row(entry, initial, packed, first, cut, nbits, label=f"golden/{index}")
            self.assertEqual(reference.expected(entry, initial, packed, first, cut, nbits),
                             (status, final))
            self.assertEqual(bit_expected(entry, initial, packed, first, cut, nbits), (status, final))
            got, roots = adapter.expected(case)
            self.assertEqual((got, bytes(roots[0])), (status, final))
            statuses[status] += 1
            for alignment in range(8):
                observation = synthetic_observation(case, alignment)
                self.assertEqual(check_synthetic(case, observation), status)
                GOLDEN_OBSERVATIONS.append(observation)
        self.assertEqual(statuses, Counter({0: 114, reference.EINVAL: 14}))
        self.assertEqual(len(GOLDEN_OBSERVATIONS), 1024)

    def test_06_three_low32_carriers_and_reversible_two_offset_word(self):
        highs = (1 << 32, 1 << 63, 0xFFFFFFFF00000000)
        for entry in adapter.EXPORTS:
            initial = bytes((index * 17 + 83) & 255 for index in range(80))
            packed = 5 | (9 << 32)
            low = row(entry, initial, packed, 1, 5, 35)
            status, low_args = adapter.expected(low)
            self.assertEqual(status, 0)
            for field in (2, 3, 4):
                for high in highs:
                    arguments = list(low["args"])
                    arguments[field] |= high
                    case = row(entry, arguments[0], *arguments[1:])
                    before = deepcopy(case)
                    got, args = adapter.expected(case)
                    self.assertEqual((got, bytes(args[0])), (0, bytes(low_args[0])))
                    self.assertEqual(args[1:], tuple(arguments[1:]))
                    self.assertEqual(case, before)
                    self.assertEqual(check_synthetic(case, synthetic_observation(case, 7)), 0)
                    observation = native_observation(case, 7)
                    self.native["validate_observation"](case, 7, observation, self.subject)
                    changed = changed_at(observation, ("arguments", field, "word"),
                                         case["args"][field] & 0xFFFFFFFF)
                    self.assertNotEqual(typed_value(changed), typed_value(observation))
                    with self.assertRaises(AssertionError):
                        self.native["validate_observation"](case, 7, changed, self.subject)
            # The high half of packed_offsets is destination, never a discarded alias.
            for source, destination in ((0, 0), (0, 1), (1, 0), (5, 9),
                                         (0xFFFFFFFF, 0), (0, 0xFFFFFFFF),
                                         (0xFFFFFFFF, 0xFFFFFFFF)):
                packed = source | (destination << 32)
                self.assertEqual(reference.unpack_offsets(packed), (source, destination))
                case = row(entry, initial, packed, 1, 1, 35)
                self.assertEqual((adapter.expected(case)[0], bytes(adapter.expected(case)[1][0])),
                                 bit_expected(entry, initial, packed, 1, 1, 35))
                observation = native_observation(case, 7)
                self.native["validate_observation"](case, 7, observation, self.subject)
                if destination:
                    changed = changed_at(observation, ("arguments", 1, "word"), source)
                    with self.assertRaises(AssertionError):
                        self.native["validate_observation"](case, 7, changed, self.subject)

    def test_07_overlap_keep_order_padded_suffix_and_zero_count_extra_word(self):
        for entry in adapter.EXPORTS:
            width = reference.WIDTHS[entry]
            unit = width // 8
            initial = bytes((index * 73 + 17) & 255 for index in range(96))
            for source, destination in ((0, 0), (4, 5), (5, 4), (0, 48), (48, 0)):
                for first, cut, count in ((1, 1, width + 1), (width - 1, 7, width + 1),
                                          (width + 1, width, width + 1),
                                          (2 * width + 1, 1, 1), (0, 0, 0),
                                          (1, 0, 0), (1, 0xFFFFFFFF, 0)):
                    packed = source | (destination << 32)
                    case = row(entry, initial, packed, first, cut, count)
                    status, args = adapter.expected(case)
                    self.assertEqual(status, 0)
                    self.assertEqual((status, bytes(args[0])),
                                     bit_expected(entry, initial, packed, first, cut, count))
                    self.assertEqual(args[1:], (packed, first, cut, count))
                    extent = ((count + width - 1) // width) * unit
                    first_byte = (first // width) * unit
                    changed_positions = set(range(destination, destination + extent))
                    changed_positions.update(range(destination + first_byte,
                                                   destination + first_byte + unit))
                    self.assertTrue(all(args[0][index] == initial[index]
                                        for index in range(len(initial)) if index not in changed_positions))
            # Low-bit keep is captured from the original source before overlapping copy.
            initial = bytes([0xFE, 0x01]) + bytes([0xAA]) * (2 * unit)
            packed = 1
            case = row(entry, initial, packed, 1, 1, width)
            status, args = adapter.expected(case)
            self.assertEqual(status, 0)
            self.assertEqual(args[0][0] & 1, initial[1] & 1)
            self.assertNotEqual(initial[1] & 1, initial[2] & 1)
            # A dirty high tail participates: logical nbits=1 does not mask the word.
            initial = bytes([0xFF]) * unit
            case = row(entry, initial, 0, 0, 1, 1)
            self.assertEqual((adapter.expected(case)[0], bytes(adapter.expected(case)[1][0])),
                             (0, bytes([0xFF]) * (unit - 1) + b"\x7f"))
            # Empty nbits may still change the destination first word through keep.
            initial = b"\x01" + bytes(unit - 1) + bytes(unit)
            case = row(entry, initial, unit << 32, 1, 0xFFFFFFFF, 0)
            status, args = adapter.expected(case)
            self.assertEqual(status, 0)
            self.assertEqual(bytes(args[0]), initial[:unit] + b"\x01" + bytes(unit - 1))
            for source in (0, unit):
                case = row(entry, bytes(unit), source, 0, 0, 0)
                self.assertEqual(adapter.expected(case), (0, case["args"]))
            # A one-past source becomes invalid when keep needs its whole first word.
            case = row(entry, bytes(unit), unit, 1, 0, 0)
            self.assertEqual(adapter.expected(case), (reference.EINVAL, case["args"]))

    def test_08_complete_refused_arena_and_all_guards_never_change(self):
        refused = 0
        reasons = Counter()
        for case in self.cases:
            facts = reference.layout(case["entry"], len(case["args"][0]), *case["args"][1:])
            if facts["admitted"]:
                continue
            refused += 1
            reasons[facts["reason"]] += 1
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
                self.assertEqual(total, 64 + alignment + len(case["args"][0]))
                self.assertEqual(native["roots"][0]["before_hex"], native["roots"][0]["after_hex"])
        self.assertEqual(refused, 1698)
        self.assertEqual(reasons, Counter({
            "arena-cap": 2, "nbits-cap": 2, "source-offset": 132, "destination-offset": 130,
            "source-prefix": 898, "destination-prefix": 82, "destination-first-word": 428,
            "source-keep-word": 24}))
        for entry in adapter.EXPORTS:
            for first, cut, count in ((0, 0, 0), (MASK, MASK, MASK), (1 << 32, 1 << 32, 1 << 32)):
                case = row(entry, bytes(8193), MASK, first, cut, count)
                self.assertEqual(reference.layout(entry, 8193, MASK, first, cut, count)["reason"],
                                 "arena-cap")
                self.assertEqual(adapter.expected(case), (reference.EINVAL, case["args"]))

    def test_09_clone_ownership_and_exact_five_argument_carriers(self):
        shared = bytearray(b"\xababcdefg")
        args = (memoryview(shared), (3 << 32) | 1,
                (1 << 63) | 1, (1 << 32) | 5, (1 << 63) | 7)
        cloned, before = adapter.clone_args(args), bytes(shared)
        self.assertEqual(cloned, (bytearray(before), *args[1:]))
        shared[:] = b"x" * len(shared)
        self.assertEqual(bytes(cloned[0]), before)
        cloned[0][0] ^= 1
        self.assertEqual(bytes(shared), b"x" * len(shared))
        for bad in (False, True, -1, 1 << 64, 0.0, 1.0, "8", None):
            for index in (1, 2, 3, 4):
                arguments = [bytes(16), 0, 1, 1, 7]
                arguments[index] = bad
                with self.subTest(index=index, value=repr(bad)), self.assertRaises(ValueError):
                    adapter.clone_args(arguments)
        invalid_views = ("bytes", [1, 2], 3, None,
                         memoryview(b"12345678")[::2],
                         memoryview(b"12345678").cast("B", shape=[2, 4]),
                         memoryview(b"12345678").cast("b"))
        for bad in invalid_views:
            with self.subTest(kind=type(bad).__name__), self.assertRaises(ValueError):
                adapter.clone_args((bad, 0, 0, 0, 0))
        for arguments in (None, (), (b"", 0), (b"", 0, 1, 2), (b"", 0, 1, 2, 3, 4),
                          {0: b"", 1: 0, 2: 1, 3: 2, 4: 3}):
            with self.assertRaises(ValueError):
                adapter.clone_args(arguments)
        self.assertEqual(adapter.clone_args((bytes(8193), MASK, MASK, MASK, MASK)),
                         (bytearray(8193), MASK, MASK, MASK, MASK))
        valid = {"label": "strict-original", "entry": adapter.EXPORTS[0],
                 "arguments": (bytearray(8), 0, 0, 0, 1)}
        invalid = [None, [], {**valid, "extra": 0}, {**valid, "label": ""},
                   {**valid, "label": 0}, {**valid, "entry": 0},
                   {**valid, "entry": "missing"}, {**valid, "arguments": list(valid["arguments"])}]
        for original in invalid:
            with mock.patch.object(source_cases, "selected_cases", return_value=iter((original,))):
                with self.assertRaises(ValueError):
                    adapter.selected_cases()
        with mock.patch.object(source_cases, "selected_cases", return_value=iter((valid, valid))):
            rows = adapter.selected_cases()
            self.assertEqual([case["label"] for case in rows], ["strict-original"] * 2)
            self.assertEqual([case["id"] for case in rows],
                             ["000000/strict-original", "000001/strict-original"])
            self.assertEqual(rows[0]["args"], rows[1]["args"])
            self.assertIsNot(rows[0]["args"][0], rows[1]["args"][0])

    def test_10_malformed_tuple_oracle_cannot_publish_or_retype_output(self):
        entry = adapter.EXPORTS[0]
        good = row(entry, b"\xff" * 16, 0, 0, 1, 1)
        for replacement in (None, (), {"entry": "other", "output_index": 0, "args": good["args"]},
                            {**good, "entry": 0}, {**good, "entry": []},
                            {**good, "output_index": False}, {**good, "output_index": 0.0},
                            {**good, "output_index": 1}):
            with self.assertRaises(ValueError):
                adapter.expected(replacement)
        final = b"\xff" * 3 + b"\x7f" + b"\xff" * 12
        self.assertEqual(reference.expected(entry, good["args"][0], *good["args"][1:]), (0, final))
        invalid = [None, (), (0,), (0, final, 0), [0, final], {"return": 0, "output": final}]
        invalid += [(value, final) for value in (False, 0.0, -22, 1 << 64, 1)]
        invalid += [(0, value) for value in
                    (bytearray(final), final[:-1], final + b"\0", None, final.hex())]
        invalid += [(reference.EINVAL, final)]
        before = deepcopy(good)
        for answer in invalid:
            with mock.patch.object(reference, "expected", return_value=answer):
                with self.assertRaises(ValueError):
                    adapter.expected(good)
            self.assertEqual(good, before)
        large = row(entry, bytes(8193), 0, 0, 0, 0)
        with mock.patch.object(reference, "expected", return_value=(0, bytes(8193))):
            with self.assertRaises(ValueError):
                adapter.expected(large)
        self.assertEqual(large["args"][0], bytearray(8193))
        with mock.patch.object(reference, "expected", side_effect=RuntimeError("model sentinel")):
            with self.assertRaisesRegex(RuntimeError, "model sentinel"):
                adapter.expected(good)
        self.assertEqual(good, before)

    def test_11_complete_original_author_literals_and_actual_flat_lock(self):
        lock_path = "compatibility/native-linux-bitmap-cut-v1-linux-source-lock.json"
        self.assertEqual(set(self.lock), {"schema", "repository", "commit", "selected_functions",
                                          "scope", "files", "definitions", "exact_source_notes"})
        self.assertEqual(self.lock["repository"], self.abi["linux_reference"]["repository"])
        self.assertEqual(self.lock["repository"], "gregkh/linux")
        self.assertEqual(self.lock["commit"], self.abi["linux_reference"]["commit"])
        self.assertEqual(self.lock["commit"], "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d")
        self.assertEqual(self.abi["linux_reference"]["lock"], lock_path)
        self.assertEqual(literal(self.author, "LINUX_LOCK_BYTES").encode(), self.raw[lock_path])
        self.assertEqual(literal(self.author, "ABI_BYTES").encode(),
                         self.raw["compatibility/native-linux-bitmap-cut-v1-abi.json"])
        self.assertEqual(literal(self.author, "PUBLIC_SOURCE").encode(),
                         self.raw["src/linux_bitmap_cut_v1.hepta"])
        self.assertEqual(tuple(literal(self.author, "EXPORTS")), adapter.EXPORTS)
        self.assertEqual(tuple(source_cases.ENTRIES), adapter.EXPORTS)
        self.assertEqual(tuple(reference.EXPORTS), adapter.EXPORTS)
        self.assertEqual(source_cases.WIDTHS, (32, 64))

    def test_12_all36_original_pins_and23_six_field_linux_rows(self):
        pins = tuple(json_literal(self.author, "PINS"))
        self.assertEqual(adapter.AUTHOR_DATA_PINS, pins)
        self.assertEqual(len(pins), 36)
        self.assertEqual(len({pin["path"] for pin in pins}), 36)
        linux = {pin["path"]: pin for pin in pins if pin["path"].startswith("tests/linux_reference/")}
        self.assertEqual(len(linux), 23)
        self.assertEqual(len(self.lock["files"]), 23)
        self.assertEqual({item["local_path"] for item in self.lock["files"]}, set(linux))
        for item in self.lock["files"]:
            self.assertEqual(set(item), {"bytes", "sha256", "git_blob", "mode",
                                         "local_path", "upstream_path"})
            self.assertEqual("tests/linux_reference/bitmap_cut_locked/" + item["upstream_path"],
                             item["local_path"])
            for field in ("bytes", "sha256", "git_blob", "mode"):
                self.assertEqual(item[field], linux[item["local_path"]][field])
        definitions = self.lock["definitions"]
        self.assertEqual(len(definitions), 12)
        for item in definitions:
            self.assertEqual(set(item), {"upstream_path", "first_line", "text",
                                         "bytes", "sha256", "git_blob", "mode"})
            self.assertIs(type(item["first_line"]), int)
            self.assertGreaterEqual(item["first_line"], 1)
            parent = self.raw["tests/linux_reference/bitmap_cut_locked/" + item["upstream_path"]]
            definition = item["text"].encode()
            offset = len(b"".join(parent.splitlines(keepends=True)[:item["first_line"] - 1]))
            self.assertEqual(parent[offset:offset + len(definition)], definition)
            self.assertEqual((len(definition), hashlib.sha256(definition).hexdigest(), git_blob(definition)),
                             (item["bytes"], item["sha256"], item["git_blob"]))
            self.assertEqual(item["mode"], 0o644)
        before = {pin["path"]: read_frozen(pin) for pin in pins}
        self.assertEqual(adapter.author_data_paths(ROOT, component="bitmap_cut"),
                         {ROOT / pin["path"] for pin in pins})
        self.assertEqual({pin["path"]: read_frozen(pin) for pin in pins}, before)

    def test_13_path_identity_refusals_and_other_component_empty_branch(self):
        class UnreadableRoot:
            def __fspath__(self):
                raise AssertionError("other component converted a root")
        self.assertEqual(adapter.author_data_paths(UnreadableRoot(), component="values"), set())
        self.assertEqual(adapter.author_data_paths(UnreadableRoot(), component=None), set())
        # The source auditor supplies TMPDIR inside its fresh allowed evidence root.
        with tempfile.TemporaryDirectory(prefix="bitmap-cut-pin-",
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

    def test_14_four_private_edits_whole_helpers_and_strict_one_root_validator(self):
        proposal = json.loads(self.fixture("private-runner-proposal.json"))
        parent = self.fixture("linux_time64_native.shared27.py.txt")
        candidate = self.private_source
        self.assertEqual(identity(parent.encode()), proposal["parent_identity"])
        self.assertEqual(len(proposal["edits"]), 4)
        self.assertTrue(all(set(edit) == {"label", "position", "old", "new"}
                            for edit in proposal["edits"]))
        self.assertEqual(apply_edits(parent, proposal["edits"]), candidate)
        self.assertEqual(identity(candidate.encode()), proposal["candidate_identity"])
        self.assertEqual(apply_edits(candidate, proposal["edits"], reverse=True), parent)
        old_components, new_components = literal(parent, "COMPONENTS"), literal(candidate, "COMPONENTS")
        self.assertEqual(len(old_components), 27)
        self.assertNotIn("bitmap_cut", old_components)
        self.assertEqual(new_components.pop("bitmap_cut"), "linux_bitmap_cut_v1")
        self.assertEqual(new_components, old_components)
        old_corpus, new_corpus = literal(parent, "CORPUS_MODULES"), literal(candidate, "CORPUS_MODULES")
        self.assertEqual(new_corpus.pop("bitmap_cut"),
                         ("linux_bitmap_cut_native_cases", "linux_bitmap_cut_native_cases"))
        self.assertEqual(new_corpus, old_corpus)
        old_functions, new_functions = functions(parent), functions(candidate)
        self.assertEqual(set(old_functions), set(new_functions))
        unchanged = set(old_functions) - {"source_paths", "campaign_alignments"}
        self.assertEqual(len(unchanged), 36)
        self.assertEqual(set(proposal["unchanged_functions"]), unchanged)
        for name in unchanged:
            self.assertEqual(new_functions[name], old_functions[name], name)
        for source in (parent, candidate):
            tree = ast.parse(source)
            guard_nodes = [node for node in tree.body
                           if isinstance(node, ast.ClassDef) and node.name == "GuardedRoot"]
            self.assertEqual(len(guard_nodes), 1)
            if source == parent:
                old_guard = ast.get_source_segment(source, guard_nodes[0])
            else:
                self.assertEqual(ast.get_source_segment(source, guard_nodes[0]), old_guard)
        self.assertIn('if subject["name"] == "bitmap_cut":', new_functions["source_paths"])
        self.assertEqual(self.native["campaign_alignments"](self.subject), tuple(range(8)))
        self.assertEqual(self.native["validate_cases"](self.subject), list(self.cases))
        self.assertEqual(git_blob(self.fixture("linux_time64_native_static.py.txt").encode()),
                         proposal["unchanged_static_git"])
        self.assertTrue(proposal["guarded_root_complete_unchanged"])
        self.assertTrue(proposal["strict_observer_complete_unchanged"])
        self.assertFalse(proposal["shared_files_modified"] or proposal["main_modified"])
        self.assertEqual(proposal["new_processes"], 0)
        checked = 0
        for entry in adapter.EXPORTS:
            unit = reference.WIDTHS[entry] // 8
            for case in (row(entry, b"\xab" + bytes([85]) * 31, 1 << 32, 1, 5, 17),
                         row(entry, bytes(unit), unit, 0, MASK, 0),
                         row(entry, b"", 0, 0, 0, 0)):
                for alignment in range(8):
                    observation = native_observation(case, alignment)
                    total = self.native["validate_observation"](case, alignment, observation, self.subject)
                    self.assertEqual(total, 64 + alignment + len(case["args"][0]))
                    self.assertEqual(len(observation["roots"]), 1)
                    self.assertEqual(observation["arguments"],
                                     self.native["encoded_arguments"](case["args"]))
                    checked += 1
        self.assertEqual(checked, 48)

    def test_15_eighty_synthetic_and336_actual_strict_json_refusal_witnesses(self):
        self.assertEqual(REFUSAL_OBSERVATIONS, [])
        self.assertEqual(DOMAIN_OBSERVATIONS, [])
        case = row(adapter.EXPORTS[0], b"\xab" + bytes(range(1, 48)),
                   (9 << 32) | 1, (1 << 63) | 1, (1 << 32) | 1, (1 << 63) | 9)
        baseline = synthetic_observation(case, 7)
        self.assertEqual(check_synthetic(case, baseline), 0)
        mutants = synthetic_mutations(baseline)
        self.assertEqual(len(mutants), 80)
        self.assertEqual(len({name for name, _ in mutants}), 80)
        for name, changed in mutants:
            self.assertNotEqual(typed_value(changed), typed_value(baseline))
            with self.subTest(name=name), self.assertRaises(AssertionError):
                check_synthetic(case, changed)
            REFUSAL_OBSERVATIONS.append({"name": name, "kind": "synthetic-record-refusal",
                                         "before": baseline, "mutation": changed,
                                         "machine_calls": 0})
        self.assertEqual(len(REFUSAL_OBSERVATIONS), 80)
        for entry in adapter.EXPORTS:
            width = reference.WIDTHS[entry]
            initial = b"\xab" + bytes((index * 17 + 83) & 255 for index in range(47))
            for first in (0, 1):
                case = row(entry, initial, (9 << 32) | 1, first, 1, width + 1,
                           label=f"json-types/{entry}/{first}")
                baseline = native_observation(case, 7)
                self.native["validate_observation"](case, 7, baseline, self.subject)
                mutants = native_mutations(baseline)
                self.assertEqual(len(mutants), 84)
                self.assertEqual(len({name for name, _ in mutants}), 84)
                for name, changed in mutants:
                    self.assertNotEqual(typed_value(changed), typed_value(baseline))
                    encoded = json.dumps(changed, separators=(",", ":"), allow_nan=False)
                    decoded = json.loads(encoded)
                    self.assertEqual(typed_value(decoded), typed_value(changed))
                    with self.subTest(entry=entry, first=first, name=name), self.assertRaises(AssertionError):
                        self.native["validate_observation"](case, 7, decoded, self.subject)
                    DOMAIN_OBSERVATIONS.append({
                        "name": name, "kind": "current-native-validator-json-refusal",
                        "id": case["id"], "entry": entry, "before": baseline,
                        "mutation": decoded, "refused": True, "machine_calls": 0})
        self.assertEqual(len(DOMAIN_OBSERVATIONS), 336)

    def test_16_complete_parent_inverses_and_four_module_import_boundary(self):
        proof = json.loads(self.fixture("adapter-whole-inverse.json"))
        parent = self.fixture("linux_bitmap_range_native_cases.py.txt")
        self.assertEqual(len(proof["edits"]), 8)
        self.assertTrue(all(set(edit) == {"label", "position", "old", "new", "count"}
                            and type(edit["count"]) is int and edit["count"] == 1
                            for edit in proof["edits"]))
        self.assertEqual(identity(parent.encode()), proof["parent_identity"])
        self.assertEqual(identity(self.adapter_source.encode()), proof["current_identity"])
        self.assertEqual(apply_edits(parent, proof["edits"]), self.adapter_source)
        self.assertEqual(apply_edits(self.adapter_source, proof["edits"], reverse=True), parent)
        self.assertEqual(functions(parent)["_checked_pin"],
                         functions(self.adapter_source)["_checked_pin"])
        controls = Path(__file__).read_text()
        controls_parent = self.fixture("test_linux_bitmap_range_native_cases.py.txt")
        controls_proof = json.loads((ROOT / FIXTURES / "controls-whole-inverse.json").read_bytes())
        self.assertEqual(len(controls_proof["edits"]), 3)
        self.assertTrue(all(set(edit) == {"label", "position", "old", "new"}
                            for edit in controls_proof["edits"]))
        self.assertEqual(identity(controls_parent.encode()), controls_proof["parent_identity"])
        self.assertEqual(identity(controls.encode()), controls_proof["current_identity"])
        self.assertEqual(apply_edits(controls_parent, controls_proof["edits"]), controls)
        self.assertEqual(apply_edits(controls, controls_proof["edits"], reverse=True), controls_parent)
        old_functions, new_functions = functions(controls_parent), functions(controls)
        self.assertEqual(len(controls_proof["unchanged_helpers"]), 12)
        for name in controls_proof["unchanged_helpers"]:
            self.assertEqual(new_functions[name], old_functions[name], name)
        for source, expected in (
                (self.adapter_source, {"__future__", "hashlib", "json", "pathlib", "stat",
                                       "linux_bitmap_cut_v1_cases", "linux_bitmap_cut_v1_reference"}),
                (controls, {"__future__", "ast", "collections", "copy", "hashlib", "json", "re",
                            "pathlib", "stat", "tempfile", "unittest",
                            "linux_bitmap_cut_native_cases", "linux_bitmap_cut_v1_cases",
                            "linux_bitmap_cut_v1_reference"})):
            imports = set()
            for node in ast.walk(ast.parse(source)):
                if isinstance(node, ast.Import):
                    imports.update(item.name for item in node.names)
                elif isinstance(node, ast.ImportFrom):
                    imports.add(node.module)
            self.assertEqual(imports, expected)
        own_methods = [node.name for node in ast.walk(ast.parse(controls))
                       if isinstance(node, ast.FunctionDef) and node.name.startswith("test_")]
        self.assertEqual(len(own_methods), 16)
        self.assertEqual(len(set(own_methods)), 16)
        self.assertEqual(adapter.COMPONENT, "bitmap_cut")
        self.assertEqual(adapter.EXPORTS, tuple(reference.EXPORTS))
        self.assertEqual(adapter.PLANNED_ALIGNMENTS, tuple(range(8)))
        doc = self.raw[DOC].decode()
        for phrase in ("36,352", "4,544", "672", "36 author", "23 are",
                       "BUILD/HOST/SAVED", "remain unexecuted", "84 JSON",
                       "ordinal", "overlap", "203"):
            self.assertIn(phrase, doc)


if __name__ == "__main__":
    unittest.main()
