#!/usr/bin/env python3
"""Pure data/ABI controls for the bounded find-next-bit ordinary adapter.

The original twenty source controls and typed VM remain source data. Only
the adapter, original cases and original independent bit oracle are imported.
Selected existing pure validators are copied from pinned fixture ASTs; no
machine runner module, compiler, loader, ctypes or native call is executed.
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
import linux_find_bit_native_cases as adapter
import linux_find_bit_v1_cases as source_cases
import linux_find_bit_v1_reference as reference

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = "tests/fixtures/linux_find_bit_native_adapter/"
DOC = "docs/native-linux-find-bit-native-adapter.md"
MASK = (1 << 64) - 1
OBSERVATIONS = []
GOLDEN_OBSERVATIONS = []
REFUSAL_OBSERVATIONS = []
DOMAIN_OBSERVATIONS = []
FROZEN_INPUTS = tuple(json.loads(r'''[
  {
    "path": "src/linux_find_bit_v1.hepta",
    "bytes": 38703,
    "sha256": "3e98b6187fd0f9bd093afd7bc9eb0023b3e4afe5bec8bf85ded84c870219985f",
    "git_blob": "f5f55bc1861c1a9442a1a3f254674645d0dca207",
    "mode": 420
  },
  {
    "path": "tools/author_linux_find_bit_v1.py",
    "bytes": 80934,
    "sha256": "8e1d93b2e17463bd38aa8bcf6dde7080df5c62db4c6cf580281c1c25deb02a87",
    "git_blob": "1dc1da1dd1646145a152cbe8f6e99965c7aebef4",
    "mode": 420
  },
  {
    "path": "compatibility/native-linux-find-bit-v1-abi.json",
    "bytes": 6080,
    "sha256": "554da44ee3dac377fcda4b967d074243f8136551ecc6bc94114a192d488ebd7e",
    "git_blob": "cb7288a68203ac0bc25850c0df9bb0a3c1830f2f",
    "mode": 420
  },
  {
    "path": "compatibility/native-linux-find-bit-v1-linux-source-lock.json",
    "bytes": 18638,
    "sha256": "5441f0f95a74752ce84e51a123e75ec0ac6c2d778bae3069c9f13a475bb26fae",
    "git_blob": "94bb3dbc28b8321004fb26a3e6c7479fbf11b6e5",
    "mode": 420
  },
  {
    "path": "tests/linux_find_bit_v1_reference.py",
    "bytes": 2473,
    "sha256": "fe33e5131f942d74b9bf09bf50d190acb2293c5d7264081dcbc60f73db0e2d58",
    "git_blob": "9c9ee75f7417cb5bd63d46ca6b0841f4199e375f",
    "mode": 420
  },
  {
    "path": "tests/linux_find_bit_v1_cases.py",
    "bytes": 4397,
    "sha256": "91b589b3ecc7aac703593aadab5b9a0163cfa3bd2af5cbd6a18bbc63c959de85",
    "git_blob": "dc28993bb3281544ce6dd4f978a865e5576aa0c1",
    "mode": 420
  },
  {
    "path": "tests/linux_find_bit_v1_text.py",
    "bytes": 17701,
    "sha256": "a100af28f87ccd15d043aada50c03d3a5bbf01ce9d77aecbcb2c718fd458b2d7",
    "git_blob": "ebb3709c44e5245bb4cbdc3f88d75831c71b10e0",
    "mode": 420
  },
  {
    "path": "tests/test_linux_find_bit_v1.py",
    "bytes": 61021,
    "sha256": "48c0290c0d0c3d0982d2e3299fe8b2086a612f1fa7a9adf44600b540fef6809b",
    "git_blob": "88109d994ce763d4639d1d863c86dac6ee1b0cca",
    "mode": 420
  },
  {
    "path": "docs/native-linux-find-bit-v1.md",
    "bytes": 6942,
    "sha256": "8b85f6391055363ef4c50f40547a95371f68bdd05cf5b13e129730db068ccfef",
    "git_blob": "9f5684fad2d6886972a3c0fbc60e0470c413de94",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_find_bit_v1/author-whole-inverse.json",
    "bytes": 101990,
    "sha256": "c144f81897f5ff73a54450e7a64b44b2f4808c42a04a67cbf5e08c135f89e23e",
    "git_blob": "d8d82d4a5d7d8aae9916382e22087a525e724859",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_find_bit_v1/controls-whole-inverse.json",
    "bytes": 111643,
    "sha256": "e66387a628a03dcbd0bbdb3079f49b55a7f4b4569e05183b4b654d3085b5136d",
    "git_blob": "f5dbc298948ad030ddacc5c3bec9988096ab1400",
    "mode": 420
  },
  {
    "path": "compatibility/hia-link-disjoint-toolchain-lock.json",
    "bytes": 4436,
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04",
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_find_bit_v1/typed-parent.py.txt",
    "bytes": 17464,
    "sha256": "33c6797c64b15e664d625333018b708b13d19b5b71b30fdb0f56aeb0717434c5",
    "git_blob": "64b8419728d498a6788b06e7b69e4628c4fecb22",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_find_bit_v1/author-parent.py.txt",
    "bytes": 21073,
    "sha256": "1eafcba3ad4bfadb5d68520bf29ab6e249efa8ac727d9cc0cfeb4d460518e714",
    "git_blob": "1d46d67f3553e0db5b3f1a25ef8fb4b6509b5918",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_find_bit_v1/controls-parent.py.txt",
    "bytes": 41506,
    "sha256": "3fde4827a65926b47ea93b88c6cfa7763476cb9e89485d64fdb88f752c60c673",
    "git_blob": "5ad99c9c8964147327e9554afe26c2869937a71f",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_find_bit_v1/literal-goldens.py.txt",
    "bytes": 21951,
    "sha256": "7a56b4755d20429d0ec80875cab20190d44e6e2197afcab7e2a2ee2219fe1b68",
    "git_blob": "6aa5ff6d00c373c8fe8d11d1e6157bf5d61bb2ea",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_find_bit_v1/typed-whole-inverse.json",
    "bytes": 3423,
    "sha256": "aee51af4cde138f1d936935069206e8f01ebcbda77748be8ad9b52e04766c35d",
    "git_blob": "a42815bc6427ed4583ac6269370eda0b54644795",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/find_bit_locked/lib/find_bit.c",
    "bytes": 8363,
    "sha256": "791aa0c57790c6b75032b27fa6086080a3e85d80c2a1da01fbd45b5f45035da5",
    "git_blob": "5ac52dfce73006660710a6fea5c761745b41ca49",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/find_bit_locked/include/linux/find.h",
    "bytes": 21149,
    "sha256": "2cca3fbff1a9ab1492690f8b986f05e4f1209f40b0264c1894cbba35425e2571",
    "git_blob": "a129f8205fb6c6698db29195b841f353462b73d3",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/find_bit_locked/include/linux/bitmap.h",
    "bytes": 31839,
    "sha256": "394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f",
    "git_blob": "7df1573a409c3c4959d119c337672965e27d5102",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/find_bit_locked/include/asm-generic/bitops/__ffs.h",
    "bytes": 895,
    "sha256": "1e7c8db53caf177033f9832966fd2eac8c9a834cc46ac717646359d6140b7939",
    "git_blob": "3a899c626fdc35d98a0aa3026a5196e87fdef6f6",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/find_bit_locked/include/asm-generic/bitops/ffz.h",
    "bytes": 325,
    "sha256": "2670e993fa25298639d89f63921d0ae7e8bcb1094a4e2ffb7460187f648cc839",
    "git_blob": "0d010085fdecf824398353aa3116a6cf9556e921",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/find_bit_locked/include/linux/bits.h",
    "bytes": 2901,
    "sha256": "6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c",
    "git_blob": "b7509f15718e620d5508040e84c456c9ce96618f",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/find_bit_locked/include/linux/minmax.h",
    "bytes": 10206,
    "sha256": "1bf125042d9ef0c1892a99d1db8daf85171dd21e2afbe7f99f60a2df97488aa9",
    "git_blob": "a0158db54a04117d2ce8a72f22dafc4df8299c3a",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/find_bit_locked/include/linux/bitops.h",
    "bytes": 10494,
    "sha256": "fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209",
    "git_blob": "657eab2725ceff50516fd807458620c5ea5a1b86",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/find_bit_locked/arch/x86/include/asm/bitops.h",
    "bytes": 11342,
    "sha256": "90f9020b5b66d4d042cee0ed601133d77b27878fb2c839e8fe79fc36e58d7008",
    "git_blob": "c2ce213f2b9bf66960fe9ad9884b312875389db2",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/find_bit_locked/arch/x86/include/uapi/asm/bitsperlong.h",
    "bytes": 321,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/find_bit_locked/include/asm-generic/bitsperlong.h",
    "bytes": 1466,
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b",
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/find_bit_locked/include/uapi/asm-generic/bitsperlong.h",
    "bytes": 1107,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6",
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/find_bit_locked/include/asm-generic/int-ll64.h",
    "bytes": 863,
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a",
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/find_bit_locked/include/uapi/asm-generic/int-ll64.h",
    "bytes": 879,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc",
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/find_bit_locked/include/uapi/asm-generic/types.h",
    "bytes": 248,
    "sha256": "e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35",
    "git_blob": "7ad4dd01b8bf06ea32de159e04ab96bf2396dec0",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/find_bit_locked/include/linux/types.h",
    "bytes": 7039,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6",
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/find_bit_locked/include/uapi/linux/types.h",
    "bytes": 2035,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd",
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/find_bit_locked/include/linux/errno.h",
    "bytes": 1481,
    "sha256": "e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6",
    "git_blob": "8b0c754bab02562b28ac7e7a539c7652764cdbb7",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/find_bit_locked/include/uapi/linux/errno.h",
    "bytes": 23,
    "sha256": "a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261",
    "git_blob": "70f2bd34e3354bc551ae6d0481f752c642ad6a40",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/find_bit_locked/include/uapi/asm-generic/errno-base.h",
    "bytes": 1612,
    "sha256": "2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c",
    "git_blob": "9653140bff92dd2ee5a261a66dfe6c5687c3e956",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/find_bit_locked/include/uapi/asm-generic/errno.h",
    "bytes": 5826,
    "sha256": "66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be",
    "git_blob": "bd78e69e0a43f190dffb9870e9cc68d5391f2b8d",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/find_bit_locked/include/linux/overflow.h",
    "bytes": 20051,
    "sha256": "2fe83917dd2718dec8a52c5eb0bb20b4e4bf6e2b2588c9e1a4d36c8a7d97dd3d",
    "git_blob": "a8cb6319b4fb7cffea42067464e4de817f8c3761",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/find_bit_locked/include/vdso/bits.h",
    "bytes": 209,
    "sha256": "ef5190bae70874421bd1cd564885f483787203cb65485af5104d57991238538b",
    "git_blob": "388b212088ea6a38383918d9d46b82321b11c3d3",
    "mode": 420
  },
  {
    "path": "tests/linux_reference/find_bit_locked/include/uapi/linux/bits.h",
    "bytes": 459,
    "sha256": "384a342b436c974782d101b5ba6e43d35c23d93de0f6530b22b513d46ff094e8",
    "git_blob": "a04afef9efca42f062e142fcb33f5d267512b1e5",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_find_bit_native_adapter/linux_kstrtoull_native_cases.py.txt",
    "bytes": 10120,
    "sha256": "d6fe99cc1152e0083abe7f3087411640df6cfca454f583b186f0397a579a9466",
    "git_blob": "260e81750ec351e195ef44fe93aa4e989681fb17",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_find_bit_native_adapter/test_linux_kstrtoull_native_cases.py.txt",
    "bytes": 35353,
    "sha256": "390bb13bcae329f1caddf98152502770dbd6a6c1bc30be4c320d6579ce70fad0",
    "git_blob": "f6df73f77c0b5dabd8e291a8562d8edcdc39b21e",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_find_bit_native_adapter/linux_time64_native.07948c50.py.txt",
    "bytes": 56783,
    "sha256": "bb1718c3fcfc35f97ce7df17b026deb9c5b04e38581cd811342b583f7331e42c",
    "git_blob": "435acc7f033cf04a27fc9eb84ff0b14dd9310d4c",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_find_bit_native_adapter/linux_time64_native_static.py.txt",
    "bytes": 31673,
    "sha256": "a06dee6b3b442c1d397d1dbb2897a961c08568b97fc97eb07c450d89127ceb07",
    "git_blob": "8ee2dcae191015a71a8301a4559e853da09a16a6",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_find_bit_native_adapter/linux_time64_native.private.py.txt",
    "bytes": 57110,
    "sha256": "9156bc586ae8bd15bf8a25c76a228621d08e758f44c2158c3b1bf404401e250e",
    "git_blob": "334123f9840def288096480f5b3c9327aed7db89",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_find_bit_native_adapter/adapter-whole-inverse.json",
    "bytes": 24771,
    "sha256": "ce047beba0b79595c42eed75b362c4d5995f599dcd5de1f5d516a475f720f1ac",
    "git_blob": "6dc13a86f4fc63eb8e27e5ac1ca65acc7b1c3723",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_find_bit_native_adapter/private-runner-proposal.json",
    "bytes": 3016,
    "sha256": "dd30314dd119c963ccd93e12d203b07ecd4125f6e31bb5d793133419797aa436",
    "git_blob": "08431e494b48ee01e5ff1a5176592c9724aab7c6",
    "mode": 420
  },
  {
    "path": "docs/native-linux-find-bit-native-adapter.md",
    "bytes": 5395,
    "sha256": "4ec672227d04edc27718d99462622666065efb7b22801e0bd4df8b0e64936696",
    "git_blob": "1d08c370c6f753a03addaeed674a9bb1fff2ac54",
    "mode": 420
  }
]'''))
ALL_INPUT_PATHS = tuple(sorted([pin["path"] for pin in FROZEN_INPUTS] + [
    "tests/linux_find_bit_native_cases.py",
    "tests/test_linux_find_bit_native_cases.py",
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


def row(entry, captured, size, offset, output=source_cases.OUTPUT, label="independent"):
    return {"id": label, "entry": entry, "output_index": 3,
            "args": adapter.clone_args((captured, size, offset, output))}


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
            "raw_size": args[1], "raw_offset": args[2],
            "captured_hex": args[0].hex(), "output_index": 3,
            "result": status, "roots": roots, "machine_calls": 0}


def check_synthetic(case, observation):
    """Check both full roots and exact JSON types, including equality aliases."""
    assert type(observation) is dict
    assert set(observation) == {"kind", "id", "entry", "offset", "raw_size",
                                "raw_offset", "captured_hex", "output_index",
                                "result", "roots", "machine_calls"}
    args = adapter.clone_args(case["args"])
    assert type(observation["kind"]) is str and observation["kind"] == "synthetic-adapter-data"
    assert type(observation["id"]) is str and observation["id"] == case["id"]
    assert type(observation["entry"]) is str and observation["entry"] == case["entry"]
    assert type(observation["offset"]) is int and observation["offset"] in range(8)
    alignment = observation["offset"]
    for field, index in (("raw_size", 1), ("raw_offset", 2)):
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
    mutations.append(("raw_size-bool", changed_at(baseline, ("raw_size",), True)))
    mutations.append(("raw_size-float", changed_at(baseline, ("raw_size",), float(baseline["raw_size"]))))
    mutations.append(("raw_size-masked", changed_at(baseline, ("raw_size",), baseline["raw_size"] & 0xFFFFFFFF)))
    mutations.append(("raw_size-negative", changed_at(baseline, ("raw_size",), -1)))
    mutations.append(("raw_size-wide", changed_at(baseline, ("raw_size",), 1 << 64)))
    mutations.append(("raw_offset-bool", changed_at(baseline, ("raw_offset",), True)))
    mutations.append(("raw_offset-float", changed_at(baseline, ("raw_offset",), float(baseline["raw_offset"]))))
    mutations.append(("raw_offset-masked", changed_at(baseline, ("raw_offset",), baseline["raw_offset"] & 0xFFFFFFFF)))
    mutations.append(("raw_offset-negative", changed_at(baseline, ("raw_offset",), -1)))
    mutations.append(("raw_offset-wide", changed_at(baseline, ("raw_offset",), 1 << 64)))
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
        # The original producer is a generator; materialize it once for this data suite.
        cls.original = tuple(source_cases.selected_cases())
        cls.cases = adapter.selected_cases()
        cls.abi = json.loads(cls.raw["compatibility/native-linux-find-bit-v1-abi.json"])
        cls.lock = json.loads(cls.raw["compatibility/native-linux-find-bit-v1-linux-source-lock.json"])
        cls.author = cls.raw["tools/author_linux_find_bit_v1.py"].decode()
        cls.adapter_source = Path(adapter.__file__).read_text()
        cls.private_source = cls.raw[FIXTURES + "linux_time64_native.private.py.txt"].decode()
        cls.native = pure_subset(cls.private_source, {
            "guard", "encoded_arguments", "validate_observation", "validate_cases",
            "campaign_alignments", "expected_records"},
            {"__builtins__": __builtins__, "GUARD": 32, "ALIGNMENTS": (0, 1)})
        cls.static = pure_subset(cls.raw[FIXTURES + "linux_time64_native_static.py.txt"].decode(),
                                 {"expected_records", "composition"},
                                 {"__builtins__": __builtins__, "re": re})
        cls.subject = {"name": "find_bit", "cases": adapter, "exports": cls.abi["exports"]}

    def fixture(self, name):
        return self.raw[FIXTURES + name].decode()

    def test_01_whole_sources_and_exact_six_word_abi(self):
        self.assertEqual(len(FROZEN_INPUTS), 49)
        self.assertEqual(len(set(ALL_INPUT_PATHS)), 52)
        for pin in FROZEN_INPUTS:
            self.assertEqual(read_frozen(pin), self.raw[pin["path"]])
        abi = self.abi
        self.assertEqual((abi["export_count"], abi["import_count"], abi["imports"]), (4, 0, []))
        self.assertEqual(abi["source_counts"], {"functions": 4, "blocks": 88, "instructions": 636})
        self.assertEqual(tuple(item["name"] for item in abi["exports"]), adapter.EXPORTS)
        for entry in abi["exports"]:
            self.assertEqual(entry["parameter_codes"], [6, 1, 1, 7])
            self.assertEqual((entry["scalar_register_words"], entry["result_code"],
                              entry["effect_mask"], entry["metadata_contract"]), (6, 1, 14, 1))
            width, find_zero = reference.ENTRIES[entry["name"]]
            self.assertEqual((entry["unsigned_long_bits"], entry["find_zero"]), (width, find_zero))
        self.assertEqual(abi["expected_metadata_bytes"], 1312)
        self.assertEqual(abi["output"]["bytes"], 8)
        self.assertEqual(abi["output"]["failure_return_u64"], {"invalid": str(reference.EINVAL)})
        self.assertTrue(abi["input_is_readonly"] and abi["failure_preserves_entire_output_root"])
        self.assertFalse(abi["default_runtime_integrated"])
        self.assertEqual(abi["full_linux_acceptance"], "HOLD")
        self.assertEqual(abi["source_identity"], {
            "bytes": len(self.raw[abi["source"]]),
            "sha256": hashlib.sha256(self.raw[abi["source"]]).hexdigest(),
            "git_blob": git_blob(self.raw[abi["source"]])})
        original = ast.parse(self.raw["tests/test_linux_find_bit_v1.py"])
        self.assertEqual(sum(isinstance(node, ast.FunctionDef) and node.name.startswith("test_")
                             for node in ast.walk(original)), 20)
        plan = self.static["composition"](abi)
        self.assertEqual((plan["records"], plan["metadata_bytes"], plan["objects"]), (4, 1312, 1))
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
        self.assertEqual(len(self.original), 12028)
        self.assertEqual(len(self.cases), len(self.original))
        self.assertEqual(len({case["id"] for case in self.cases}), 12028)
        for original, case in zip(self.original, self.cases):
            self.assertEqual(set(original), {"label", "entry", "arguments"})
            self.assertEqual({key: case[key] for key in original}, original)
            self.assertEqual(case["id"], original["label"])
            self.assertEqual(case["entry"], original["entry"])
            self.assertEqual(case["origin"], "original-find-bit-source-corpus")
            self.assertIs(type(case["output_index"]), int)
            self.assertEqual(case["output_index"], 3)
            self.assertEqual(case["args"], original["arguments"])
            self.assertIs(type(case["args"][0]), bytes)
            self.assertIs(type(case["args"][1]), int)
            self.assertIs(type(case["args"][2]), int)
            self.assertIs(type(case["args"][3]), bytearray)
            self.assertIsNot(case["arguments"][3], case["args"][3])
            self.assertIsNot(original["arguments"][3], case["args"][3])
        self.assertEqual(Counter(case["entry"] for case in self.cases), {
            name: (2845 if width == 32 else 3169)
            for name, (width, _) in reference.ENTRIES.items()})
        for word_index in (1, 2):
            self.assertTrue(any(case["args"][word_index] > (1 << 32) for case in self.cases))
        for length in (0, 4096, 4097):
            self.assertTrue(any(len(case["args"][0]) == length for case in self.cases))
        self.assertTrue(any(len(case["args"][3]) == 4096 for case in self.cases))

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
            if got:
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
        self.assertEqual(len(OBSERVATIONS), 96224)
        self.assertEqual(sum(statuses.values()), 96224)
        self.assertEqual(set(statuses), {0, reference.EINVAL})
        self.assertEqual(set(exports), set(adapter.EXPORTS))
        self.assertEqual({item["offset"] for item in OBSERVATIONS}, set(range(8)))
        self.assertTrue(all(item["machine_calls"] == 0 for item in OBSERVATIONS))

    def test_05_all_original_eight_field_literals(self):
        source = self.raw["tests/fixtures/linux_find_bit_v1/literal-goldens.py.txt"].decode()
        facts = literal(source, "LITERALS")
        self.assertIs(type(facts), tuple)
        self.assertEqual(len(facts), 128)
        self.assertEqual(GOLDEN_OBSERVATIONS, [])
        for fact in facts:
            self.assertIs(type(fact), tuple)
            self.assertEqual(len(fact), 8)
            label, entry, captured_hex, size, offset, output_hex, status, expected_hex = fact
            self.assertTrue(all(type(value) is str for value in
                                (label, entry, captured_hex, output_hex, expected_hex)))
            self.assertTrue(all(type(value) is int for value in (size, offset, status)))
            captured, initial, final = map(bytes.fromhex, (captured_hex, output_hex, expected_hex))
            case = row(entry, captured, size, offset, initial, label="literal/" + label)
            expected = reference.expected(entry, captured, size, offset, initial)
            self.assertEqual((expected["return"], expected["output"]), (status, final))
            got, roots = adapter.expected(case)
            self.assertEqual((got, bytes(roots[3])), (status, final))
            for alignment in range(8):
                observation = synthetic_observation(case, alignment)
                self.assertEqual(check_synthetic(case, observation), status)
                GOLDEN_OBSERVATIONS.append(observation)
        self.assertEqual(len(GOLDEN_OBSERVATIONS), 1024)

    def test_06_raw_high32_aliases_and_full64_distinction(self):
        for entry, (width, zero) in reference.ENTRIES.items():
            fill = 255 if zero else 0
            captured = bytes([fill ^ 16]) + bytes([fill]) * (width // 8 - 1)
            low = row(entry, captured, 8, 0)
            self.assertEqual(bytes(adapter.expected(low)[1][3]), (4).to_bytes(8, "little"))
            for high in (1 << 32, 1 << 63, 0xFFFFFFFF00000000):
                both = row(entry, captured, high | 8, high)
                answer, roots = adapter.expected(both)
                if width == 32:
                    self.assertEqual((answer, bytes(roots[3])), (0, (4).to_bytes(8, "little")))
                else:
                    self.assertEqual((answer, bytes(roots[3])), (reference.EINVAL, source_cases.OUTPUT))
                self.assertEqual(roots[1:3], (high | 8, high))
                offset_only = row(entry, captured, 8, high)
                answer, roots = adapter.expected(offset_only)
                expected_position = 4 if width == 32 else 8
                self.assertEqual((answer, bytes(roots[3])),
                                 (0, expected_position.to_bytes(8, "little")))
                for case in (both, offset_only):
                    observation = native_observation(case, 7)
                    self.native["validate_observation"](case, 7, observation, self.subject)
                    for index in (1, 2):
                        if case["args"][index] > 0xFFFFFFFF:
                            changed = changed_at(observation, ("arguments", index, "word"),
                                                 case["args"][index] & 0xFFFFFFFF)
                            self.assertNotEqual(typed_value(changed), typed_value(observation))
                            with self.assertRaises(AssertionError):
                                self.native["validate_observation"](case, 7, changed, self.subject)

    def test_07_empty_fast_path_full_word_extent_tail_and_limit(self):
        for entry, (width, zero) in reference.ENTRIES.items():
            unit, fill = width // 8, 255 if zero else 0
            for size, offset in ((0, 0), (MASK, MASK), (MASK - 1, MASK),
                                 (1 << 63, 1 << 63), (32769, 32769)):
                case = row(entry, b"", size, offset)
                status, roots = adapter.expected(case)
                self.assertEqual(status, 0)
                self.assertEqual(bytes(roots[3]), (size % (1 << width)).to_bytes(8, "little"))
                self.assertEqual(roots[0], b"")
                self.assertEqual(check_synthetic(case, synthetic_observation(case, 0)), 0)
            for length in range(unit):
                case = row(entry, bytes([fill]) * length, 1, 0)
                self.assertEqual(adapter.expected(case), (reference.EINVAL, case["args"]))
            for length in (2 * unit - 1, 2 * unit, 2 * unit + 1):
                captured = bytes([fill]) * length
                case = row(entry, captured, width + 1, width)
                status, roots = adapter.expected(case)
                if length < 2 * unit:
                    self.assertEqual((status, roots), (reference.EINVAL, case["args"]))
                else:
                    self.assertEqual((status, bytes(roots[3])),
                                     (0, (width + 1).to_bytes(8, "little")))
            captured = bytearray([fill] * unit)
            captured[-1] ^= 128
            for size, expected in ((width - 3, width - 3), (width, width - 1)):
                case = row(entry, captured, size, 0)
                self.assertEqual(bytes(adapter.expected(case)[1][3]), expected.to_bytes(8, "little"))
            large = bytearray([fill] * 4096)
            large[-1] ^= 128
            admitted = row(entry, large, 32768, 0)
            self.assertEqual(adapter.expected(admitted)[0], 0)
            self.assertEqual(bytes(adapter.expected(admitted)[1][3]), (32767).to_bytes(8, "little"))
            for captured, size, offset in ((large, 32769, 0), (bytes(4097), 0, 0),
                                           (bytes(4097), 32769, 32769)):
                case = row(entry, captured, size, offset)
                self.assertEqual(adapter.expected(case), (reference.EINVAL, case["args"]))

    def test_08_every_refused_shape_keeps_both_complete_roots(self):
        for entry, (width, zero) in reference.ENTRIES.items():
            unit, fill = width // 8, 255 if zero else 0
            for length in (0, 1, 7, 9, 15, 16, 4096):
                poison = bytes((37 * index + 19) & 255 for index in range(length))
                for captured, size, offset in (
                        (bytes([fill]) * unit, width, 0),
                        (b"", 0, 0), (b"", MASK, MASK),
                        (bytes(4097), 0, 0), (bytes([fill]) * unit, 32769, 0)):
                    case = row(entry, captured, size, offset, poison)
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
        self.assertEqual(adapter.clone_args((bytes(4097), MASK, MASK, b"")),
                         (bytes(4097), MASK, MASK, bytearray()))

    def test_10_malformed_oracle_records_cannot_publish(self):
        entry = adapter.EXPORTS[0]
        good = row(entry, b"\x10\0\0\0", 8, 0)
        for replacement in (None, (), {"entry": "other", "output_index": 3, "args": good["args"]},
                            {**good, "entry": 0}, {**good, "entry": []},
                            {**good, "output_index": False}, {**good, "output_index": 3.0},
                            {**good, "output_index": 2}):
            with self.assertRaises(ValueError):
                adapter.expected(replacement)
        valid = {"return": 0, "output": (4).to_bytes(8, "little"), "position": 4}
        invalid = [None, (), {"return": 0}, {**valid, "extra": 0}]
        invalid += [{**valid, "return": value} for value in (False, 0.0, -22, 1 << 64, 1)]
        invalid += [{**valid, "output": value} for value in (bytearray(8), bytes(7), bytes(8))]
        invalid += [{**valid, "position": value} for value in (False, 4.0, -1, 1 << 64, 5)]
        invalid += [{"return": reference.EINVAL, "output": bytes(8), "position": None},
                    {"return": reference.EINVAL, "output": source_cases.OUTPUT, "position": 0}]
        before = deepcopy(good)
        for answer in invalid:
            with mock.patch.object(reference, "expected", return_value=answer):
                with self.assertRaises(ValueError):
                    adapter.expected(good)
            self.assertEqual(good, before)
        with mock.patch.object(reference, "expected", return_value={
                "return": 0, "output": b"", "position": 0}):
            with self.assertRaises(ValueError):
                adapter.expected(row(entry, b"", 0, 0, b""))
        with mock.patch.object(reference, "expected", side_effect=RuntimeError("model sentinel")):
            with self.assertRaisesRegex(RuntimeError, "model sentinel"):
                adapter.expected(good)
        self.assertEqual(good, before)

    def test_11_original_author_literals_and_discovery_lock_unchanged(self):
        lock_path = "compatibility/native-linux-find-bit-v1-linux-source-lock.json"
        self.assertEqual(self.lock["commit"], self.lock["linux"]["commit"])
        self.assertEqual(self.lock["commit"], self.abi["linux_reference"]["commit"])
        self.assertEqual(self.lock["commit"], "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d")
        self.assertEqual(self.abi["linux_reference"]["lock"], lock_path)
        self.assertEqual(literal(self.author, "LINUX_LOCK_BYTES").encode(), self.raw[lock_path])
        self.assertEqual(literal(self.author, "ABI_BYTES").encode(),
                         self.raw["compatibility/native-linux-find-bit-v1-abi.json"])
        self.assertEqual(literal(self.author, "PUBLIC_SOURCE").encode(),
                         self.raw["src/linux_find_bit_v1.hepta"])
        self.assertEqual(tuple(literal(self.author, "EXPORTS")), adapter.EXPORTS)
        self.assertEqual(tuple(name for name, _, _ in source_cases.ENTRIES), adapter.EXPORTS)
        self.assertEqual(tuple(reference.ENTRIES), adapter.EXPORTS)

    def test_12_complete_thirty_pins_and_twenty_four_linux_files(self):
        pins = tuple(json_literal(self.author, "PINS"))
        self.assertEqual(adapter.AUTHOR_DATA_PINS, pins)
        self.assertEqual(len(pins), 30)
        self.assertEqual(len({pin["path"] for pin in pins}), 30)
        linux = {pin["path"]: pin for pin in pins if pin["path"].startswith("tests/linux_reference/")}
        self.assertEqual(len(linux), 24)
        self.assertEqual(len(self.lock["files"]), 24)
        self.assertEqual({item["local_path"] for item in self.lock["files"]}, set(linux))
        for item in self.lock["files"]:
            self.assertEqual(item["commit"], self.lock["commit"])
            for field in ("bytes", "sha256", "git_blob", "mode"):
                self.assertEqual(item[field], linux[item["local_path"]][field])
        before = {pin["path"]: read_frozen(pin) for pin in pins}
        self.assertEqual(adapter.author_data_paths(ROOT, component="find_bit"),
                         {ROOT / pin["path"] for pin in pins})
        self.assertEqual({pin["path"]: read_frozen(pin) for pin in pins}, before)

    def test_13_path_identity_refusals_and_other_component_empty_branch(self):
        class UnreadableRoot:
            def __fspath__(self):
                raise AssertionError("other component converted a root")
        self.assertEqual(adapter.author_data_paths(UnreadableRoot(), component="values"), set())
        self.assertEqual(adapter.author_data_paths(UnreadableRoot(), component=None), set())
        # The bounded outer supplies TMPDIR within its fresh allowed evidence root.
        with tempfile.TemporaryDirectory(prefix="find-bit-pin-",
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
        parent = self.fixture("linux_time64_native.07948c50.py.txt")
        candidate = self.private_source
        self.assertEqual(identity(parent.encode()), proposal["parent_identity"])
        self.assertEqual(len(proposal["edits"]), 4)
        self.assertEqual(apply_edits(parent, proposal["edits"]), candidate)
        self.assertEqual(identity(candidate.encode()), proposal["candidate_identity"])
        self.assertEqual(apply_edits(candidate, proposal["edits"], reverse=True), parent)
        old_components, new_components = literal(parent, "COMPONENTS"), literal(candidate, "COMPONENTS")
        self.assertEqual(len(old_components), 27)
        self.assertNotIn("find_bit", old_components)
        self.assertEqual(new_components.pop("find_bit"), "linux_find_bit_v1")
        self.assertEqual(new_components, old_components)
        old_corpus, new_corpus = literal(parent, "CORPUS_MODULES"), literal(candidate, "CORPUS_MODULES")
        self.assertEqual(new_corpus.pop("find_bit"),
                         ("linux_find_bit_native_cases", "linux_find_bit_native_cases"))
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
        self.assertIn('if subject["name"] == "find_bit":', new_functions["source_paths"])
        self.assertEqual(self.native["campaign_alignments"](self.subject), tuple(range(8)))
        self.assertEqual(self.native["validate_cases"](self.subject), list(self.cases))
        self.assertEqual(git_blob(self.fixture("linux_time64_native_static.py.txt").encode()),
                         proposal["unchanged_static_git"])
        self.assertTrue(proposal["guarded_root_complete_unchanged"])
        self.assertTrue(proposal["strict_observer_complete_unchanged"])
        self.assertFalse(proposal["shared_files_modified"] or proposal["main_modified"])
        self.assertEqual(proposal["new_processes"], 0)
        count = 0
        for entry, (width, zero) in reference.ENTRIES.items():
            captured = b"\xab" + bytes([255 if zero else 0]) * (width // 8 - 1)
            case = row(entry, captured, 8, 0)
            for alignment in range(8):
                observation = native_observation(case, alignment)
                total = self.native["validate_observation"](case, alignment, observation, self.subject)
                self.assertEqual(total, sum(64 + alignment + len(case["args"][index])
                                            for index in (0, 3)))
                self.assertEqual(observation["arguments"],
                                 self.native["encoded_arguments"](case["args"]))
                count += 1
        self.assertEqual(count, 32)

    def test_15_synthetic_and_current_generic_json_refusals(self):
        self.assertEqual(REFUSAL_OBSERVATIONS, [])
        self.assertEqual(DOMAIN_OBSERVATIONS, [])
        case = row(adapter.EXPORTS[0], b"\xab\0\0\0",
                   (1 << 63) | 8, 1 << 63)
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
        for entry, (width, zero) in reference.ENTRIES.items():
            captured = b"\xab" + bytes([255 if zero else 0]) * (width // 8 - 1)
            for offset in (0, 1):
                case = row(entry, captured, 1, offset, label=f"json-types/{entry}/{offset}")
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
                    with self.subTest(entry=entry, offset=offset, name=name), self.assertRaises(AssertionError):
                        self.native["validate_observation"](case, 7, decoded, self.subject)
                    DOMAIN_OBSERVATIONS.append({
                        "name": name, "kind": "current-native-validator-json-refusal",
                        "id": case["id"], "entry": entry, "before": baseline,
                        "mutation": decoded, "refused": True, "machine_calls": 0})
        self.assertEqual(len(DOMAIN_OBSERVATIONS), 672)

    def test_16_complete_adapter_and_controls_inverses_and_import_boundary(self):
        proof = json.loads(self.fixture("adapter-whole-inverse.json"))
        parent = self.fixture("linux_kstrtoull_native_cases.py.txt")
        self.assertEqual(len(proof["edits"]), 8)
        self.assertEqual(identity(parent.encode()), proof["parent_identity"])
        self.assertEqual(identity(self.adapter_source.encode()), proof["current_identity"])
        self.assertEqual(apply_edits(parent, proof["edits"]), self.adapter_source)
        self.assertEqual(apply_edits(self.adapter_source, proof["edits"], reverse=True), parent)
        self.assertEqual(functions(parent)["_checked_pin"],
                         functions(self.adapter_source)["_checked_pin"])
        controls = Path(__file__).read_text()
        controls_parent = self.fixture("test_linux_kstrtoull_native_cases.py.txt")
        controls_proof = json.loads((ROOT / FIXTURES / "controls-whole-inverse.json").read_bytes())
        self.assertEqual(identity(controls_parent.encode()), controls_proof["parent_identity"])
        self.assertEqual(identity(controls.encode()), controls_proof["current_identity"])
        self.assertEqual(apply_edits(controls_parent, controls_proof["edits"]), controls)
        self.assertEqual(apply_edits(controls, controls_proof["edits"], reverse=True), controls_parent)
        old_functions, new_functions = functions(controls_parent), functions(controls)
        for name in controls_proof["unchanged_helpers"]:
            self.assertEqual(new_functions[name], old_functions[name], name)
        for text, expected in (
                (self.adapter_source, {"__future__", "hashlib", "json", "pathlib", "stat",
                                       "linux_find_bit_v1_cases", "linux_find_bit_v1_reference"}),
                (controls, {"__future__", "ast", "collections", "copy", "hashlib", "json", "re",
                            "pathlib", "stat", "tempfile", "unittest",
                            "linux_find_bit_native_cases", "linux_find_bit_v1_cases",
                            "linux_find_bit_v1_reference"})):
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
        self.assertEqual(adapter.COMPONENT, "find_bit")
        self.assertEqual(adapter.EXPORTS, tuple(reference.ENTRIES))
        self.assertEqual(adapter.PLANNED_ALIGNMENTS, tuple(range(8)))
        doc = self.raw[DOC].decode()
        for phrase in ("96,224", "12,028", "1,312", "30 author", "24 are",
                       "BUILD/HOST/SAVED", "remain unexecuted"):
            self.assertIn(phrase, doc)


if __name__ == "__main__":
    unittest.main()
