#!/usr/bin/env python3
"""Independent pure scalar-data controls for the frozen software hweight adapter."""
from __future__ import annotations
import argparse
import ast
import copy
import hashlib
import json
from pathlib import Path
import re
import stat
import sys
import types
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import linux_hweight_native_cases as adapter
import linux_hweight_v1_cases as original
import linux_hweight_v1_reference as reference

ADAPTER = "tests/linux_hweight_native_cases.py"
TEST = "tests/test_linux_hweight_native_cases.py"
DOC = "docs/native-linux-hweight-v1-native-adapter.md"
FIXTURES = "tests/fixtures/linux_hweight_native_adapter/"
SOURCE_PINS = json.loads(r'''{
  "compatibility/hia-link-disjoint-toolchain-lock.json": {
    "bytes": 4436,
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04",
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",
    "mode": 420
  },
  "compatibility/native-linux-hweight-v1-abi.json": {
    "bytes": 3679,
    "sha256": "16c62e0ce88fc3d9721ebaa82a31e71eafa510afe93fa864c1ef8fb5c0429515",
    "git_blob": "1ed3c9ae6bb6ff10138acbc0784d2f2715a45858",
    "mode": 420
  },
  "compatibility/native-linux-hweight-v1-linux-source-lock.json": {
    "bytes": 10577,
    "sha256": "6ee19440c5f9a11785ab2e3c3173743de0f6784d7a9b0616a3b9e0d9cacd969f",
    "git_blob": "661973c9e80cdbeb21e0a0f642022e55db0db3f0",
    "mode": 420
  },
  "docs/native-linux-hweight-v1.md": {
    "bytes": 6310,
    "sha256": "53ebf09ceb96b940eccf7abef08c100cf72bada7c9f3c81cf4fd2cce1d1626ca",
    "git_blob": "2a5d836a07f1f4aa5ce0408eae58c03fcf9a0b99",
    "mode": 420
  },
  "src/linux_hweight_v1.hepta": {
    "bytes": 5304,
    "sha256": "4734b89649c5265a8d9a0bbd17e03941f9034d17348d77b4f7574dcbcd36bb14",
    "git_blob": "b5d5c752783c2c50595201db64ed5c0ea4309623",
    "mode": 420
  },
  "tests/fixtures/linux_hweight_v1/author-parent.py.txt": {
    "bytes": 17035,
    "sha256": "2c538056ac99820649dd4473632556e10d9560856a152988512871a015f93da3",
    "git_blob": "9fcb3eb19f62f503ccc8e1786b38af88001a8d5e",
    "mode": 420
  },
  "tests/fixtures/linux_hweight_v1/generate_hia_selfhost.py.txt": {
    "bytes": 86483,
    "sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0",
    "git_blob": "5a509c2592420c6fcb869be2dc41da2e1630a419",
    "mode": 420
  },
  "tests/fixtures/linux_hweight_v1/hia_selfhost_effects.py.txt": {
    "bytes": 13948,
    "sha256": "7e4297659c6108767e593e43c36f247fb8dfd1b192b95e80ccea72ca0b9709cf",
    "git_blob": "63016aaf9a70f6c97c2fa4ada89c06da3a2e0f05",
    "mode": 420
  },
  "tests/fixtures/linux_hweight_v1/hia_selfhost_exports.py.txt": {
    "bytes": 6932,
    "sha256": "d429d405c30cdfda9c9ed8141591c9803cf2a5670459d7eecf34e85230537382",
    "git_blob": "59d0e454e7c562d962b821b5417b03de64dfaa0b",
    "mode": 420
  },
  "tests/fixtures/linux_hweight_v1/literals.py.txt": {
    "bytes": 7224,
    "sha256": "d4e2ad4488fd43e7a8b2bbd4ca0092aef12d3555adcbe9c6e7913972b6064cc8",
    "git_blob": "ca267fafe1ddff618c1b53ba8a9a2686784dac6e",
    "mode": 420
  },
  "tests/fixtures/linux_hweight_v1/scalar-parent.hepta.txt": {
    "bytes": 2164,
    "sha256": "575fa928aedcb307fe86925616880757de759aad5b28561bcd8addaa62fe8e21",
    "git_blob": "e7725df0953c87efdb0219b11d1d778c532d70e6",
    "mode": 420
  },
  "tests/fixtures/linux_hweight_v1/typed-parent.py.txt": {
    "bytes": 5239,
    "sha256": "5a7ebf741a7948dd62191a3097d1780ee8147054b1708353857c7f8b15e299a9",
    "git_blob": "c73c4e69047c6f31a9f0c27fc45bc0bb150a26e2",
    "mode": 420
  },
  "tests/fixtures/linux_hweight_v1/typed-whole-inverse.json": {
    "bytes": 5685,
    "sha256": "fe3d1ed7dad9e4bc1df6d24bdb3f198d15fdc0ae7c644d3239a8add36eaf218a",
    "git_blob": "884be68316a0133a717ad64441c0ede4b852bbf9",
    "mode": 420
  },
  "tests/linux_hweight_v1_cases.py": {
    "bytes": 2808,
    "sha256": "d303cbd2dc51395ae37441f79ecdf3e40910e2ecbf43e8c0dd3cb0ffba1b7182",
    "git_blob": "594bbfef597dc3f7da0a94767816e515de8f7360",
    "mode": 420
  },
  "tests/linux_hweight_v1_reference.py": {
    "bytes": 1307,
    "sha256": "464b20092b5de23ba6bd0047d8a67a704ced23d491b28a7f73b4156aec57a966",
    "git_blob": "f37b31b7c40099683d018c56399a4e003dcf9767",
    "mode": 420
  },
  "tests/linux_hweight_v1_text.py": {
    "bytes": 5486,
    "sha256": "8749da8ffd3266e903fd0709ed5ae8a75ae22df3f9fb9d103a78a6bcba1def33",
    "git_blob": "2283ce9993640278031a45ca5ff251e8832f6ae6",
    "mode": 420
  },
  "tests/linux_reference/hweight_locked/arch/x86/include/asm/bitops.h": {
    "bytes": 11342,
    "sha256": "90f9020b5b66d4d042cee0ed601133d77b27878fb2c839e8fe79fc36e58d7008",
    "git_blob": "c2ce213f2b9bf66960fe9ad9884b312875389db2",
    "mode": 420
  },
  "tests/linux_reference/hweight_locked/arch/x86/include/uapi/asm/bitsperlong.h": {
    "bytes": 321,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420
  },
  "tests/linux_reference/hweight_locked/include/asm-generic/bitops/arch_hweight.h": {
    "bytes": 555,
    "sha256": "409a1e3a13097682ec788a0d708394a9fcdada6ac5fb264ff5c2eb0ec4d13be5",
    "git_blob": "c2705e1d220d1567186ecfc219c075fbe1aa0ba4",
    "mode": 420
  },
  "tests/linux_reference/hweight_locked/include/asm-generic/bitops/const_hweight.h": {
    "bytes": 1711,
    "sha256": "9bbc94bc89ae521e00be3fea4c2bc1e33fc7b4bf9b8cfd87df2c46236efe84c4",
    "git_blob": "149faeeeeaf2cca1dbc62891c8314bf5ab07e416",
    "mode": 420
  },
  "tests/linux_reference/hweight_locked/include/asm-generic/bitops/hweight.h": {
    "bytes": 254,
    "sha256": "68be7f56214439269a08215058fa7d718c5b6a5a4ba3ad3b97589f7e8c397e33",
    "git_blob": "6bf1bba83589686c1e628be659bebbace97a77e3",
    "mode": 420
  },
  "tests/linux_reference/hweight_locked/include/asm-generic/bitsperlong.h": {
    "bytes": 1466,
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b",
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
    "mode": 420
  },
  "tests/linux_reference/hweight_locked/include/asm-generic/int-ll64.h": {
    "bytes": 863,
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a",
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420
  },
  "tests/linux_reference/hweight_locked/include/linux/bitops.h": {
    "bytes": 10494,
    "sha256": "fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209",
    "git_blob": "657eab2725ceff50516fd807458620c5ea5a1b86",
    "mode": 420
  },
  "tests/linux_reference/hweight_locked/include/linux/types.h": {
    "bytes": 7039,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6",
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420
  },
  "tests/linux_reference/hweight_locked/include/uapi/asm-generic/bitsperlong.h": {
    "bytes": 1107,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6",
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420
  },
  "tests/linux_reference/hweight_locked/include/uapi/asm-generic/int-ll64.h": {
    "bytes": 879,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc",
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420
  },
  "tests/linux_reference/hweight_locked/include/uapi/asm-generic/types.h": {
    "bytes": 248,
    "sha256": "e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35",
    "git_blob": "7ad4dd01b8bf06ea32de159e04ab96bf2396dec0",
    "mode": 420
  },
  "tests/linux_reference/hweight_locked/include/uapi/linux/types.h": {
    "bytes": 2035,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd",
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420
  },
  "tests/linux_reference/hweight_locked/lib/hweight.c": {
    "bytes": 1971,
    "sha256": "303e5b1657a56768bd1b640a068d8f028d5a7f35dbc469a2b279bcea6872a445",
    "git_blob": "0dfcafc3fd393dc0f929fdaeb730bdf765b1ad15",
    "mode": 420
  },
  "tests/test_linux_hweight_v1.py": {
    "bytes": 35253,
    "sha256": "97614c632cae5c4bb6e540b40d3a435d5925431625ddfc91331992422c647c16",
    "git_blob": "0201c7a53a9ed6035f5cc1828d838b6be041d03c",
    "mode": 420
  },
  "tools/author_linux_hweight_v1.py": {
    "bytes": 26472,
    "sha256": "f4fe61aaaa3f5e07d585a7e543157fc81c64dc2ae813a6ba62006d3b1f320bb8",
    "git_blob": "e240982cfd3592aad2b83033c1dbe4c254c4619c",
    "mode": 420
  }
}''')
FIXTURE_PINS = json.loads(r'''{
  "tests/fixtures/linux_hweight_native_adapter/adapter-parent.py.txt": {
    "bytes": 3182,
    "sha256": "db6b1f837b1d7b2141e4ab2f120eb4be0b5b1c5f2134430054bc06659b618837",
    "git_blob": "3d54320c7c0b4e41bb259b7d7b6c54300cf142c3",
    "mode": 420
  },
  "tests/fixtures/linux_hweight_native_adapter/pin-reader-parent.py.txt": {
    "bytes": 10120,
    "sha256": "d6fe99cc1152e0083abe7f3087411640df6cfca454f583b186f0397a579a9466",
    "git_blob": "260e81750ec351e195ef44fe93aa4e989681fb17",
    "mode": 420
  },
  "tests/fixtures/linux_hweight_native_adapter/controls-parent.py.txt": {
    "bytes": 11454,
    "sha256": "858c84b6e65f52e00a40febc0bea30f895a6975b12eb0202be754f839ddfdc38",
    "git_blob": "8ab25bf7ff9984942cfae92c41c0da142b21e125",
    "mode": 420
  },
  "tests/fixtures/linux_hweight_native_adapter/native-parent.py.txt": {
    "bytes": 54044,
    "sha256": "c5bf810a97a1452a111649f57de121c2444b3cf498656d6ed5d3a9ee20939d73",
    "git_blob": "3a92f4112a2ae725ddbc33672702a2ad612f4efb",
    "mode": 420
  },
  "tests/fixtures/linux_hweight_native_adapter/native-candidate.py.txt": {
    "bytes": 54876,
    "sha256": "362c2a4f9ccbf307f79dbd108ea6565a339a97b6d86ff75c140231b694597197",
    "git_blob": "12bd4bf45aa9c22c8f0d71d792487c415872399d",
    "mode": 420
  },
  "tests/fixtures/linux_hweight_native_adapter/static-parent.py.txt": {
    "bytes": 31673,
    "sha256": "a06dee6b3b442c1d397d1dbb2897a961c08568b97fc97eb07c450d89127ceb07",
    "git_blob": "8ee2dcae191015a71a8301a4559e853da09a16a6",
    "mode": 420
  }
}''')
ALL_INPUT_PATHS = tuple(json.loads(r'''["compatibility/hia-link-disjoint-toolchain-lock.json","compatibility/native-linux-hweight-v1-abi.json","compatibility/native-linux-hweight-v1-linux-source-lock.json","docs/native-linux-hweight-v1-native-adapter.md","docs/native-linux-hweight-v1.md","src/linux_hweight_v1.hepta","tests/fixtures/linux_hweight_native_adapter/adapter-parent.py.txt","tests/fixtures/linux_hweight_native_adapter/adapter-whole-inverse.json","tests/fixtures/linux_hweight_native_adapter/controls-parent.py.txt","tests/fixtures/linux_hweight_native_adapter/controls-whole-inverse.json","tests/fixtures/linux_hweight_native_adapter/native-candidate.py.txt","tests/fixtures/linux_hweight_native_adapter/native-parent.py.txt","tests/fixtures/linux_hweight_native_adapter/pin-reader-parent.py.txt","tests/fixtures/linux_hweight_native_adapter/private-runner-proposal.json","tests/fixtures/linux_hweight_native_adapter/static-parent.py.txt","tests/fixtures/linux_hweight_v1/author-parent.py.txt","tests/fixtures/linux_hweight_v1/generate_hia_selfhost.py.txt","tests/fixtures/linux_hweight_v1/hia_selfhost_effects.py.txt","tests/fixtures/linux_hweight_v1/hia_selfhost_exports.py.txt","tests/fixtures/linux_hweight_v1/literals.py.txt","tests/fixtures/linux_hweight_v1/scalar-parent.hepta.txt","tests/fixtures/linux_hweight_v1/typed-parent.py.txt","tests/fixtures/linux_hweight_v1/typed-whole-inverse.json","tests/linux_hweight_native_cases.py","tests/linux_hweight_v1_cases.py","tests/linux_hweight_v1_reference.py","tests/linux_hweight_v1_text.py","tests/linux_reference/hweight_locked/arch/x86/include/asm/bitops.h","tests/linux_reference/hweight_locked/arch/x86/include/uapi/asm/bitsperlong.h","tests/linux_reference/hweight_locked/include/asm-generic/bitops/arch_hweight.h","tests/linux_reference/hweight_locked/include/asm-generic/bitops/const_hweight.h","tests/linux_reference/hweight_locked/include/asm-generic/bitops/hweight.h","tests/linux_reference/hweight_locked/include/asm-generic/bitsperlong.h","tests/linux_reference/hweight_locked/include/asm-generic/int-ll64.h","tests/linux_reference/hweight_locked/include/linux/bitops.h","tests/linux_reference/hweight_locked/include/linux/types.h","tests/linux_reference/hweight_locked/include/uapi/asm-generic/bitsperlong.h","tests/linux_reference/hweight_locked/include/uapi/asm-generic/int-ll64.h","tests/linux_reference/hweight_locked/include/uapi/asm-generic/types.h","tests/linux_reference/hweight_locked/include/uapi/linux/types.h","tests/linux_reference/hweight_locked/lib/hweight.c","tests/test_linux_hweight_native_cases.py","tests/test_linux_hweight_v1.py","tools/author_linux_hweight_v1.py"]'''))
OUTPUT = None
OBSERVATIONS = []
GOLDEN_OBSERVATIONS = []
REFUSAL_OBSERVATIONS = []
DOMAIN_OBSERVATIONS = []
EVIDENCE = {}


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def snapshot():
    rows = {}
    for name in ALL_INPUT_PATHS:
        path = ROOT / name
        assert path.resolve(strict=True) == path and not path.is_symlink()
        before = path.lstat()
        assert stat.S_ISREG(before.st_mode)
        raw = path.read_bytes()
        after = path.lstat()
        assert all(getattr(before, key) == getattr(after, key) for key in
                   ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns"))
        rows[name] = {**identity(raw), "mode": stat.S_IMODE(before.st_mode)}
    return rows


def literal_constant(source, name):
    found = [node.value for node in ast.parse(source).body if isinstance(node, ast.Assign)
             and any(isinstance(target, ast.Name) and target.id == name for target in node.targets)]
    assert len(found) == 1
    value = found[0]
    if isinstance(value, ast.Call):
        assert (isinstance(value.func, ast.Attribute) and isinstance(value.func.value, ast.Name)
                and value.func.value.id == "json" and value.func.attr == "loads")
        assert len(value.args) == 1 and not value.keywords and type(value.args[0].value) is str
        return json.loads(value.args[0].value)
    return ast.literal_eval(value)


def whole_definitions(source):
    lines = source.splitlines(keepends=True)
    return {node.name: "".join(lines[node.lineno - 1:node.end_lineno])
            for node in ast.parse(source).body
            if isinstance(node, (ast.FunctionDef, ast.ClassDef))}


def inverse(proof, current, parent):
    assert identity(current.encode()) == proof["current_identity"]
    assert identity(parent.encode()) == proof["parent_identity"]
    rebuilt = parent
    for edit in proof["edits"]:
        offset = edit["position"]
        assert rebuilt[offset:offset + len(edit["old"])] == edit["old"]
        assert rebuilt.count(edit["old"]) == edit["count"]
        rebuilt = rebuilt[:offset] + edit["new"] + rebuilt[offset + len(edit["old"]):]
    assert rebuilt == current
    restored = current
    for edit in reversed(proof["edits"]):
        offset = edit["position"]
        assert restored[offset:offset + len(edit["new"])] == edit["new"]
        restored = restored[:offset] + edit["old"] + restored[offset + len(edit["new"]):]
    assert restored == parent


def pure_functions(source, names, environment, filename):
    wanted = set(names)
    nodes = [node for node in ast.parse(source).body
             if isinstance(node, ast.FunctionDef) and node.name in wanted]
    assert len(nodes) == len(wanted) and {node.name for node in nodes} == wanted
    assert all(not node.decorator_list for node in nodes)
    namespace = dict(environment)
    exec(compile(ast.Module(body=nodes, type_ignores=[]), filename, "exec"), namespace)
    return {name: namespace[name] for name in names}


def scalar_functions():
    path = FIXTURES + "native-candidate.py.txt"
    raw = (ROOT / path).read_bytes()
    assert {**identity(raw), "mode": stat.S_IMODE((ROOT / path).stat().st_mode)} == FIXTURE_PINS[path]
    source = raw.decode()
    imported = []
    def import_module(name):
        assert type(name) is str and name == "linux_hweight_native_cases"
        imported.append(name)
        return adapter
    environment = {"ROOT": ROOT, "Path": Path, "hashlib": hashlib, "re": re, "json": json,
                   "importlib": types.SimpleNamespace(import_module=import_module)}
    for name in ("COMPONENTS", "CORPUS_MODULES", "KINDS", "RESULT_KINDS", "GUARD", "ALIGNMENTS"):
        environment[name] = literal_constant(source, name)
    names = ("sha", "component", "expected_records", "validate_cases",
             "encoded_arguments", "validate_observation", "campaign_alignments", "guard")
    functions = pure_functions(source, names, environment, "<reviewed-hweight-native-functions>")
    return functions, imported


def scalar_static():
    path = FIXTURES + "static-parent.py.txt"
    raw = (ROOT / path).read_bytes()
    assert {**identity(raw), "mode": stat.S_IMODE((ROOT / path).stat().st_mode)} == FIXTURE_PINS[path]
    return pure_functions(raw.decode(), ("expected_records", "composition"), {"re": re},
                          "<reviewed-hweight-static-record-functions>")


def good_observation(case, functions):
    result, words = adapter.expected(case)
    assert type(result) is int and words == case["args"]
    return {"id": case["id"], "entry": case["entry"], "alignment": 0,
            "arguments": functions["encoded_arguments"](case["args"]),
            "result": result, "roots": []}


def literals():
    text = (ROOT / "tests/fixtures/linux_hweight_v1/literals.py.txt").read_text()
    values = literal_constant(text, "LITERALS")
    assert type(values) is tuple and len(values) == 96
    return values


class HweightNativeAdapterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.originals = original.selected_cases()
        cls.rows = adapter.selected_cases()
        cls.functions, cls.module_requests = scalar_functions()
        cls.subject = cls.functions["component"]("hweight")
        cls.static = scalar_static()
        cls.contract = json.loads((ROOT / "compatibility/native-linux-hweight-v1-abi.json").read_bytes())

    def reject_expected(self, label, case):
        with self.assertRaises(ValueError):
            adapter.expected(case)
        REFUSAL_OBSERVATIONS.append({"label": label, "case": repr(case), "refused": True})

    def reject_originals(self, label, rows):
        saved = original.selected_cases
        try:
            original.selected_cases = lambda: rows
            with self.assertRaises(ValueError):
                adapter.selected_cases()
        finally:
            original.selected_cases = saved
        REFUSAL_OBSERVATIONS.append({"label": label, "refused": True})

    def test_01_complete_adapter_control_and_private_runner_inverses(self):
        for proof_name in ("adapter-whole-inverse.json", "controls-whole-inverse.json",
                           "private-runner-proposal.json"):
            proof = json.loads((ROOT / (FIXTURES + proof_name)).read_bytes())
            current = (ROOT / proof["current_path"]).read_text()
            parent = (ROOT / proof["parent_path"]).read_text()
            inverse(proof, current, parent)
        donor = whole_definitions((ROOT / (FIXTURES + "pin-reader-parent.py.txt")).read_text())
        current = whole_definitions((ROOT / ADAPTER).read_text())
        self.assertEqual(current["_checked_pin"], donor["_checked_pin"])
        before = whole_definitions((ROOT / (FIXTURES + "native-parent.py.txt")).read_text())
        after = whole_definitions((ROOT / (FIXTURES + "native-candidate.py.txt")).read_text())
        self.assertEqual(set(before), set(after))
        self.assertEqual([name for name in before if before[name] != after[name]],
                         ["source_paths", "validate_observation"])
        self.assertEqual(len([name for name in before
                              if name not in ("source_paths", "validate_observation")]), 37)
        self.assertEqual(before["GuardedRoot"], after["GuardedRoot"])
        self.assertEqual(before["campaign_alignments"], after["campaign_alignments"])
        EVIDENCE["native_whole_unchanged_functions"] = 36
        EVIDENCE["GuardedRoot_whole_unchanged"] = True

    def test_02_all79700_source_rows_fields_order_and_duplicate_words_preserved(self):
        self.assertEqual(len(self.originals), 79700)
        self.assertEqual(len(self.rows), 79700)
        self.assertEqual(len({row["id"] for row in self.rows}), 79700)
        self.assertEqual(tuple(adapter.EXPORTS), tuple(reference.EXPORTS))
        counts = {entry: 0 for entry in adapter.EXPORTS}
        for old, row in zip(self.originals, self.rows, strict=True):
            self.assertEqual(set(old), {"label", "entry", "arguments"})
            self.assertEqual(set(row), set(old) | {"id", "args", "output_index", "origin"})
            self.assertEqual({key: row[key] for key in old}, old)
            self.assertEqual(row["id"], old["label"])
            self.assertEqual(row["args"], old["arguments"])
            self.assertIs(type(row["args"]), tuple)
            self.assertIs(type(row["args"][0]), int)
            self.assertIsNone(row["output_index"])
            self.assertEqual(row["origin"], "original-hweight-source-corpus")
            self.assertIsNot(row, old)
            counts[row["entry"]] += 1
        self.assertEqual(counts, dict(zip(adapter.EXPORTS, (3733, 69013, 3477, 3477))))
        unique = len({(row["entry"], row["args"]) for row in self.rows})
        self.assertLess(unique, len(self.rows))
        EVIDENCE["per_export_cases"] = counts
        EVIDENCE["repeated_vector_rows_retained"] = len(self.rows) - unique

    def test_03_full_scalar_synthetic_journal_no_allocations_or_machine(self):
        rows = self.functions["validate_cases"](self.subject)
        self.assertEqual(rows, list(self.rows))
        self.assertEqual(self.functions["campaign_alignments"](self.subject), (0,))
        self.assertEqual(adapter.PLANNED_ALIGNMENTS, (0,))
        counts = {entry: 0 for entry in adapter.EXPORTS}
        for case in rows:
            observed = good_observation(case, self.functions)
            self.assertIs(type(observed["result"]), int)
            self.assertEqual(observed["roots"], [])
            self.assertEqual(self.functions["validate_observation"](case, 0, observed, self.subject), 0)
            self.assertEqual(observed["arguments"], [{"word": case["args"][0]}])
            OBSERVATIONS.append(observed)
            counts[case["entry"]] += 1
        self.assertEqual(len(OBSERVATIONS), 79700)
        self.assertEqual(counts, adapter.EXPECTED_COUNTS)
        EVIDENCE["synthetic_rows"] = len(OBSERVATIONS)
        EVIDENCE["complete_synthetic_root_span_bytes"] = 0
        EVIDENCE["actual_native_calls"] = 0

    def test_04_all96_literal_counts_and_full_u64_roundtrip(self):
        for label, entry, value, wanted in literals():
            case = {"id": label, "entry": entry, "args": (value,), "output_index": None}
            result, unchanged = adapter.expected(case)
            self.assertIs(type(result), int)
            self.assertEqual((result, unchanged), (wanted, (value,)))
            wire = json.loads(json.dumps({"arguments": unchanged, "result": result}))
            self.assertIs(type(wire["arguments"][0]), int)
            self.assertIs(type(wire["result"]), int)
            self.assertEqual((tuple(wire["arguments"]), wire["result"]), ((value,), wanted))
            GOLDEN_OBSERVATIONS.append({"id": label, "entry": entry, "raw_argument": value,
                                        "result": result, "literal": wanted})
        self.assertEqual(len(GOLDEN_OBSERVATIONS), 96)

    def test_05_invalid_word_tuple_entry_and_output_carriers_are_refused(self):
        good = {"entry": adapter.EXPORTS[0], "args": (0,), "output_index": None}
        for index, args in enumerate(((), (0, 1), [0], b"0", None, 0)):
            self.reject_expected("arguments-" + str(index), {**good, "args": args})
        class Word(int):
            pass
        for index, word in enumerate((-1, 1 << 64, False, True, 0.0, None, "0", b"0", Word(0))):
            self.reject_expected("word-" + str(index), {**good, "args": (word,)})
        for index, entry in enumerate(("", "foreign", 0, False, None)):
            self.reject_expected("entry-" + str(index), {**good, "entry": entry})
        for index, output in enumerate((0, 1, False, b"", [], {})):
            self.reject_expected("output-" + str(index), {**good, "output_index": output})
        for index, case in enumerate((None, [], {"entry": good["entry"], "args": (0,)})):
            self.reject_expected("case-" + str(index), case)

    def test_06_original_row_mutations_counts_and_labels_refused(self):
        old = self.originals[0]
        for field, value in (("label", ""), ("label", False), ("entry", "foreign"),
                             ("arguments", (False,)), ("arguments", [0])):
            with self.assertRaises(ValueError):
                adapter.adapt_case({**old, field: value})
            REFUSAL_OBSERVATIONS.append({"label": "original-" + field,
                                         "value": repr(value), "refused": True})
        for index, row in enumerate((None, [],
                                     {key: value for key, value in old.items() if key != "label"},
                                     {**old, "expected": 0})):
            with self.assertRaises(ValueError):
                adapter.adapt_case(row)
            REFUSAL_OBSERVATIONS.append({"label": "original-shape-" + str(index),
                                         "case": repr(row), "refused": True})
        self.reject_originals("missing-corpus-row", self.originals[:-1])
        self.reject_originals("non-list-corpus", tuple(self.originals))
        repeated = list(self.originals)
        repeated[1] = repeated[0]
        self.reject_originals("duplicate-label", repeated)
        changed = list(self.originals)
        changed[0] = {**changed[0], "entry": adapter.EXPORTS[1]}
        self.reject_originals("changed-per-export-count", changed)

    def test_07_oracle_result_exact_type_range_and_no_bool_narrowing(self):
        original_expected = reference.expected
        class Count(int):
            pass
        try:
            for entry, width in zip(adapter.EXPORTS, adapter.WIDTHS, strict=True):
                for index, bad in enumerate((False, True, 0.0, -1, width + 1, 1 << 64, Count(0))):
                    reference.expected = lambda *args, value=bad: value
                    self.reject_expected(entry + "/result-" + str(index),
                                         {"entry": entry, "args": (0,), "output_index": None})
        finally:
            reference.expected = original_expected
        self.assertEqual(adapter.expected({"entry": adapter.EXPORTS[3],
                                          "args": ((1 << 64) - 1,), "output_index": None})[0], 64)

    def test_08_observer_raw_result_and_scalar_protocol_mutations_rejected(self):
        for entry in adapter.EXPORTS:
            for value in (0, 1):
                case = {"id": entry + "/observer-" + str(value), "entry": entry,
                        "args": (value,), "output_index": None}
                good = good_observation(case, self.functions)
                variants = [
                    ("bool-result", {**good, "result": bool(value)}),
                    ("float-result", {**good, "result": float(value)}),
                    ("bool-argument", {**good, "arguments": [{"word": bool(value)}]}),
                    ("float-argument", {**good, "arguments": [{"word": float(value)}]}),
                    ("wide-result", {**good, "result": good["result"] + (1 << 32)}),
                    ("negative-result", {**good, "result": -1}),
                    ("bool-alignment", {**good, "alignment": False}),
                    ("other-alignment", {**good, "alignment": 1}),
                    ("changed-id", {**good, "id": "foreign"}),
                    ("changed-entry", {**good, "entry": "foreign"}),
                    ("changed-full-word", {**good, "arguments": [{"word": value ^ (1 << 63)}]}),
                    ("invented-buffer", {**good, "roots": [{"index": 0}]}),
                    ("dict-roots", {**good, "roots": {}}),
                    ("str-roots", {**good, "roots": ""}),
                ]
                for label, bad in variants:
                    # No preceding dict equality test: False equals0 and True equals1 in Python.
                    with self.assertRaises(AssertionError):
                        self.functions["validate_observation"](case, 0, bad, self.subject)
                    DOMAIN_OBSERVATIONS.append({"entry": entry, "input": value,
                                                "label": label, "refused": True})


    def test_09_exact_four_u64_records_and_original_static_composition(self):
        contract = self.contract
        self.assertEqual(contract["profile"], "hepta.hia.program.disjoint.v1")
        self.assertEqual(contract["imports"], [])
        self.assertEqual((contract["buffers"], contract["state"], contract["import_count"]), (0, 0, 0))
        self.assertEqual(contract["export_count"], 4)
        self.assertEqual([row["name"] for row in contract["exports"]], list(adapter.EXPORTS))
        for row, width in zip(contract["exports"], adapter.WIDTHS, strict=True):
            self.assertEqual(row["parameter_codes"], [1])
            self.assertEqual((row["result"], row["result_code"], row["effect_mask"],
                              row["scalar_register_words"], row["metadata_contract"]),
                             ("u64", 1, 8, 1, 1))
            self.assertEqual(row["result_range"], [0, width])
            self.assertNotIn("canonical_result_values", row)
        records = [[entry, 2, [1], 1, 8, 1, 0, 1] for entry in adapter.EXPORTS]
        self.assertEqual(self.functions["expected_records"](self.subject), records)
        self.assertEqual(self.static["expected_records"](contract), records)
        composition = self.static["composition"](contract)
        self.assertEqual(composition, {"roles": ["time64"], "exports": list(adapter.EXPORTS),
                                       "objects": 1, "records": 4, "relocations": 0,
                                       "export_count": 4, "metadata_bytes": 1312})
        self.assertEqual(contract["metadata_bytes_expected"], 32 + 320 * 4)
        self.assertEqual(contract["record_count_expected"], 4)
        self.assertEqual(contract["relocations_expected"], 0)
        self.assertIs(contract["default_runtime_integrated"], False)
        self.assertEqual(contract["full_linux_acceptance"], "HOLD")
        for label, field, value in (("profile", "profile", "foreign"),
                                    ("imports", "imports", ["foreign"]),
                                    ("export-count", "export_count", 3)):
            bad = copy.deepcopy(contract)
            bad[field] = value
            with self.assertRaises(AssertionError):
                self.static["composition"](bad)
            REFUSAL_OBSERVATIONS.append({"label": "contract-" + label, "refused": True})
        for field, value in (("parameter_codes", [6]), ("scalar_register_words", 7),
                             ("result_code", 0), ("effect_mask", -1),
                             ("metadata_contract", 0)):
            bad = copy.deepcopy(contract)
            bad["exports"][0][field] = value
            with self.assertRaises(AssertionError):
                self.static["composition"](bad)
            REFUSAL_OBSERVATIONS.append({"label": "record-" + field, "refused": True})
        EVIDENCE["ordinary_static_composition"] = composition

    def test_10_all23_author_pins_and14_linux_lock_entries_are_exact(self):
        author = (ROOT / "tools/author_linux_hweight_v1.py").read_text()
        pins = literal_constant(author, "PINS")
        self.assertEqual(tuple(pins), adapter.AUTHOR_DATA_PINS)
        self.assertEqual(len(pins), 23)
        actual = adapter.author_data_paths(ROOT, component="hweight")
        self.assertEqual(actual, {ROOT / row["path"] for row in pins})
        self.assertEqual(len(actual), 23)
        lock = json.loads((ROOT / "compatibility/native-linux-hweight-v1-linux-source-lock.json").read_bytes())
        self.assertEqual(lock["commit"], "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d")
        self.assertEqual(len(lock["files"]), 14)
        by_path = {row["path"]: row for row in pins}
        for row in lock["files"]:
            self.assertEqual(row["local_path"], row["path"])
            self.assertEqual(row["commit"], lock["commit"])
            self.assertEqual(row["repository"], "gregkh/linux")
            for field in ("bytes", "sha256", "git_blob", "mode"):
                self.assertEqual(row[field], by_path[row["local_path"]][field])
        self.assertEqual(self.contract["linux_reference"],
                         {"commit": lock["commit"],
                          "lock": "compatibility/native-linux-hweight-v1-linux-source-lock.json"})
        EVIDENCE["author_data_paths"] = sorted(path.relative_to(ROOT).as_posix() for path in actual)
        EVIDENCE["locked_linux_files"] = 14

    def test_11_pin_reader_refusals_and_unrelated_component_no_io(self):
        class BombRoot:
            def __fspath__(self):
                raise AssertionError("unrelated component must return before path conversion")
        self.assertEqual(adapter.author_data_paths(BombRoot(), component="unrelated"), set())
        root = (OUTPUT / "temporary" / "pin-refusal").resolve()
        root.mkdir(exist_ok=False)
        path = root / "pin.txt"
        raw = b"bounded hweight pin\n"
        path.write_bytes(raw)
        path.chmod(0o644)
        pin = {"path": "pin.txt", **identity(raw), "mode": 0o644}
        self.assertEqual(adapter._checked_pin(root, pin), path)
        for field, value in (("bytes", len(raw) + 1), ("sha256", "0" * 64),
                             ("git_blob", "0" * 40), ("mode", 0o600),
                             ("path", "../pin.txt"), ("path", str(path))):
            with self.assertRaises(AssertionError):
                adapter._checked_pin(root, {**pin, field: value})
            REFUSAL_OBSERVATIONS.append({"label": "pin-" + field,
                                         "value": value, "refused": True})

    def test_12_all32_source_inputs_retained_without_source16_or_vm_execution(self):
        before = snapshot()
        self.assertEqual(len(SOURCE_PINS), 32)
        for name, wanted in SOURCE_PINS.items():
            self.assertEqual(before[name], wanted)
        source_tests = ast.parse((ROOT / "tests/test_linux_hweight_v1.py").read_text())
        names = [node.name for node in ast.walk(source_tests)
                 if isinstance(node, ast.FunctionDef) and node.name.startswith("test_")]
        self.assertEqual(len(names), 16)
        self.assertEqual(len(set(names)), 16)
        for name in ("author_linux_hweight_v1", "linux_hweight_v1_text", "test_linux_hweight_v1"):
            self.assertNotIn(name, sys.modules)
        EVIDENCE["retained_source_inputs"] = 32
        EVIDENCE["original_source16_rerun"] = False
        EVIDENCE["typed_interpreter_invocations"] = 0

    def test_13_private_registry_route_and_existing_scalar_alignment(self):
        parent = (ROOT / (FIXTURES + "native-parent.py.txt")).read_text()
        current = (ROOT / (FIXTURES + "native-candidate.py.txt")).read_text()
        self.assertEqual(literal_constant(current, "COMPONENTS"),
                         {**literal_constant(parent, "COMPONENTS"), "hweight": "linux_hweight_v1"})
        self.assertNotIn("hweight", literal_constant(parent, "COMPONENTS"))
        self.assertEqual(literal_constant(current, "CORPUS_MODULES"),
                         {**literal_constant(parent, "CORPUS_MODULES"),
                          "hweight": ("linux_hweight_native_cases", "linux_hweight_native_cases")})
        self.assertEqual(self.module_requests, ["linux_hweight_native_cases", "linux_hweight_native_cases"])
        self.assertIs(self.subject["cases"], adapter)
        self.assertIs(self.subject["reference"], adapter)
        self.assertEqual(tuple(self.subject["reference"].EXPORTS), adapter.EXPORTS)
        self.assertEqual(self.functions["campaign_alignments"](self.subject), (0,))
        body = whole_definitions(current)["source_paths"]
        self.assertEqual(body.count('if subject["name"] == "hweight":'), 1)
        self.assertIn('paths.update(subject["cases"].author_data_paths(ROOT, component=subject["name"]))',
                      body)
        EVIDENCE["private_registry_component"] = "hweight"
        EVIDENCE["native_source_closure_measured"] = False

    def test_14_single_complement_and_high_word_selected_bit_properties(self):
        for entry, width in zip(adapter.EXPORTS, adapter.WIDTHS, strict=True):
            for bit in range(64):
                for complement in (False, True):
                    value = ((1 << 64) - 1) ^ (1 << bit) if complement else (1 << bit)
                    wanted = width - int(bit < width) if complement else int(bit < width)
                    case = {"entry": entry, "args": (value,), "output_index": None}
                    result, words = adapter.expected(case)
                    self.assertIs(type(result), int)
                    self.assertEqual((result, words), (wanted, (value,)))
                    DOMAIN_OBSERVATIONS.append({"entry": entry, "bit": bit,
                                                "complement": complement, "raw_argument": value,
                                                "result": result, "independent_count": wanted})
            if width < 64:
                high = ((1 << 64) - 1) ^ ((1 << width) - 1)
                result, words = adapter.expected({"entry": entry, "args": (high,), "output_index": None})
                self.assertEqual(result, 0)
                self.assertEqual(words, (high,))
        self.assertEqual(adapter.expected({"entry": adapter.EXPORTS[3],
                                          "args": ((1 << 64) - 1,), "output_index": None}),
                         (64, ((1 << 64) - 1,)))

    def test_15_adapter_has_only_declared_data_imports_and_ten_extracted_functions(self):
        tree = ast.parse((ROOT / ADAPTER).read_bytes())
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
            if isinstance(node, ast.ImportFrom):
                imported.add(node.module)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                self.assertNotIn(node.func.id, {"eval", "exec", "compile", "open", "__import__"})
        self.assertEqual(imported, {"__future__", "hashlib", "json", "pathlib", "stat",
                                    "linux_hweight_v1_cases", "linux_hweight_v1_reference"})
        self.assertEqual(set(self.functions),
                         {"sha", "component", "expected_records", "validate_cases",
                          "encoded_arguments", "validate_observation", "campaign_alignments", "guard"})
        self.assertEqual(set(self.static), {"expected_records", "composition"})
        for name in ("linux_time64_native", "linux_time64_native_static", "linux_hweight_v1_text",
                     "author_linux_hweight_v1", "test_linux_hweight_v1"):
            self.assertNotIn(name, sys.modules)
        for name in (DOC, FIXTURES + "adapter-whole-inverse.json",
                     FIXTURES + "controls-whole-inverse.json",
                     FIXTURES + "private-runner-proposal.json"):
            self.assertGreater(len((ROOT / name).read_bytes()), 0)
        EVIDENCE["extracted_native_pure_functions"] = sorted(self.functions)
        EVIDENCE["extracted_static_pure_functions"] = sorted(self.static)
        EVIDENCE["full_native_module_imported"] = False
        EVIDENCE["full_static_module_imported"] = False

    def test_16_complete_corpus_summary_has_no_invented_offsets_or_native_credit(self):
        summary = adapter.corpus_summary()
        unique = len({(row["entry"], row["args"]) for row in self.rows})
        self.assertEqual(summary["vectors"], 79700)
        self.assertEqual(summary["unique_case_ids"], 79700)
        self.assertEqual(summary["unique_entry_argument_vectors"], unique)
        self.assertEqual(summary["repeated_vector_rows_retained"], 79700 - unique)
        self.assertEqual(summary["exports"], adapter.EXPECTED_COUNTS)
        self.assertEqual(summary["scalar_argument_words"], 1)
        self.assertEqual(summary["output_buffers"], 0)
        self.assertEqual(summary["result_codes"], [1, 1, 1, 1])
        self.assertEqual(summary["effects"], [8, 8, 8, 8])
        self.assertEqual(summary["planned_alignments"], [0])
        self.assertEqual(summary["planned_native_calls"], 79700)
        self.assertEqual(summary["planned_root_span_bytes"], 0)
        self.assertNotIn("actual_native_calls", summary)
        EVIDENCE["corpus_summary"] = summary


class RecordingResult(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.outcomes = []

    def addSuccess(self, test):
        super().addSuccess(test)
        self.outcomes.append({"test": test.id(), "outcome": "OK"})

    def addFailure(self, test, error):
        super().addFailure(test, error)
        self.outcomes.append({"test": test.id(), "outcome": "FAIL",
                              "detail": self._exc_info_to_string(error, test)})

    def addError(self, test, error):
        super().addError(test, error)
        self.outcomes.append({"test": test.id(), "outcome": "ERROR",
                              "detail": self._exc_info_to_string(error, test)})

    def addSkip(self, test, reason):
        super().addSkip(test, reason)
        self.outcomes.append({"test": test.id(), "outcome": "SKIP", "reason": reason})


def write_jsonl(path, rows):
    with path.open("x", encoding="utf-8", newline="\n") as stream:
        for row in rows:
            stream.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n")
    return {**identity(path.read_bytes()), "rows": len(rows)}


def main(argv=None):
    global OUTPUT
    assert not sys.flags.optimize and __debug__
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    output = args.output
    assert output.is_absolute() and output.resolve() == output
    assert output != ROOT and ROOT not in output.parents
    assert output.parent.resolve(strict=True) == output.parent
    assert not output.exists() and not output.is_symlink()
    output.mkdir(exist_ok=False)
    (output / "temporary").mkdir(exist_ok=False)
    OUTPUT = output
    before = snapshot()
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(HweightNativeAdapterTests)
    assert suite.countTestCases() == 16
    result = unittest.TextTestRunner(verbosity=2, resultclass=RecordingResult).run(suite)
    after, after_error = {}, None
    try:
        after = snapshot()
    except Exception as error:
        after_error = repr(error)
    journals = {}
    for name, rows in (("observations.jsonl", OBSERVATIONS), ("goldens.jsonl", GOLDEN_OBSERVATIONS),
                       ("refusals.jsonl", REFUSAL_OBSERVATIONS), ("domain.jsonl", DOMAIN_OBSERVATIONS)):
        journals[name] = write_jsonl(output / name, rows)
    outcome_ids = [row["test"] for row in result.outcomes]
    all_outcomes = (len(outcome_ids) == len(set(outcome_ids)) == 16
                    and all(row["outcome"] == "OK" for row in result.outcomes))
    counts_exact = (len(OBSERVATIONS) == 79700 and len(GOLDEN_OBSERVATIONS) == 96
                    and len(REFUSAL_OBSERVATIONS) == 84 and len(DOMAIN_OBSERVATIONS) == 624)
    passed = (result.wasSuccessful() and result.testsRun == 16 and not result.skipped
              and all_outcomes and counts_exact and before == after and after_error is None)
    report = {
        "schema": "heptakernel.hweight-native-adapter-pure-controls.v1",
        "status": "PASS" if passed else "FAIL",
        "stage": "ordinary-native-adapter-source-and-synthetic-data-only",
        "tests_run": result.testsRun, "failures": len(result.failures),
        "errors": len(result.errors), "skipped": len(result.skipped),
        "test_outcomes": result.outcomes, "all16_outcomes_OK": all_outcomes,
        "observations": journals, "counts_match_frozen_plan": counts_exact,
        "source_inputs_before": before, "source_inputs_after": after,
        "source_snapshot_error": after_error, "declared_source_inputs": len(ALL_INPUT_PATHS),
        "source_inputs_unchanged": before == after and after_error is None,
        "evidence": EVIDENCE,
        "original_source16_rerun": False, "typed_interpreter_invocations": 0,
        "full_native_or_static_module_imported": False,
        "actual_hia_compilations": 0, "actual_decoder_invocations": 0,
        "actual_gate_invocations": 0, "actual_native_loads": 0, "actual_native_calls": 0,
        "actual_guest_starts": 0,
        "qualification_scope": "The external execution barrier must independently confirm forbidden events. "
                               "These synthetic rows are not machine observations.",
    }
    raw = (json.dumps(report, indent=2, sort_keys=True) + "\n").encode()
    path = output / "report.json"
    with path.open("xb") as stream:
        stream.write(raw)
    print(json.dumps({"status": report["status"], "tests_run": result.testsRun,
                      "report": str(path), "report_identity": identity(raw)}, sort_keys=True))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
