#!/usr/bin/env python3
#!/usr/bin/env python3
"""Independent pure scalar-data controls for the frozen supplied-pair lcm adapter."""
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
import linux_lcm_native_cases as adapter
import linux_lcm_v1_cases as original
import linux_lcm_v1_reference as reference

ADAPTER = "tests/linux_lcm_native_cases.py"
TEST = "tests/test_linux_lcm_native_cases.py"
DOC = "docs/native-linux-lcm-native-adapter.md"
FIXTURES = "tests/fixtures/linux_lcm_native_adapter/"
STRICT_OBSERVER_DONOR = FIXTURES + "native-parent.py.txt"
SOURCE_PINS = json.loads(r'''{
  "compatibility/hia-link-disjoint-toolchain-lock.json": {
    "bytes": 4436,
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04",
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",
    "mode": 420
  },
  "compatibility/native-linux-lcm-v1-abi.json": {
    "bytes": 5152,
    "sha256": "415758b7f9cba78cabb83d9e0120b73ab5cadc848fed1535cf552519f01eb1d8",
    "git_blob": "99e70a621ac0da164bd502bc05d43e527412d794",
    "mode": 420
  },
  "compatibility/native-linux-lcm-v1-linux-source-lock.json": {
    "bytes": 19510,
    "sha256": "445269f64df4ca5c6688d2e067db77a8fb17e372ec5c358b1cf9a82a8a8dc59b",
    "git_blob": "2ea9bf1e7572c446465ad719931ea63dc7a8e204",
    "mode": 420
  },
  "docs/native-linux-lcm-v1.md": {
    "bytes": 9770,
    "sha256": "b2a1a077e8050c2f4b7983f1bf3a6aabbf7073121d2c11d870a761a1714232cd",
    "git_blob": "6168b0909fcd205bceebb6153ec4773e1d45550c",
    "mode": 420
  },
  "src/linux_lcm_v1.hepta": {
    "bytes": 12355,
    "sha256": "46b1e6791a81e85a30b2735881e161ee9f37ff04c036c20a81b011949c940995",
    "git_blob": "c7bc47060b5ddad3755ed037ff5b5e29271c920d",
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
  "tests/fixtures/linux_lcm_v1/author-parent.py.txt": {
    "bytes": 36719,
    "sha256": "0a727639fb8fd515884f75b4518e9c893a4df8d33a68918b5fff42149050b84e",
    "git_blob": "73a0994360a688006b95a65d93b6967d2c4df59b",
    "mode": 420
  },
  "tests/fixtures/linux_lcm_v1/cases-parent.py.txt": {
    "bytes": 4017,
    "sha256": "915a8397e67573370fe4cb23940c787eadbed34a5649b7c8934d8fdf7bdc4a23",
    "git_blob": "74bd479693b73b3e50360066f768e0a895f935ad",
    "mode": 420
  },
  "tests/fixtures/linux_lcm_v1/cases-whole-inverse.json": {
    "bytes": 1804,
    "sha256": "bd8981e278489e54e69be1ef7eba2495328c7e3b869ef5708a84fc7e753d1c95",
    "git_blob": "91f397ca115156879ecf2daf0ff7d42a7b9aa39c",
    "mode": 420
  },
  "tests/fixtures/linux_lcm_v1/divider-parent.hepta.txt": {
    "bytes": 5776,
    "sha256": "0d1cb950649d913f66f0aecfdb9a20c143842ea7ae7010e42ab4f8c25fc8ce2e",
    "git_blob": "768d887f966b3dae1214a7a60f8858dee6251fa5",
    "mode": 420
  },
  "tests/fixtures/linux_lcm_v1/gcd-parent.hepta.txt": {
    "bytes": 6487,
    "sha256": "0cc3571a4d6618efb7d39ee5e3bbaa39db27717b18a4a69040c22fab0974a442",
    "git_blob": "1465ccff65b6e0e693c842ff2bfba6840c973b9e",
    "mode": 420
  },
  "tests/fixtures/linux_lcm_v1/hia-whole-inverse.json": {
    "bytes": 26106,
    "sha256": "8263fc4ed6b88541d23b4d2735e0cf2a7484e6c4d18421861c39cc54a017f22c",
    "git_blob": "cfaa5171084d5ba7a24761452027a96c86643c59",
    "mode": 420
  },
  "tests/fixtures/linux_lcm_v1/literals.py.txt": {
    "bytes": 10700,
    "sha256": "6c850123b7a6654df5457ef4ff609910b774c0ff6d3a51af369da5241199a7e9",
    "git_blob": "bd01586216f34e345b2a106ef4a4710f8a42c2f4",
    "mode": 420
  },
  "tests/fixtures/linux_lcm_v1/typed-parent.py.txt": {
    "bytes": 15075,
    "sha256": "cc3fcc925575018b3050d97be4a972217a752ddadf7a1745f87539692219bb43",
    "git_blob": "c8204f198621ed2c92356ee8cec2d2de204edd76",
    "mode": 420
  },
  "tests/fixtures/linux_lcm_v1/typed-whole-inverse.json": {
    "bytes": 11534,
    "sha256": "82ce44103089add28a1b3c870ecf34ac561f4c27378309afc4b92a211405827a",
    "git_blob": "30d48de33f47438641a3bc8b2d092c44bbe930f0",
    "mode": 420
  },
  "tests/linux_lcm_v1_cases.py": {
    "bytes": 4145,
    "sha256": "d35315c1d8be72a084a7b4bad70b60540f1da48489afe421142614ee566a78d3",
    "git_blob": "a61f3e6fdda82135cb356cf2c44e5448ac106181",
    "mode": 420
  },
  "tests/linux_lcm_v1_reference.py": {
    "bytes": 1150,
    "sha256": "f665bcc33892b822925102f7450c0a583a3222810436c2acb25925b00f034615",
    "git_blob": "8a635e5fbb38319ae6f6b1d10267d219fc0385ab",
    "mode": 420
  },
  "tests/linux_lcm_v1_text.py": {
    "bytes": 18559,
    "sha256": "a5bc42f3555f8c826e93d3b0ff10cc460be0c7d526c794477b0a62570d0365aa",
    "git_blob": "aeb2fce0799a9ed9578816ff24f1f1c0f2d872f8",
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
  "tests/linux_reference/lcm_locked/include/asm-generic/bitops/__ffs.h": {
    "bytes": 895,
    "sha256": "1e7c8db53caf177033f9832966fd2eac8c9a834cc46ac717646359d6140b7939",
    "git_blob": "3a899c626fdc35d98a0aa3026a5196e87fdef6f6",
    "mode": 420
  },
  "tests/linux_reference/lcm_locked/include/linux/compiler.h": {
    "bytes": 13352,
    "sha256": "7eeaa0a6fcc1839428b69ffb78b87d9580a5d2b2c81f0ee6b0797054b2ca72b7",
    "git_blob": "cb2f6050bdf7dcada93e394d3c5a06f3f666126c",
    "mode": 420
  },
  "tests/linux_reference/lcm_locked/include/linux/export.h": {
    "bytes": 2730,
    "sha256": "4ad93a3c87f955bad3fde700801cc787b9d50b30137e6db5aff45001fe678b9d",
    "git_blob": "a686fd0ba406509da5f397e3a415d05c5a051c0d",
    "mode": 420
  },
  "tests/linux_reference/lcm_locked/include/linux/gcd.h": {
    "bytes": 268,
    "sha256": "ad6c13ab7fe1a1b7775903806108eec835ae6a49838b58574645058e7e026e93",
    "git_blob": "616e81a7f7e31d94dd809419b718b0eea1902cb7",
    "mode": 420
  },
  "tests/linux_reference/lcm_locked/include/linux/jump_label.h": {
    "bytes": 16212,
    "sha256": "a300e656b7cf06558009abb64d407470b384929a9477a351fd0a4321434dc24c",
    "git_blob": "c95350a1098768790475f08a3a6f87d649a3eb2a",
    "mode": 420
  },
  "tests/linux_reference/lcm_locked/include/linux/kernel.h": {
    "bytes": 6096,
    "sha256": "e68328a050fb0101556f4c2267bad00ee6a433942c31accee5f8a337a2fb44a8",
    "git_blob": "24414c79e59abec64ce4befc14db7f24b001ba92",
    "mode": 420
  },
  "tests/linux_reference/lcm_locked/include/linux/lcm.h": {
    "bytes": 275,
    "sha256": "28fdc924017ba93184cac351ee25440ea56768d01c8c1982a57b233dbd3e24e2",
    "git_blob": "0db3efd56efbbe478dff8d81b18ce655fb3a250a",
    "mode": 420
  },
  "tests/linux_reference/lcm_locked/include/linux/minmax.h": {
    "bytes": 10206,
    "sha256": "1bf125042d9ef0c1892a99d1db8daf85171dd21e2afbe7f99f60a2df97488aa9",
    "git_blob": "a0158db54a04117d2ce8a72f22dafc4df8299c3a",
    "mode": 420
  },
  "tests/linux_reference/lcm_locked/lib/math/gcd.c": {
    "bytes": 1572,
    "sha256": "5e2ccd0128e6bf31d76c9c7c3bcba61392aa22688a22badf8b5cd2d8dcea8f79",
    "git_blob": "62efca6787aef244b769b82a28b36aa304db2104",
    "mode": 420
  },
  "tests/linux_reference/lcm_locked/lib/math/lcm.c": {
    "bytes": 482,
    "sha256": "28e70a2845b53d2c693da9154b23cf7db3fde34de4d6fb743e45c1746aed178c",
    "git_blob": "6e0b2e7367007db3a7a1edaa148f2b08bedcc1c6",
    "mode": 420
  },
  "tests/test_linux_lcm_v1.py": {
    "bytes": 54705,
    "sha256": "6d70ce73160562fb6513578f5d05ecc8000f68c8c6867b0f3058b77da8633d2f",
    "git_blob": "b87f6cb25a57a4ed3c9d7ab9a216d3049c0bd97f",
    "mode": 420
  },
  "tools/author_linux_lcm_v1.py": {
    "bytes": 49502,
    "sha256": "9fa2598cb6c98652a1050a41c6704fe0b728d757837ea387a255b37b78eddd67",
    "git_blob": "1a040fbd79646661f8c0cd16575320b3757b2823",
    "mode": 420
  }
}''')

FIXTURE_PINS = json.loads(r'''{
  "tests/fixtures/linux_lcm_native_adapter/adapter-parent.py.txt": {
    "bytes": 20132,
    "sha256": "014d4c1efd222d02841af680a5886f9739b976cf752b7caae0256cdfe8f3bcbe",
    "git_blob": "19e92403ffca1bf97098c02aab1a74bf23c5520f",
    "mode": 420
  },
  "tests/fixtures/linux_lcm_native_adapter/controls-parent.py.txt": {
    "bytes": 49637,
    "sha256": "7f47d9a9a14fad8525716b714b66c3624030dc6fad679b53088ef32f1cb44aef",
    "git_blob": "ff78223cfc394ff437ec32f152da45faf41e51cf",
    "mode": 420
  },
  "tests/fixtures/linux_lcm_native_adapter/native-parent.py.txt": {
    "bytes": 56203,
    "sha256": "fdb07b13e98cba1c71b68e652aeb6c01843cde36def35ae5cc45f9e345f24d21",
    "git_blob": "d27f800650dd034e4e6888026b83e18863344709",
    "mode": 420
  },
  "tests/fixtures/linux_lcm_native_adapter/native-candidate.py.txt": {
    "bytes": 56418,
    "sha256": "a8d597e741560a810b49a2c348500d098bc062517c6fd7617441b57f9fd7cd48",
    "git_blob": "a8b85e8b47284c54e467bb1e035719844a1fbc4a",
    "mode": 420
  },
  "tests/fixtures/linux_lcm_native_adapter/static-parent.py.txt": {
    "bytes": 31673,
    "sha256": "a06dee6b3b442c1d397d1dbb2897a961c08568b97fc97eb07c450d89127ceb07",
    "git_blob": "8ee2dcae191015a71a8301a4559e853da09a16a6",
    "mode": 420
  },
  "tests/fixtures/linux_lcm_native_adapter/pin-reader-parent.py.txt": {
    "bytes": 10120,
    "sha256": "d6fe99cc1152e0083abe7f3087411640df6cfca454f583b186f0397a579a9466",
    "git_blob": "260e81750ec351e195ef44fe93aa4e989681fb17",
    "mode": 420
  }
}''')

ALL_INPUT_PATHS = json.loads(r'''[
  "compatibility/hia-link-disjoint-toolchain-lock.json",
  "compatibility/native-linux-lcm-v1-abi.json",
  "compatibility/native-linux-lcm-v1-linux-source-lock.json",
  "docs/native-linux-lcm-native-adapter.md",
  "docs/native-linux-lcm-v1.md",
  "src/linux_lcm_v1.hepta",
  "tests/fixtures/linux_hweight_v1/generate_hia_selfhost.py.txt",
  "tests/fixtures/linux_hweight_v1/hia_selfhost_effects.py.txt",
  "tests/fixtures/linux_hweight_v1/hia_selfhost_exports.py.txt",
  "tests/fixtures/linux_lcm_native_adapter/adapter-parent.py.txt",
  "tests/fixtures/linux_lcm_native_adapter/adapter-whole-inverse.json",
  "tests/fixtures/linux_lcm_native_adapter/controls-parent.py.txt",
  "tests/fixtures/linux_lcm_native_adapter/controls-whole-inverse.json",
  "tests/fixtures/linux_lcm_native_adapter/native-candidate.py.txt",
  "tests/fixtures/linux_lcm_native_adapter/native-parent.py.txt",
  "tests/fixtures/linux_lcm_native_adapter/pin-reader-parent.py.txt",
  "tests/fixtures/linux_lcm_native_adapter/private-runner-proposal.json",
  "tests/fixtures/linux_lcm_native_adapter/static-parent.py.txt",
  "tests/fixtures/linux_lcm_v1/author-parent.py.txt",
  "tests/fixtures/linux_lcm_v1/cases-parent.py.txt",
  "tests/fixtures/linux_lcm_v1/cases-whole-inverse.json",
  "tests/fixtures/linux_lcm_v1/divider-parent.hepta.txt",
  "tests/fixtures/linux_lcm_v1/gcd-parent.hepta.txt",
  "tests/fixtures/linux_lcm_v1/hia-whole-inverse.json",
  "tests/fixtures/linux_lcm_v1/literals.py.txt",
  "tests/fixtures/linux_lcm_v1/typed-parent.py.txt",
  "tests/fixtures/linux_lcm_v1/typed-whole-inverse.json",
  "tests/linux_lcm_native_cases.py",
  "tests/linux_lcm_v1_cases.py",
  "tests/linux_lcm_v1_reference.py",
  "tests/linux_lcm_v1_text.py",
  "tests/linux_reference/hweight_locked/arch/x86/include/asm/bitops.h",
  "tests/linux_reference/hweight_locked/arch/x86/include/uapi/asm/bitsperlong.h",
  "tests/linux_reference/hweight_locked/include/asm-generic/bitsperlong.h",
  "tests/linux_reference/hweight_locked/include/asm-generic/int-ll64.h",
  "tests/linux_reference/hweight_locked/include/linux/bitops.h",
  "tests/linux_reference/hweight_locked/include/linux/types.h",
  "tests/linux_reference/hweight_locked/include/uapi/asm-generic/bitsperlong.h",
  "tests/linux_reference/hweight_locked/include/uapi/asm-generic/int-ll64.h",
  "tests/linux_reference/hweight_locked/include/uapi/asm-generic/types.h",
  "tests/linux_reference/hweight_locked/include/uapi/linux/types.h",
  "tests/linux_reference/lcm_locked/include/asm-generic/bitops/__ffs.h",
  "tests/linux_reference/lcm_locked/include/linux/compiler.h",
  "tests/linux_reference/lcm_locked/include/linux/export.h",
  "tests/linux_reference/lcm_locked/include/linux/gcd.h",
  "tests/linux_reference/lcm_locked/include/linux/jump_label.h",
  "tests/linux_reference/lcm_locked/include/linux/kernel.h",
  "tests/linux_reference/lcm_locked/include/linux/lcm.h",
  "tests/linux_reference/lcm_locked/include/linux/minmax.h",
  "tests/linux_reference/lcm_locked/lib/math/gcd.c",
  "tests/linux_reference/lcm_locked/lib/math/lcm.c",
  "tests/test_linux_lcm_native_cases.py",
  "tests/test_linux_lcm_v1.py",
  "tools/author_linux_lcm_v1.py"
]''')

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
        assert type(name) is str and name == "linux_lcm_native_cases"
        imported.append(name)
        return adapter
    environment = {"ROOT": ROOT, "Path": Path, "hashlib": hashlib, "re": re, "json": json,
                   "importlib": types.SimpleNamespace(import_module=import_module)}
    for name in ("COMPONENTS", "CORPUS_MODULES", "KINDS", "RESULT_KINDS", "GUARD", "ALIGNMENTS"):
        environment[name] = literal_constant(source, name)
    names = ("sha", "component", "expected_records", "validate_cases",
             "encoded_arguments", "validate_observation", "campaign_alignments", "guard")
    functions = pure_functions(source, names, environment, "<reviewed-lcm-native-functions>")
    return functions, imported


def scalar_static():
    path = FIXTURES + "static-parent.py.txt"
    raw = (ROOT / path).read_bytes()
    assert {**identity(raw), "mode": stat.S_IMODE((ROOT / path).stat().st_mode)} == FIXTURE_PINS[path]
    return pure_functions(raw.decode(), ("expected_records", "composition"), {"re": re},
                          "<reviewed-lcm-static-record-functions>")


def good_observation(case, functions):
    result, words = adapter.expected(case)
    assert type(result) is int and words == case["args"]
    return {"id": case["id"], "entry": case["entry"], "alignment": 0,
            "arguments": functions["encoded_arguments"](case["args"]),
            "result": result, "roots": []}


def literals():
    text = (ROOT / "tests/fixtures/linux_lcm_v1/literals.py.txt").read_text()
    values = literal_constant(text, "GOLDENS")
    assert type(values) is tuple and len(values) == 128
    assert all(type(row) is tuple and len(row) == 5 for row in values)
    assert all(type(row[0]) is str and row[0] for row in values)
    assert len({row[0] for row in values}) == len(values)
    return values


class LcmNativeAdapterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.originals = original.corpus()
        cls.rows = adapter.selected_cases()
        cls.functions, cls.module_requests = scalar_functions()
        cls.subject = cls.functions["component"]("lcm")
        cls.static = scalar_static()
        cls.contract = json.loads((ROOT / "compatibility/native-linux-lcm-v1-abi.json").read_bytes())

    def reject_expected(self, label, case):
        with self.assertRaises(ValueError):
            adapter.expected(case)
        REFUSAL_OBSERVATIONS.append({"label": label, "case": repr(case), "refused": True})

    def reject_originals(self, label, rows):
        saved = original.corpus
        try:
            original.corpus = lambda: rows
            with self.assertRaises(ValueError):
                adapter.selected_cases()
        finally:
            original.corpus = saved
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
        strict = whole_definitions((ROOT / STRICT_OBSERVER_DONOR).read_text())
        self.assertEqual(set(before), set(after))
        self.assertEqual(len(before), 39)
        self.assertEqual([name for name in before if before[name] != after[name]], ["source_paths"])
        self.assertEqual(len([name for name in before if name != "source_paths"]), 38)
        self.assertEqual(before["GuardedRoot"], after["GuardedRoot"])
        self.assertEqual(before["campaign_alignments"], after["campaign_alignments"])
        self.assertEqual(after["validate_observation"], strict["validate_observation"])
        self.assertEqual(FIXTURE_PINS[STRICT_OBSERVER_DONOR]["git_blob"],
                         "d27f800650dd034e4e6888026b83e18863344709")
        EVIDENCE["native_whole_unchanged_functions"] = 37
        EVIDENCE["GuardedRoot_whole_unchanged"] = True
        EVIDENCE["strict_observer_whole_equal_to_published_shared25"] = True

    def test_02_all29760_source_rows_fields_order_and_duplicate_pairs_preserved(self):
        self.assertEqual(len(self.originals), 29760)
        self.assertEqual(len(self.rows), 29760)
        self.assertEqual(len({row["id"] for row in self.rows}), 29760)
        self.assertEqual(tuple(adapter.EXPORTS), tuple(reference.EXPORTS))
        counts = {entry: 0 for entry in adapter.EXPORTS}
        for old, row in zip(self.originals, self.rows, strict=True):
            self.assertEqual(set(old), {"id", "entry", "args", "output_index"})
            self.assertEqual(set(row), set(old) | {"origin"})
            self.assertEqual({key: row[key] for key in old}, old)
            self.assertIs(type(row["id"]), str)
            self.assertIs(type(row["args"]), tuple)
            self.assertEqual(len(row["args"]), 2)
            for value in row["args"]:
                self.assertIs(type(value), int)
                self.assertGreaterEqual(value, 0)
                self.assertLess(value, 1 << 64)
            self.assertIsNone(row["output_index"])
            self.assertEqual(row["origin"], "original-lcm-source-corpus")
            self.assertIsNot(row, old)
            counts[row["entry"]] += 1
        self.assertEqual(counts, dict(zip(adapter.EXPORTS, (7216, 7664, 7216, 7664))))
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
            self.assertEqual(observed["arguments"], [{"word": value} for value in case["args"]])
            self.assertEqual(len(observed["arguments"]), 2)
            OBSERVATIONS.append(observed)
            counts[case["entry"]] += 1
        self.assertEqual(len(OBSERVATIONS), 29760)
        self.assertEqual(counts, adapter.EXPECTED_COUNTS)
        EVIDENCE["synthetic_rows"] = len(OBSERVATIONS)
        EVIDENCE["complete_synthetic_root_span_bytes"] = 0
        EVIDENCE["actual_native_calls"] = 0

    def test_04_all128_literal_pairs_labels_and_full_u64_roundtrip(self):
        counts = {entry: 0 for entry in adapter.EXPORTS}
        for label, entry, left, right, wanted in literals():
            self.assertIs(type(label), str)
            self.assertIs(type(entry), str)
            self.assertTrue(all(type(value) is int for value in (left, right, wanted)))
            case = {"id": label, "entry": entry, "args": (left, right), "output_index": None}
            result, unchanged = adapter.expected(case)
            self.assertIs(type(result), int)
            self.assertEqual((result, unchanged), (wanted, (left, right)))
            wire = json.loads(json.dumps({"arguments": unchanged, "result": result}))
            self.assertTrue(all(type(value) is int for value in wire["arguments"]))
            self.assertIs(type(wire["result"]), int)
            self.assertEqual((tuple(wire["arguments"]), wire["result"]), ((left, right), wanted))
            GOLDEN_OBSERVATIONS.append({"id": label, "entry": entry,
                                        "raw_arguments": [left, right],
                                        "result": result, "literal": wanted})
            counts[entry] += 1
        self.assertEqual(len(GOLDEN_OBSERVATIONS), 128)
        self.assertEqual(counts, dict.fromkeys(adapter.EXPORTS, 32))


    def test_05_invalid_pair_tuple_entry_and_output_carriers_are_refused(self):
        good = {"entry": adapter.EXPORTS[0], "args": (0, 0), "output_index": None}
        for index, args in enumerate(((), (0,), (0, 1, 2), [0, 0], b"00", None, 0)):
            self.reject_expected("arguments-" + str(index), {**good, "args": args})
        class Word(int):
            pass
        for position in (0, 1):
            for index, word in enumerate((-1, 1 << 64, False, True, 0.0, None, "0", b"0", Word(0))):
                args = [0, 0]
                args[position] = word
                self.reject_expected("word-" + str(position) + "-" + str(index),
                                     {**good, "args": tuple(args)})
        for index, entry in enumerate(("", "foreign", 0, False, None)):
            self.reject_expected("entry-" + str(index), {**good, "entry": entry})
        for index, output in enumerate((0, 1, False, b"", [], {})):
            self.reject_expected("output-" + str(index), {**good, "output_index": output})
        for index, case in enumerate((None, [], {"entry": good["entry"], "args": (0, 0)})):
            self.reject_expected("case-" + str(index), case)

    def test_06_original_row_mutations_counts_and_ids_refused(self):
        old = self.originals[0]
        for index, (field, value) in enumerate((("id", ""), ("id", False), ("entry", "foreign"),
                                               ("args", (False, 0)), ("args", (0, False)),
                                               ("args", [0, 0]), ("args", (0,)),
                                               ("output_index", 0))):
            with self.assertRaises(ValueError):
                adapter.adapt_case({**old, field: value})
            REFUSAL_OBSERVATIONS.append({"label": "original-" + str(index) + "-" + field,
                                         "value": repr(value), "refused": True})
        for index, row in enumerate((None, [],
                                     {key: value for key, value in old.items() if key != "id"},
                                     {**old, "expected": 0})):
            with self.assertRaises(ValueError):
                adapter.adapt_case(row)
            REFUSAL_OBSERVATIONS.append({"label": "original-shape-" + str(index),
                                         "case": repr(row), "refused": True})
        self.reject_originals("missing-corpus-row", self.originals[:-1])
        self.reject_originals("non-list-corpus", tuple(self.originals))
        repeated = list(self.originals)
        repeated[1] = repeated[0]
        self.reject_originals("duplicate-id", repeated)
        changed = list(self.originals)
        changed[0] = {**changed[0], "entry": adapter.EXPORTS[1]}
        self.reject_originals("changed-per-export-count", changed)

    def test_07_oracle_result_exact_type_range_and_full_u64_data(self):
        original_expected = reference.expected
        class Result(int):
            pass
        try:
            for entry, width in zip(adapter.EXPORTS, adapter.WIDTHS, strict=True):
                limit = 1 << width
                for index, bad in enumerate((False, True, 0.0, -1, limit, 1 << 64, Result(0))):
                    reference.expected = lambda *args, value=bad: value
                    self.reject_expected(entry + "/result-" + str(index),
                                         {"entry": entry, "args": (0, 0), "output_index": None})
        finally:
            reference.expected = original_expected
        maximum = (1 << 64) - 1
        for entry, width in zip(adapter.EXPORTS, adapter.WIDTHS, strict=True):
            self.assertEqual(adapter.expected({"entry": entry,
                                              "args": (maximum, maximum), "output_index": None}),
                             ((1 << width) - 1, (maximum, maximum)))

    def test_08_observer_result_both_words_and_scalar_json_types_rejected(self):
        for entry in adapter.EXPORTS:
            for value in (0, 1):
                case = {"id": entry + "/observer-" + str(value), "entry": entry,
                        "args": (value, value), "output_index": None}
                good = good_observation(case, self.functions)
                variants = [
                    ("bool-result", {**good, "result": bool(value)}),
                    ("float-result", {**good, "result": float(value)}),
                    ("bool-left", {**good, "arguments": [{"word": bool(value)}, {"word": value}]}),
                    ("float-left", {**good, "arguments": [{"word": float(value)}, {"word": value}]}),
                    ("bool-right", {**good, "arguments": [{"word": value}, {"word": bool(value)}]}),
                    ("float-right", {**good, "arguments": [{"word": value}, {"word": float(value)}]}),
                    ("wide-result", {**good, "result": good["result"] + (1 << 32)}),
                    ("negative-result", {**good, "result": -1}),
                    ("bool-alignment", {**good, "alignment": False}),
                    ("other-alignment", {**good, "alignment": 1}),
                    ("changed-id", {**good, "id": "foreign"}),
                    ("changed-entry", {**good, "entry": "foreign"}),
                    ("changed-left", {**good, "arguments": [{"word": value ^ (1 << 63)}, {"word": value}]}),
                    ("changed-right", {**good, "arguments": [{"word": value}, {"word": value ^ (1 << 63)}]}),
                    ("invented-buffer", {**good, "roots": [{"index": 0}]}),
                    ("dict-roots", {**good, "roots": {}}),
                    ("str-roots", {**good, "roots": ""}),
                    ("dict-arguments", {**good, "arguments": {}}),
                    ("tuple-arguments", {**good, "arguments": tuple(good["arguments"])}),
                    ("non-dict-argument", {**good, "arguments": [value, {"word": value}]}),
                    ("extra-argument-key", {**good, "arguments": [{"word": value, "hex": ""}, {"word": value}]}),
                    ("missing-right-argument", {**good, "arguments": [{"word": value}]}),
                ]
                self.assertEqual(len(variants), 22)
                for label, bad in variants:
                    # No dict-equality prefilter: False equals 0 and True equals 1 in Python.
                    with self.assertRaises(AssertionError):
                        self.functions["validate_observation"](case, 0, bad, self.subject)
                    DOMAIN_OBSERVATIONS.append({"entry": entry, "inputs": [value, value],
                                                "label": label, "refused": True})


    def test_09_four_exact_two_u64_records_and_original_static_composition(self):
        contract = self.contract
        self.assertEqual(contract["profile"], "hepta.hia.program.disjoint.v1")
        self.assertEqual(contract["imports"], [])
        self.assertEqual((contract["buffers"], contract["state"], contract["import_count"]), (0, 0, 0))
        self.assertEqual(contract["export_count"], 4)
        self.assertEqual([row["name"] for row in contract["exports"]], list(adapter.EXPORTS))
        self.assertEqual([(row["selected_bits"], row["linux_name"]) for row in contract["exports"]],
                         [(32, "lcm"), (64, "lcm"), (32, "lcm_not_zero"), (64, "lcm_not_zero")])
        for row, width in zip(contract["exports"], adapter.WIDTHS, strict=True):
            self.assertEqual(row["parameter_codes"], [1, 1])
            self.assertEqual((row["result"], row["result_code"], row["effect_mask"],
                              row["scalar_register_words"], row["metadata_contract"]),
                             ("u64", 1, 8, 2, 1))
            self.assertEqual(row["result_range"], [0, (1 << width) - 1])
            self.assertEqual(row["selected_bits"], width)
            self.assertNotIn("canonical_result_values", row)
        records = [[entry, 2, [1, 1], 1, 8, 2, 0, 1] for entry in adapter.EXPORTS]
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
                                    ("export-count", "export_count", 5)):
            bad = copy.deepcopy(contract)
            bad[field] = value
            with self.assertRaises(AssertionError):
                self.static["composition"](bad)
            REFUSAL_OBSERVATIONS.append({"label": "contract-" + label, "refused": True})
        for field, value in (("parameter_codes", [5]), ("scalar_register_words", 7),
                             ("result_code", 0), ("effect_mask", -1),
                             ("metadata_contract", 0)):
            bad = copy.deepcopy(contract)
            bad["exports"][0][field] = value
            with self.assertRaises(AssertionError):
                self.static["composition"](bad)
            REFUSAL_OBSERVATIONS.append({"label": "record-" + field, "refused": True})
        EVIDENCE["ordinary_static_composition"] = composition

    def test_10_all33_author_pins_and20_linux_lock_entries_are_exact(self):
        author = (ROOT / "tools/author_linux_lcm_v1.py").read_text()
        pins = literal_constant(author, "PINS")
        self.assertEqual(tuple(pins), adapter.AUTHOR_DATA_PINS)
        self.assertEqual(len(pins), 33)
        actual = adapter.author_data_paths(ROOT, component="lcm")
        self.assertEqual(actual, {ROOT / row["path"] for row in pins})
        self.assertEqual(len(actual), 33)
        lock = json.loads((ROOT / "compatibility/native-linux-lcm-v1-linux-source-lock.json").read_bytes())
        self.assertEqual(lock["commit"], "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d")
        self.assertEqual(len(lock["files"]), 20)
        by_path = {row["path"]: row for row in pins}
        for row in lock["files"]:
            self.assertEqual(row["local_path"], row["path"])
            self.assertEqual(row["commit"], lock["commit"])
            self.assertEqual(row["repository"], by_path[row["local_path"]]["repository"])
            for field in ("bytes", "sha256", "git_blob", "mode"):
                self.assertEqual(row[field], by_path[row["local_path"]][field])
        self.assertEqual(self.contract["linux_reference"],
                         {"commit": lock["commit"],
                          "lock": "compatibility/native-linux-lcm-v1-linux-source-lock.json"})
        EVIDENCE["author_data_paths"] = sorted(path.relative_to(ROOT).as_posix() for path in actual)
        EVIDENCE["locked_linux_files"] = 20

    def test_11_pin_reader_refusals_and_unrelated_component_no_io(self):
        class BombRoot:
            def __fspath__(self):
                raise AssertionError("unrelated component must return before path conversion")
        self.assertEqual(adapter.author_data_paths(BombRoot(), component="unrelated"), set())
        root = (OUTPUT / "temporary" / "pin-refusal").resolve()
        root.mkdir(exist_ok=False)
        path = root / "pin.txt"
        raw = b"bounded lcm pin\n"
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

    def test_12_all42_source_inputs_retained_without_source20_or_vm_execution(self):
        before = snapshot()
        self.assertEqual(len(SOURCE_PINS), 42)
        for name, wanted in SOURCE_PINS.items():
            self.assertEqual(before[name], wanted)
        source_tests = ast.parse((ROOT / "tests/test_linux_lcm_v1.py").read_text())
        names = [node.name for node in ast.walk(source_tests)
                 if isinstance(node, ast.FunctionDef) and node.name.startswith("test_")]
        self.assertEqual(len(names), 20)
        self.assertEqual(len(set(names)), 20)
        for name in ("author_linux_lcm_v1", "linux_lcm_v1_text", "test_linux_lcm_v1"):
            self.assertNotIn(name, sys.modules)
        EVIDENCE["retained_source_inputs"] = 42
        EVIDENCE["original_source20_rerun"] = False
        EVIDENCE["typed_interpreter_invocations"] = 0

    def test_13_private_registry_route_and_existing_scalar_alignment(self):
        parent = (ROOT / (FIXTURES + "native-parent.py.txt")).read_text()
        current = (ROOT / (FIXTURES + "native-candidate.py.txt")).read_text()
        self.assertEqual(literal_constant(current, "COMPONENTS"),
                         {**literal_constant(parent, "COMPONENTS"), "lcm": "linux_lcm_v1"})
        self.assertNotIn("lcm", literal_constant(parent, "COMPONENTS"))
        self.assertEqual(len(literal_constant(parent, "COMPONENTS")), 25)
        self.assertEqual(len(literal_constant(current, "COMPONENTS")), 26)
        self.assertEqual(literal_constant(current, "CORPUS_MODULES"),
                         {**literal_constant(parent, "CORPUS_MODULES"),
                          "lcm": ("linux_lcm_native_cases", "linux_lcm_native_cases")})
        self.assertEqual(self.module_requests, ["linux_lcm_native_cases", "linux_lcm_native_cases"])
        self.assertIs(self.subject["cases"], adapter)
        self.assertIs(self.subject["reference"], adapter)
        self.assertEqual(tuple(self.subject["reference"].EXPORTS), adapter.EXPORTS)
        self.assertEqual(self.functions["campaign_alignments"](self.subject), (0,))
        body = whole_definitions(current)["source_paths"]
        self.assertEqual(body.count('if subject["name"] == "lcm":'), 1)
        self.assertIn('paths.update(subject["cases"].author_data_paths(ROOT, component=subject["name"]))',
                      body)
        EVIDENCE["private_registry_component"] = "lcm"
        EVIDENCE["native_source_closure_measured"] = False

    def test_14_independent_common_multiples_zero_fallback_and_wrap_order(self):
        for entry in adapter.EXPORTS:
            not_zero = entry in reference.NOT_ZERO
            for left in range(16):
                for right in range(16):
                    common = (0 if not left or not right else
                              min(value for value in range(max(left, right), left * right + 1)
                                  if value % left == 0 and value % right == 0))
                    wanted = (right if right else left) if not_zero and common == 0 else common
                    case = {"entry": entry, "args": (left, right), "output_index": None}
                    result, words = adapter.expected(case)
                    self.assertIs(type(result), int)
                    self.assertEqual(words, (left, right))
                    self.assertEqual(result, wanted)
                    reverse = adapter.expected({**case, "args": (right, left)})
                    self.assertEqual(reverse, (result, (right, left)))
                    if left and right:
                        self.assertGreater(result, 0)
                        self.assertEqual(result % left, 0)
                        self.assertEqual(result % right, 0)
                    DOMAIN_OBSERVATIONS.append({"entry": entry, "inputs": [left, right],
                                                "result": result, "independent_common_multiple": wanted})
        maximum = (1 << 64) - 1
        for entry, width in zip(adapter.EXPORTS, adapter.WIDTHS, strict=True):
            mask, high = (1 << width) - 1, 1 << (width - 1)
            not_zero = entry in reference.NOT_ZERO
            boundary = (
                ("zero-zero", (0, 0), 0),
                ("zero-left", (0, mask), mask if not_zero else 0),
                ("zero-right", (mask, 0), mask if not_zero else 0),
                ("divide-before-multiply", (high, 2), high),
                ("equal-maxima", (mask, mask), mask),
                ("overflow-final-modulo", (mask, mask - 1), 2),
                ("high-neighbor-product", (high, high + 1), high),
                ("low32-zero-before-fallback", (1 << 32, 3),
                 (3 if not_zero else 0) if width == 32 else 3 << 32),
                ("raw-high-alias", ((1 << 32) + 3, (1 << 32) + 5),
                 15 if width == 32 else 34359738383),
                ("complete-u64-word", (maximum, 2), mask - 1),
                ("one-high-word-and-zero", (1 << 32, 0),
                 (1 << 32) if width == 64 and not_zero else 0),
            )
            self.assertEqual(len(boundary), 11)
            for label, pair, wanted in boundary:
                result, raw = adapter.expected({"entry": entry, "args": pair, "output_index": None})
                self.assertIs(type(result), int)
                self.assertEqual((result, raw), (wanted, pair))
                DOMAIN_OBSERVATIONS.append({"entry": entry, "inputs": list(pair), "label": label,
                                            "result": result, "fixed_full_word_result": wanted})
            # The wrong C-width order loses a factor before the exact division.
            wrong = ((high * 2) & mask) // 2
            if not_zero and wrong == 0:
                wrong = 2
            self.assertNotEqual(wrong, high)
            self.assertEqual(adapter.expected({"entry": entry, "args": (high, 2),
                                               "output_index": None}), (high, (high, 2)))
            # Omitting the final selected-width modulo also changes this witness.
            self.assertNotEqual(mask * (mask - 1), 2)
            self.assertEqual(adapter.expected({"entry": entry, "args": (mask, mask - 1),
                                               "output_index": None}), (2, (mask, mask - 1)))
        EVIDENCE["independent_small_pair_properties"] = 4 * 16 * 16
        EVIDENCE["fixed_full_word_boundary_witnesses"] = 4 * 11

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
                                    "linux_lcm_v1_cases", "linux_lcm_v1_reference"})
        self.assertEqual(set(self.functions),
                         {"sha", "component", "expected_records", "validate_cases",
                          "encoded_arguments", "validate_observation", "campaign_alignments", "guard"})
        self.assertEqual(set(self.static), {"expected_records", "composition"})
        for name in ("linux_time64_native", "linux_time64_native_static", "linux_lcm_v1_text",
                     "author_linux_lcm_v1", "test_linux_lcm_v1"):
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
        self.assertEqual(summary["vectors"], 29760)
        self.assertEqual(summary["unique_case_ids"], 29760)
        self.assertEqual(summary["unique_entry_argument_vectors"], unique)
        self.assertEqual(summary["repeated_vector_rows_retained"], 29760 - unique)
        self.assertEqual(summary["exports"], adapter.EXPECTED_COUNTS)
        self.assertEqual(summary["scalar_argument_words"], 2)
        self.assertEqual(summary["output_buffers"], 0)
        self.assertEqual(summary["result_codes"], [1, 1, 1, 1])
        self.assertEqual(summary["effects"], [8, 8, 8, 8])
        self.assertEqual(summary["planned_alignments"], [0])
        self.assertEqual(summary["planned_native_calls"], 29760)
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
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(LcmNativeAdapterTests)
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
    counts_exact = (len(OBSERVATIONS) == 29760 and len(GOLDEN_OBSERVATIONS) == 128
                    and len(REFUSAL_OBSERVATIONS) == 97 and len(DOMAIN_OBSERVATIONS) == 1244)
    passed = (result.wasSuccessful() and result.testsRun == 16 and not result.skipped
              and all_outcomes and counts_exact and before == after and after_error is None)
    report = {
        "schema": "heptakernel.lcm-native-adapter-pure-controls.v1",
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
        "original_source20_rerun": False, "typed_interpreter_invocations": 0,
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
